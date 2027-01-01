#!/usr/bin/env python3
"""Prepare the monthly Community release: CHANGELOG section, version bump, release PR.

Stdlib only. Never tags, never creates a GitHub release, never merges: the owner merges the
release PR, then tags it (docs/feedback-loop.md section 5).

  prepare_release.py                 dry run: print the next version, the section and the PR body
  prepare_release.py --write         also edit CHANGELOG.md, pyproject.toml, uv.lock and
                                     src/hardshell/__init__.py in this checkout
  prepare_release.py --open-pr       --write on a new branch release/vX.Y.0 from origin/main,
                                     commit, push and open the pull request

The next version is the next minor after the latest vX.Y.Z tag. The release section is the
current "## [Unreleased]" content; nothing is released when it is empty. --open-pr does
nothing while the shared ops stop file STOP_FILE exists (always checked; --stop-file or
HARDSHELL_OPS_STOP_FILE only add another file to check). --write and --open-pr refuse to run
in a checkout under a production path (the feedback tools' production-tree guard).
--open-pr commits as the GitHub account `gh` is signed in to (its noreply address), so it needs
no git user.name/user.email. If a step after creating the release branch fails, the checkout
is restored (detached at origin/main, local release branch deleted).
Exit status: 0 done or nothing to release, 2 bad state, 4 halted by the stop switch.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

REPO = "0xshugo/hardshell"
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hardshell.feedback.files import PRODUCTION_PREFIXES, scrub_paths  # noqa: E402

# Same file as the feedback filer, broker, executor and ops queue; always checked. An
# override can only add a file to check.
STOP_FILE = Path("/etc/aoifuture/hardshell-ops.STOP")
STOP_ENV = "HARDSHELL_OPS_STOP_FILE"
JST = timezone(timedelta(hours=9))
TAG_RE = re.compile(r"v([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})")
UNRELEASED = "## [Unreleased]"
SECTION_RE = re.compile(r"^## \[", re.M)
LOGIN_RE = re.compile(r"[A-Za-z0-9-]{1,39}(\[bot\])?")
PR_REF = re.compile(r"\(#([0-9]{1,7})\)\s*$")

Run = Callable[..., subprocess.CompletedProcess]


@dataclass
class Plan:
    previous: str | None
    version: str  # X.Y.Z without the v
    date: str
    section: str  # the Unreleased content
    prs: list[tuple[int, str]]

    @property
    def tag(self) -> str:
        return f"v{self.version}"

    @property
    def branch(self) -> str:
        return f"release/{self.tag}"


def git(run: Run, root: Path, *args: str, config: tuple[str, ...] = ()) -> str:
    options = [part for setting in config for part in ("-c", setting)]
    try:
        done = run(
            ["git", "-C", str(root), *options, *args], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"git {args[0]} failed: {type(exc).__name__}") from exc
    if done.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()[:200]}")
    return done.stdout


def commit_identity(run: Run) -> tuple[str, str]:
    """git config for the commit: the `gh` account and its GitHub noreply address."""
    done = run(["gh", "api", "user"], capture_output=True, text=True, timeout=60)
    if done.returncode != 0:
        raise RuntimeError(f"no commit identity: gh api user failed: {done.stderr.strip()[:200]}")
    try:
        user = json.loads(done.stdout)
        login, number = user["login"], user["id"]
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError("no commit identity: gh api user gave no login and id") from exc
    if not (isinstance(login, str) and LOGIN_RE.fullmatch(login) and type(number) is int):
        raise RuntimeError("no commit identity: gh api user gave no usable login and id")
    return f"user.name={login}", f"user.email={number}+{login}@users.noreply.github.com"


def restore_checkout(run: Run, root: Path, branch: str) -> None:
    """Undo a failed --open-pr: drop its changes and its local branch."""
    git(run, root, "reset", "--quiet", "--hard")
    git(run, root, "switch", "--quiet", "--detach", "origin/main")
    git(run, root, "branch", "--quiet", "-D", branch)


def latest_tag(run: Run, root: Path) -> str | None:
    tags = git(run, root, "tag", "--list", "v*", "--sort=-v:refname").split()
    return next((t for t in tags if TAG_RE.fullmatch(t)), None)


def next_minor(tag: str | None, current: str) -> str:
    source = tag or f"v{current}"
    match = TAG_RE.fullmatch(source)
    if not match:
        raise ValueError(f"cannot read a version from {source!r}")
    major, minor, _ = (int(p) for p in match.groups())
    return f"{major}.{minor + 1}.0"


def unreleased_section(changelog: str) -> str:
    start = changelog.find(UNRELEASED)
    if start < 0:
        raise ValueError("CHANGELOG.md has no '## [Unreleased]' heading")
    body_start = start + len(UNRELEASED)
    following = SECTION_RE.search(changelog, body_start)
    end = following.start() if following else len(changelog)
    return changelog[body_start:end].strip("\n")


def release_changelog(changelog: str, plan: Plan) -> str:
    start = changelog.index(UNRELEASED)
    head = changelog[: start + len(UNRELEASED)]
    rest = changelog[start + len(UNRELEASED) :]
    text = f"{head}\n\n## [{plan.version}] - {plan.date}{rest}"
    link = f"[{plan.version}]: https://github.com/{REPO}/releases/tag/{plan.tag}\n"
    first_link = re.search(r"^\[[0-9]+\.[0-9]+\.[0-9]+\]: ", text, re.M)
    if first_link:
        text = text[: first_link.start()] + link + text[first_link.start() :]
    else:
        text = text.rstrip("\n") + "\n\n" + link
    return text


def bump_versions(root: Path, old: str, new: str) -> dict[Path, str]:
    """New contents of the files that carry the package version (each must match once)."""
    edits = {
        root / "pyproject.toml": (f'\nversion = "{old}"\n', f'\nversion = "{new}"\n'),
        root / "src/hardshell/__init__.py": (
            f'__version__ = "{old}"',
            f'__version__ = "{new}"',
        ),
        root / "uv.lock": (
            f'name = "hardshell"\nversion = "{old}"\n',
            f'name = "hardshell"\nversion = "{new}"\n',
        ),
    }
    out = {}
    for path, (before, after) in edits.items():
        text = path.read_text(encoding="utf-8")
        if text.count(before) != 1:
            raise ValueError(f"{path.name}: version {old} not found exactly once")
        out[path] = text.replace(before, after)
    return out


def current_version(root: Path) -> str:
    match = re.search(r'^version = "([0-9.]+)"$', (root / "pyproject.toml").read_text(), re.M)
    if not match:
        raise ValueError("pyproject.toml has no version")
    return match.group(1)


def merged_prs(run: Run, root: Path, since: str | None, ref: str) -> list[tuple[int, str]]:
    span = f"{since}..{ref}" if since else ref
    out = []
    for subject in git(run, root, "log", "--first-parent", "--format=%s", span).splitlines():
        match = PR_REF.search(subject)
        if match:
            out.append((int(match.group(1)), subject[: match.start()].strip()))
    return out


def make_plan(run: Run, root: Path, now: datetime, ref: str = "HEAD") -> Plan:
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    tag = latest_tag(run, root)
    return Plan(
        previous=tag,
        version=next_minor(tag, current_version(root)),
        date=now.astimezone(JST).date().isoformat(),
        section=unreleased_section(changelog),
        prs=merged_prs(run, root, tag, ref),
    )


def pr_body(plan: Plan) -> str:
    lines = [
        f"## Release {plan.tag}",
        "",
        f"Monthly Community release prepared by `scripts/release/prepare_release.py`. "
        f"Previous release: {plan.previous or 'none'}.",
        "",
        "After merge, the owner tags the merge commit and publishes the release:",
        "",
        "```sh",
        f"git tag -s {plan.tag} <merge-commit> -m 'HardShell {plan.tag}'",
        f"git push origin {plan.tag}",
        f"gh release create {plan.tag} --repo {REPO} --title 'HardShell {plan.tag}' \\",
        "  --notes-file <changelog-section>",
        "```",
        "",
        f"### Pull requests since {plan.previous or 'the start'} ({len(plan.prs)})",
        "",
        *[f"- #{n} {title}" for n, title in plan.prs],
        "",
        "### Changelog section",
        "",
        plan.section,
        "",
    ]
    return "\n".join(lines)


def apply(plan: Plan, root: Path) -> list[Path]:
    old = current_version(root)
    contents = bump_versions(root, old, plan.version)
    changelog = root / "CHANGELOG.md"
    contents[changelog] = release_changelog(changelog.read_text(encoding="utf-8"), plan)
    for path, text in contents.items():
        path.write_text(text, encoding="utf-8")
    return sorted(contents)


def open_pr(run: Run, root: Path, now: datetime) -> str:
    if git(run, root, "status", "--porcelain").strip():
        raise RuntimeError("the checkout has uncommitted changes")
    git(run, root, "fetch", "--quiet", "--tags", "origin", "main")
    # Decide from origin/main, not from this checkout: after last month's run the checkout
    # still sits on that release branch with an empty Unreleased section.
    main_changelog = git(run, root, "show", "origin/main:CHANGELOG.md")
    if not unreleased_section(main_changelog).strip():
        return "nothing to release: the Unreleased section on origin/main is empty"
    tag = latest_tag(run, root)
    pyproject = git(run, root, "show", "origin/main:pyproject.toml")
    found = re.search(r'^version = "([0-9.]+)"$', pyproject, re.M)
    if not found:
        raise ValueError("origin/main:pyproject.toml has no version")
    branch = f"release/v{next_minor(tag, found.group(1))}"
    identity = commit_identity(run)  # before anything changes the checkout
    git(run, root, "switch", "--quiet", "-c", branch, "origin/main")
    try:
        return publish(run, root, now, identity)
    except Exception as exc:
        try:
            restore_checkout(run, root, branch)
        except RuntimeError as restore_exc:
            raise RuntimeError(f"{exc}; restoring the checkout failed: {restore_exc}") from exc
        raise


def publish(run: Run, root: Path, now: datetime, identity: tuple[str, str]) -> str:
    """Edit, commit, push and open the pull request on the new release branch."""
    plan = make_plan(run, root, now)
    changed = apply(plan, root)
    git(run, root, "add", "--", *(str(p.relative_to(root)) for p in changed))
    message = f"chore(release): prepare {plan.tag}"
    git(run, root, "commit", "--quiet", "-m", message, config=identity)
    git(run, root, "push", "--quiet", "-u", "origin", plan.branch)
    body = pr_body(plan)
    done = run(
        [
            "gh",
            "pr",
            "create",
            "--repo",
            REPO,
            "--base",
            "main",
            "--head",
            plan.branch,
            "--title",
            f"chore(release): {plan.tag}",
            "--body-file",
            "-",
        ],
        input=body,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if done.returncode != 0:
        # The pushed branch is left alone: gh may have opened the PR before failing.
        raise RuntimeError(
            f"gh pr create failed ({plan.branch} is already pushed): {done.stderr.strip()[:200]}"
        )
    return done.stdout.strip()


def main(
    argv: list[str] | None = None,
    *,
    run: Run = subprocess.run,
    now: datetime | None = None,
    root: Path = ROOT,
    stop_file: Path | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="edit the files in this checkout")
    mode.add_argument("--open-pr", action="store_true", help="branch, commit, push, open PR")
    parser.add_argument(
        "--stop-file", type=Path, help=f"an extra stop file, checked in addition to {STOP_FILE}"
    )
    args = parser.parse_args(argv)
    now = now or datetime.now(UTC)
    if args.write or args.open_pr:
        production = _production(root)
        if production:
            print(
                "prepare-release: refusing to change a checkout under a production path",
                file=sys.stderr,
            )
            return 2
    try:
        if args.open_pr:
            halted = _stopped(stop_file or args.stop_file)
            if halted:
                print("prepare-release: halted by stop switch", file=sys.stderr)
                return 4
            print(open_pr(run, root, now))
            return 0
        plan = make_plan(run, root, now)
        if not plan.section.strip():
            print("nothing to release: the Unreleased section is empty")
            return 0
        if args.write:
            for path in apply(plan, root):
                print(f"updated {path.relative_to(root)}")
        print(f"next version: {plan.tag} (previous {plan.previous or 'none'})")
        print(f"branch: {plan.branch}\n")
        print(pr_body(plan))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"prepare-release: {scrub_paths(exc)}", file=sys.stderr)
        return 2


def _production(root: Path) -> str | None:
    resolved = root.expanduser().resolve()
    for prefix in PRODUCTION_PREFIXES:
        if resolved == Path(prefix) or resolved.is_relative_to(prefix):
            return prefix
    return None


def _stopped(extra: Path | None = None) -> str | None:
    """The first stop file that exists (or cannot be inspected): STOP_FILE, the env, extra."""
    paths = [STOP_FILE]
    if os.environ.get(STOP_ENV):
        paths.append(Path(os.environ[STOP_ENV]))
    if extra is not None:
        paths.append(extra)
    for path in paths:
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return f"{path} (uninspectable)"
        return str(path)
    return None


if __name__ == "__main__":
    sys.exit(main())
