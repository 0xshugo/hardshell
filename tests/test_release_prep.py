"""Monthly release preparation: next minor, changelog section, version bump, never a tag."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release" / "prepare_release.py"
_spec = importlib.util.spec_from_file_location("prepare_release", SCRIPT)
assert _spec and _spec.loader
pr = importlib.util.module_from_spec(_spec)
sys.modules["prepare_release"] = pr
_spec.loader.exec_module(pr)

GH_USER = '{"login": "release-bot", "id": 12345, "email": "person@example.invalid"}'
NOREPLY = "12345+release-bot@users.noreply.github.com"
NOW = datetime(2026, 12, 31, 16, 0, tzinfo=UTC)  # 2027-01-01 01:00 JST
STOP_FILE_AT_IMPORT = pr.STOP_FILE


@pytest.fixture(autouse=True)
def default_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The always-checked default stop file, moved into tmp_path for the test."""
    path = tmp_path / "default-hardshell-ops.STOP"
    monkeypatch.setattr(pr, "STOP_FILE", path)
    monkeypatch.delenv(pr.STOP_ENV, raising=False)
    return path


CHANGELOG = """# Changelog

## [Unreleased]

### Added

- **New thing** (2026-12-15).

### Fixed

- **A fix** (2026-12-14).

## [0.1.0] - 2026-11-29

- First.

[0.1.0]: https://github.com/0xshugo/hardshell/releases/tag/v0.1.0
"""


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for key, value in {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }.items():
        monkeypatch.setenv(key, value)
    root = tmp_path / "repo"
    (root / "src" / "hardshell").mkdir(parents=True)
    (root / "CHANGELOG.md").write_text(CHANGELOG)
    (root / "pyproject.toml").write_text('[project]\nname = "hardshell"\nversion = "0.1.0"\n')
    (root / "src" / "hardshell" / "__init__.py").write_text('__version__ = "0.1.0"\n')
    (root / "uv.lock").write_text(
        '[[package]]\nname = "httpx"\nversion = "0.1.0"\n\n'
        '[[package]]\nname = "hardshell"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    )

    def g(*args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    g("init", "-q", "-b", "main")
    g("add", ".")
    g("commit", "-q", "-m", "chore: initial (#1)")
    g("tag", "v0.1.0")
    g("commit", "-q", "--allow-empty", "-m", "fix(opsd): something (#7)")
    g("commit", "-q", "--allow-empty", "-m", "feat(feedback): other (#9)")
    g("commit", "-q", "--allow-empty", "-m", "direct commit without a PR")
    return root


def test_next_minor() -> None:
    assert pr.next_minor("v0.1.0", "0.1.0") == "0.2.0"
    assert pr.next_minor("v1.9.3", "1.9.3") == "1.10.0"
    assert pr.next_minor(None, "0.4.2") == "0.5.0"
    with pytest.raises(ValueError):
        pr.next_minor("nightly", "x")


def test_dry_run_plans_without_touching_files(repo: Path, capsys) -> None:
    before = {p: p.read_text() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert pr.main([], now=NOW, root=repo, stop_file=repo / "STOP") == 0
    out = capsys.readouterr().out
    assert "next version: v0.2.0 (previous v0.1.0)" in out
    assert "branch: release/v0.2.0" in out
    assert "- #9 feat(feedback): other" in out and "- #7 fix(opsd): something" in out
    assert "Pull requests since v0.1.0 (2)" in out
    assert "**New thing**" in out
    after = {p: p.read_text() for p in before}
    assert after == before


def test_write_moves_unreleased_into_a_dated_section(repo: Path) -> None:
    assert pr.main(["--write"], now=NOW, root=repo, stop_file=repo / "STOP") == 0
    text = (repo / "CHANGELOG.md").read_text()
    assert "## [Unreleased]\n\n## [0.2.0] - 2027-01-01\n\n### Added" in text
    assert pr.unreleased_section(text) == ""
    assert (
        "[0.2.0]: https://github.com/0xshugo/hardshell/releases/tag/v0.2.0\n"
        "[0.1.0]: https://github.com/0xshugo/hardshell/releases/tag/v0.1.0\n"
    ) in text
    assert 'version = "0.2.0"' in (repo / "pyproject.toml").read_text()
    assert '__version__ = "0.2.0"' in (repo / "src/hardshell/__init__.py").read_text()
    lock = (repo / "uv.lock").read_text()
    assert 'name = "hardshell"\nversion = "0.2.0"' in lock
    assert 'name = "httpx"\nversion = "0.1.0"' in lock  # other packages untouched
    # Nothing is tagged.
    tags = subprocess.run(
        ["git", "-C", str(repo), "tag"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert tags == ["v0.1.0"]


def test_empty_unreleased_means_nothing_to_release(repo: Path, capsys) -> None:
    pr.main(["--write"], now=NOW, root=repo, stop_file=repo / "STOP")
    capsys.readouterr()
    assert pr.main([], now=NOW, root=repo, stop_file=repo / "STOP") == 0
    assert "nothing to release" in capsys.readouterr().out


def test_version_mismatch_is_an_error(repo: Path) -> None:
    (repo / "src/hardshell/__init__.py").write_text('__version__ = "0.0.9"\n')
    assert pr.main(["--write"], now=NOW, root=repo, stop_file=repo / "STOP") == 2
    assert 'version = "0.1.0"' in (repo / "pyproject.toml").read_text()


def test_open_pr_halts_on_stop_switch(repo: Path) -> None:
    stop = repo / "STOP"
    stop.write_text("")
    calls = []
    assert (
        pr.main(
            ["--open-pr"], run=lambda *a, **k: calls.append(a), now=NOW, root=repo, stop_file=stop
        )
        == 4
    )
    assert calls == []


def test_open_pr_branches_commits_pushes_and_opens(repo: Path, tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(origin)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(origin)], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], check=True)
    seen: list[list[str]] = []
    bodies: list[str] = []

    def run(cmd, **kw):
        seen.append(cmd)
        if cmd[:3] == ["gh", "api", "user"]:
            return subprocess.CompletedProcess(cmd, 0, GH_USER, "")
        if cmd[0] == "gh":
            bodies.append(kw.get("input"))
            return subprocess.CompletedProcess(cmd, 0, "https://github.com/x/y/pull/5\n", "")
        return subprocess.run(cmd, **kw)

    assert pr.main(["--open-pr"], run=run, now=NOW, root=repo, stop_file=repo / "STOP") == 0
    gh = [c for c in seen if c[0] == "gh" and c[1] == "pr"]
    assert len(gh) == 1 and gh[0][:3] == ["gh", "pr", "create"]
    assert "--head" in gh[0] and gh[0][gh[0].index("--head") + 1] == "release/v0.2.0"
    assert "## Release v0.2.0" in bodies[0]
    # No tag, no release, no merge.
    flat = [" ".join(c) for c in seen]
    assert not any(" tag " in f and "--list" not in f for f in flat)
    assert not any("release create" in f or "pr merge" in f for f in flat)
    branches = subprocess.run(
        ["git", "-C", str(origin), "branch", "--list", "release/*"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "release/v0.2.0" in branches


def test_open_pr_reads_origin_main_not_the_checkout(repo: Path, tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(origin)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(origin)], check=True)
    # The checkout sits on last month's release branch with an empty Unreleased section.
    g = ["git", "-C", str(repo)]
    subprocess.run([*g, "switch", "-q", "-c", "release/v0.1.5"], check=True)
    pr.apply(pr.make_plan(subprocess.run, repo, NOW), repo)
    subprocess.run([*g, "commit", "-qam", "chore(release): old"], check=True)
    assert pr.unreleased_section((repo / "CHANGELOG.md").read_text()) == ""

    def run(cmd, **kw):
        if cmd[:3] == ["gh", "api", "user"]:
            return subprocess.CompletedProcess(cmd, 0, GH_USER, "")
        if cmd[0] == "gh":
            return subprocess.CompletedProcess(cmd, 0, "https://github.com/x/y/pull/6\n", "")
        return subprocess.run(cmd, **kw)

    assert pr.main(["--open-pr"], run=run, now=NOW, root=repo, stop_file=repo / "STOP") == 0
    branch = subprocess.run([*g, "branch", "--show-current"], capture_output=True, text=True)
    assert branch.stdout.strip() == "release/v0.2.0"


def test_open_pr_refuses_a_dirty_checkout(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(CHANGELOG + "\nlocal edit\n")
    assert pr.main(["--open-pr"], now=NOW, root=repo, stop_file=repo / "STOP") == 2


def test_default_stop_file_is_shared_and_always_checked(repo: Path, default_stop: Path) -> None:
    assert Path("/etc/aoifuture/hardshell-ops.STOP") == STOP_FILE_AT_IMPORT
    default_stop.write_text("")
    calls = []
    args = ["--open-pr", "--stop-file", str(repo / "elsewhere.STOP")]
    assert pr.main(args, run=lambda *a, **k: calls.append(a), now=NOW, root=repo) == 4
    assert calls == []


@pytest.mark.parametrize("mode", ["--write", "--open-pr"])
def test_refuses_to_change_a_production_checkout(
    repo: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    assert "/home/shugo/hardshell" in pr.PRODUCTION_PREFIXES
    monkeypatch.setattr(pr, "PRODUCTION_PREFIXES", (str(repo),))
    before = (repo / "CHANGELOG.md").read_text()
    calls = []
    assert pr.main([mode], run=lambda *a, **k: calls.append(a), now=NOW, root=repo) == 2
    assert calls == []
    assert (repo / "CHANGELOG.md").read_text() == before
    # A dry run only reads, so it is still allowed there.
    assert pr.main([], now=NOW, root=repo) == 0


def test_messages_name_no_absolute_path(
    repo: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys
) -> None:
    monkeypatch.setattr(pr, "PRODUCTION_PREFIXES", (str(repo),))
    assert pr.main(["--write"], now=NOW, root=repo) == 2
    stop = tmp_path / "STOP"
    stop.write_text("")
    monkeypatch.setattr(pr, "PRODUCTION_PREFIXES", ("/nonexistent-prefix",))
    assert pr.main(["--open-pr"], now=NOW, root=repo, stop_file=stop) == 4
    seen = capsys.readouterr()
    assert str(repo) not in seen.out + seen.err
    assert str(tmp_path) not in seen.out + seen.err


def _with_origin(repo: Path, tmp_path: Path) -> Path:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(origin)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(origin)], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], check=True)
    return origin


def _out(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _fake_gh(user: str = GH_USER, user_exit: int = 0, pr_exit: int = 0, fail_git: str = ""):
    def run(cmd, **kw):
        if cmd[:3] == ["gh", "api", "user"]:
            return subprocess.CompletedProcess(cmd, user_exit, user, "not signed in")
        if cmd[0] == "gh":
            return subprocess.CompletedProcess(cmd, pr_exit, "https://x/pull/7\n", "api down")
        if fail_git and fail_git in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", f"{fail_git} broke")
        return subprocess.run(cmd, **kw)

    return run


def test_open_pr_commits_with_the_gh_noreply_identity(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_origin(repo, tmp_path)
    for key in ("AUTHOR_NAME", "AUTHOR_EMAIL", "COMMITTER_NAME", "COMMITTER_EMAIL"):
        monkeypatch.delenv(f"GIT_{key}")  # like orca-control: no git identity anywhere
    assert pr.main(["--open-pr"], run=_fake_gh(), now=NOW, root=repo, stop_file=repo / "S") == 0
    who = _out(repo, "log", "-1", "--format=%an|%ae|%cn|%ce")
    assert who == f"release-bot|{NOREPLY}|release-bot|{NOREPLY}"


@pytest.mark.parametrize(
    ("user", "user_exit"),
    [("", 1), ("not json", 0), ('{"login": "x"}', 0), ('{"login": "a b", "id": 1}', 0)],
)
def test_open_pr_without_identity_changes_nothing(
    repo: Path, tmp_path: Path, capsys, user: str, user_exit: int
) -> None:
    _with_origin(repo, tmp_path)
    run = _fake_gh(user, user_exit)
    assert pr.main(["--open-pr"], run=run, now=NOW, root=repo, stop_file=repo / "S") == 2
    assert "no commit identity" in capsys.readouterr().err
    assert _out(repo, "branch", "--show-current") == "main"
    assert _out(repo, "branch", "--list", "release/*") == ""
    assert _out(repo, "status", "--porcelain") == ""


@pytest.mark.parametrize("step", ["add", "commit", "push"])
def test_open_pr_restores_the_checkout_when_a_git_step_fails(
    repo: Path, tmp_path: Path, capsys, step: str
) -> None:
    _with_origin(repo, tmp_path)
    run = _fake_gh(fail_git=step)
    assert pr.main(["--open-pr"], run=run, now=NOW, root=repo, stop_file=repo / "S") == 2
    assert f"git {step} failed: {step} broke" in capsys.readouterr().err
    _assert_restored(repo)


def test_open_pr_restores_the_checkout_when_gh_pr_create_fails(
    repo: Path, tmp_path: Path, capsys
) -> None:
    _with_origin(repo, tmp_path)
    run = _fake_gh(pr_exit=1)
    assert pr.main(["--open-pr"], run=run, now=NOW, root=repo, stop_file=repo / "S") == 2
    assert "release/v0.2.0 is already pushed" in capsys.readouterr().err
    _assert_restored(repo)


def _assert_restored(repo: Path) -> None:
    assert _out(repo, "branch", "--show-current") == ""
    assert _out(repo, "rev-parse", "HEAD") == _out(repo, "rev-parse", "origin/main")
    assert _out(repo, "branch", "--list", "release/*") == ""
    assert _out(repo, "status", "--porcelain") == ""
