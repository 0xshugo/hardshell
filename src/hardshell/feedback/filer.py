"""Issue filer: turns redacted feedback-queue rows into GitHub issues (stdlib only).

The target repository and labels come from the signal's fixed route in code
(``feedback_queue.ROUTES``), never from the row: a row whose destination, labels, status
or text differ from what its signal and evidence give is refused. Community rows go to the
public repository with their labels, and only when the text names nothing of the
operator's stack and the public delay has passed (7 days after first_seen, or at once for
merged fixes). Business rows go to the private business repository (checked to be private
before each run). The filer:

- does nothing while the shared ops stop file ``STOP_FILE`` exists (always checked, like the
  broker, executor and ops queue do), or an extra stop file given with ``--stop-file`` or
  ``HARDSHELL_OPS_STOP_FILE``; checked at start and before every issue, and logged;
- is a dry run unless --apply is given;
- creates at most --max new issues per run and --daily-max per JST day (both default 5);
- marks a row ``filing`` and saves the queue before it creates the issue, so a run that
  dies before saving ``filed`` never creates it twice; the next run looks for the issue
  and marks the row ``filed``;
- skips a row whose dedupe marker is already in an issue it opened (any state), and marks
  it ``duplicate``; a marker in someone else's issue does not count;
- does not open a second issue for the same signal: some dedupe keys carry a week or month
  that rolls over while the signal lasts (install friction in a sliding window), so a row
  whose title equals the title of an issue it still has open adds a comment to that issue
  instead, and is marked ``duplicate``;
- never creates labels, releases or anything other than issues.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hardshell.feedback import feedback_queue as fq
from hardshell.feedback import files
from hardshell.feedback import redact as r

# Defaults shared with the other ops tools and the delegation policy; keep them as they are.
# STOP_FILE is always checked. An override can only add a file to check, never replace it.
STOP_FILE = Path("/etc/aoifuture/hardshell-ops.STOP")
STOP_ENV = "HARDSHELL_OPS_STOP_FILE"
DEFAULT_MAX = 5
DEFAULT_DAILY_MAX = 5
HARD_MAX = 20
REPOS = {"community": fq.COMMUNITY_REPO, "business": fq.BUSINESS_REPO}
DESTINATION_REPO = {"community-issue": "community", "business-issue": "business"}
# Labels only for the public repository, where the owner creates them. The business
# repository gets none so a missing label cannot make the call fail.
REPO_LABELS = {"community": frozenset(fq.LABELS), "business": frozenset()}
ISSUE_URL = re.compile(r"/issues/([0-9]{1,7})\s*$")
GH_TIMEOUT = 60
MARKER = "hardshell-feedback:{key}"

Runner = Callable[..., subprocess.CompletedProcess]


def stop_files(extra: Path | None = None) -> tuple[Path, ...]:
    """The shared STOP_FILE, then HARDSHELL_OPS_STOP_FILE and ``extra`` if given."""
    paths = [STOP_FILE]
    if os.environ.get(STOP_ENV):
        paths.append(Path(os.environ[STOP_ENV]))
    if extra is not None:
        paths.append(extra)
    return tuple(paths)


def stop_engaged(extra: Path | None = None) -> str | None:
    """The first stop file that exists (or cannot be inspected), else None."""
    for path in stop_files(extra):
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return f"{path} (uninspectable)"
        return str(path)
    return None


def issue_body(row: dict[str, Any]) -> str:
    body = (
        f"{row['redacted_summary']}\n\n"
        f"Signal: {row['signal']}. First seen: {row['first_seen']}. "
        f"Last seen: {row['last_seen']}.\n\n"
        "Filed automatically from HardShell operations feedback. The text is built from "
        "redacted counts and HardShell's own names only (see the feedback loop document "
        "under docs).\n\n"
        f"<!-- {MARKER.format(key=row['dedupe_key'])} -->\n"
    )
    return r.check_text(body)


@dataclass
class Report:
    dry_run: bool
    planned: list[dict[str, Any]] = field(default_factory=list)
    filed: list[dict[str, Any]] = field(default_factory=list)
    reconciled: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    halted: str | None = None

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def summary(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "halted": "stop_switch" if self.halted else None,  # never the stop file's path
            "planned": self.planned,
            "filed": self.filed,
            "reconciled": self.reconciled,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
            "errors": [files.scrub_paths(e) for e in self.errors],
        }


class GitHub:
    def __init__(self, run: Runner = subprocess.run) -> None:
        self.run = run

    def _gh(self, *args: str, stdin: str | None = None) -> str:
        done = self.run(
            ["gh", *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=GH_TIMEOUT,
            check=False,
        )
        if done.returncode != 0:
            raise RuntimeError(f"gh {args[0]} {args[1]} failed (exit {done.returncode})")
        return done.stdout

    def is_private(self, repo: str) -> bool:
        out = self._gh("repo", "view", repo, "--json", "visibility")
        return json.loads(out).get("visibility") == "PRIVATE"

    def own_issue_with_marker(self, repo: str, key: str) -> int | None:
        """An issue this account opened (open or closed) whose body holds the marker.

        Someone else's issue with the same marker does not count: anyone can paste a marker,
        and that must not stop a row from being filed.
        """
        marker = MARKER.format(key=key)
        out = self._gh(
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "all",
            "--author",
            "@me",
            "--search",
            f'"{marker}" in:body',
            "--limit",
            "20",
            "--json",
            "number,body",
        )
        for issue in json.loads(out):
            if marker in str(issue.get("body", "")):
                return int(issue["number"])
        return None

    def own_open_issue_with_title(self, repo: str, title: str) -> int | None:
        """An open issue this account opened whose title is exactly ``title``.

        The title is built from the signal's fixed template and its scope, with no date, so it
        names the signal even when the dedupe key (which can hold a week) has moved on.
        """
        out = self._gh(
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--author",
            "@me",
            "--search",
            f'"{title}" in:title',
            "--limit",
            "20",
            "--json",
            "number,title",
        )
        for issue in json.loads(out):
            if str(issue.get("title", "")) == title:
                return int(issue["number"])
        return None

    def comment_issue(self, repo: str, number: int, body: str) -> None:
        self._gh("issue", "comment", str(number), "--repo", repo, "--body-file", "-", stdin=body)

    def create_issue(self, repo: str, title: str, body: str, labels: list[str]) -> int:
        args = ["issue", "create", "--repo", repo, "--title", title, "--body-file", "-"]
        for label in labels:
            args += ["--label", label]
        out = self._gh(*args, stdin=body)
        match = ISSUE_URL.search(out.strip())
        if not match:
            raise RuntimeError("gh issue create printed no issue URL")
        return int(match.group(1))


def _refused(exc: r.RedactionError) -> str:
    text = str(exc)
    for why in ("text_not_from_template", "route_not_from_signal", "status_not_for_destination"):
        if why in text:
            return why
    return "redaction_failed"


def file_rows(
    rows: list[dict[str, Any]],
    *,
    github: GitHub,
    apply: bool,
    max_new: int,
    today: str,
    stop_file: Path | None = None,
    save: Callable[[list[dict[str, Any]]], None] = lambda rows: None,
    daily_max: int = DEFAULT_DAILY_MAX,
) -> Report:
    report = Report(dry_run=not apply)
    halted = stop_engaged(stop_file)
    if halted:
        report.halted = halted
        return report
    private: dict[str, bool] = {}

    def target(row: dict[str, Any]) -> tuple[str, str] | None:
        """(which, repo) from the signal's fixed route, after every check of the row."""
        try:
            clean = fq.check_row(row)
            title = r.check_text(clean["title"])
            body = issue_body(clean)
        except r.RedactionError as exc:
            report.skip(_refused(exc))
            return None
        which = DESTINATION_REPO.get(clean["proposed_destination"])
        if which is None:
            report.skip("not_filable")
            return None
        if which == "community" and not r.is_public_safe(f"{title}\n{body}"):
            report.skip("not_public_safe")
            return None
        return which, REPOS[which]

    # Rows left in "filing" by an earlier run: find the issue that run created.
    for row in rows:
        if row["status"] != "filing":
            continue
        where = target(row)
        if where is None:
            continue
        which, repo = where
        try:
            existing = github.own_issue_with_marker(repo, row["dedupe_key"])
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            report.errors.append(f"{row['dedupe_key']}: {exc}")
            return report
        if existing is not None:
            if apply:
                row["status"] = "filed"
                row["issue"] = {"repo": which, "number": existing}
                save(rows)
            report.reconciled.append({"key": row["dedupe_key"], "issue": existing})
        elif apply and row["filed_at"] is not None and row["filed_at"] < today:
            # Not found a day later: the create never happened. File it again.
            row["status"], row["filed_at"] = "proposed", None
            save(rows)
            report.skip("filing_not_found_requeued")
        else:
            report.skip("filing_unconfirmed")

    filed_today = sum(
        1 for row in rows if row["filed_at"] == today and row["status"] in ("filing", "filed")
    )
    candidates = sorted(
        (row for row in rows if row["status"] == "proposed"),
        key=lambda row: (row["first_seen"], row["dedupe_key"]),
    )
    new = 0
    for row in candidates:
        if new >= max_new:
            report.skip("cap_reached")
            continue
        if filed_today + new >= daily_max:
            report.skip("daily_cap_reached")
            continue
        where = target(row)
        if where is None:
            continue
        which, repo = where
        if which == "community" and not fq.public_ready(row, today):
            report.skip("public_delay")
            continue
        title, body = row["title"], issue_body(row)
        labels = [label for label in row["labels"] if label in REPO_LABELS[which]]
        try:
            if which == "business":
                if which not in private:
                    private[which] = github.is_private(repo)
                if not private[which]:
                    report.skip("business_repo_not_private")
                    continue
            existing = github.own_issue_with_marker(repo, row["dedupe_key"])
            if existing is not None:
                report.duplicates.append({"key": row["dedupe_key"], "issue": existing})
                if apply:
                    row["status"] = "duplicate"
                    row["issue"] = {"repo": which, "number": existing}
                    save(rows)
                continue
            open_same = github.own_open_issue_with_title(repo, title)
            if open_same is not None:
                report.duplicates.append(
                    {"key": row["dedupe_key"], "issue": open_same, "commented": apply}
                )
                if apply:
                    halted = stop_engaged(stop_file)
                    if halted:
                        report.halted = halted
                        return report
                    # Save first: a comment that was accepted but not confirmed must not be
                    # posted again by the next run. A lost comment costs less than a repeat.
                    row["status"] = "duplicate"
                    row["issue"] = {"repo": which, "number": open_same}
                    save(rows)
                    github.comment_issue(repo, open_same, "Seen again.\n\n" + body)
                continue
            entry = {"key": row["dedupe_key"], "repo": which, "title": title, "labels": labels}
            if not apply:
                report.planned.append(entry)
                new += 1
                continue
            halted = stop_engaged(stop_file)
            if halted:
                report.halted = halted
                return report
            # Write ahead: the queue says "filing" before the issue exists.
            row["status"], row["filed_at"] = "filing", today
            save(rows)
            new += 1
            number = github.create_issue(repo, title, body, labels)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            # Stop at the first failure: a missing label or an auth problem hits every row.
            # A row already marked "filing" stays so; the next run looks for its issue.
            report.errors.append(f"{row['dedupe_key']}: {exc}")
            return report
        row["status"] = "filed"
        row["issue"] = {"repo": which, "number": number}
        save(rows)
        report.filed.append({**entry, "issue": number})
    return report


def log_line(path: Path, report: Report, now: datetime) -> None:
    entry = {
        "at": files.iso(now),
        "dry_run": report.dry_run,
        "halted": report.halted,
        "filed": [(f["repo"], f["issue"]) for f in report.filed],
        "reconciled": len(report.reconciled),
        "planned": len(report.planned),
        "duplicates": len(report.duplicates),
        "skipped": report.skipped,
        "errors": len(report.errors),
    }
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def main(
    argv: list[str] | None = None,
    *,
    run: Runner = subprocess.run,
    now: datetime | None = None,
    stop_file: Path | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queue", type=Path, default=files.DEFAULT_HOME / "feedback-queue.jsonl")
    parser.add_argument("--log", type=Path, default=files.DEFAULT_HOME / "filer.log")
    parser.add_argument("--max", type=int, default=DEFAULT_MAX, help="new issues per run")
    parser.add_argument(
        "--daily-max", type=int, default=DEFAULT_DAILY_MAX, help="new issues per JST day, total"
    )
    parser.add_argument(
        "--stop-file",
        type=Path,
        help=f"an extra stop file, checked in addition to {STOP_FILE}",
    )
    parser.add_argument("--apply", action="store_true", help="really create issues")
    parser.add_argument("--deny-terms", type=Path, default=r.DEFAULT_DENY_TERMS)
    args = parser.parse_args(argv)
    now = (now or datetime.now(UTC)).astimezone(UTC)
    stop_file = stop_file or args.stop_file
    if not 1 <= args.max <= HARD_MAX or not 1 <= args.daily_max <= HARD_MAX:
        print(f"filer: --max and --daily-max must be between 1 and {HARD_MAX}", file=sys.stderr)
        return 2
    try:
        queue = files.check_out_path(args.queue)
        log = files.check_out_path(args.log)
    except ValueError as exc:
        print(f"filer: {files.scrub_paths(exc)}", file=sys.stderr)
        return 2
    halted = stop_engaged(stop_file)
    if halted:
        report = Report(dry_run=not args.apply, halted=halted)
        log_line(log, report, now)
        print("filer: halted by stop switch; nothing done", file=sys.stderr)
        return 4
    r.use_deny_terms(r.load_deny_terms(args.deny_terms))
    try:
        with files.locked(queue):
            raw = files.read_jsonl(queue)
            rows = [r.redact(row, fq.ROW_SPEC, f"$queue[{i}]") for i, row in enumerate(raw)]
            report = file_rows(
                rows,
                github=GitHub(run),
                apply=args.apply,
                max_new=args.max,
                daily_max=args.daily_max,
                today=files.jst_date(now),
                stop_file=stop_file,
                save=lambda rows: files.write_jsonl(queue, rows),
            )
    except r.RedactionError as exc:
        reason = files.scrub_paths(exc)
        print(f"filer: queue failed validation, nothing filed: {reason}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print(f"filer: {files.scrub_paths(exc)}", file=sys.stderr)
        return 2
    log_line(log, report, now)
    print(json.dumps(report.summary(), ensure_ascii=False, indent=2))
    if report.halted:
        print("filer: halted by stop switch", file=sys.stderr)
        return 4
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
