"""Issue filer: turns redacted feedback-queue rows into GitHub issues (stdlib only).

Community rows go to 0xshugo/hardshell with their labels; business rows go to the private
0xshugo/hardshell-business (checked to be private before each run). Only the row's redacted
title and summary are sent, after one more redaction check. The filer:

- does nothing while the stop switch /etc/aoifuture/hardshell-ops.STOP exists (checked at
  start and before every issue), and logs that it was halted;
- is a dry run unless --apply is given;
- creates at most --max new issues per run (default 5);
- skips a row whose dedupe marker is already in an open issue (marks it ``duplicate``);
- sends only a row's title and summary, and only if they are exactly the template rendering
  of the row's validated evidence;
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

# Recorded in the delegation policy (owner decision 2026-12-15): keep these defaults.
STOP_FILE = Path("/etc/aoifuture/hardshell-ops.STOP")
DEFAULT_MAX = 5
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


def stop_engaged(path: Path = STOP_FILE) -> str | None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return f"{path} (uninspectable)"
    return str(path)


def issue_body(row: dict[str, Any]) -> str:
    body = (
        f"{row['redacted_summary']}\n\n"
        f"Signal: {row['signal']}. First seen: {row['first_seen']}. "
        f"Last seen: {row['last_seen']}.\n\n"
        "Filed automatically from HardShell operations feedback. The text is built from "
        "redacted counts and HardShell's own names only (docs/feedback-loop.md).\n\n"
        f"<!-- {MARKER.format(key=row['dedupe_key'])} -->\n"
    )
    return r.check_text(body)


@dataclass
class Report:
    dry_run: bool
    planned: list[dict[str, Any]] = field(default_factory=list)
    filed: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    halted: str | None = None

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def summary(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "halted": self.halted,
            "planned": self.planned,
            "filed": self.filed,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
            "errors": self.errors,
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

    def open_issue_with_marker(self, repo: str, key: str) -> int | None:
        marker = MARKER.format(key=key)
        out = self._gh(
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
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

    def create_issue(self, repo: str, title: str, body: str, labels: list[str]) -> int:
        args = ["issue", "create", "--repo", repo, "--title", title, "--body-file", "-"]
        for label in labels:
            args += ["--label", label]
        out = self._gh(*args, stdin=body)
        match = ISSUE_URL.search(out.strip())
        if not match:
            raise RuntimeError("gh issue create printed no issue URL")
        return int(match.group(1))


def file_rows(
    rows: list[dict[str, Any]],
    *,
    github: GitHub,
    apply: bool,
    max_new: int,
    today: str,
    stop_file: Path = STOP_FILE,
    save: Callable[[list[dict[str, Any]]], None] = lambda rows: None,
) -> Report:
    report = Report(dry_run=not apply)
    halted = stop_engaged(stop_file)
    if halted:
        report.halted = halted
        return report
    candidates = sorted(
        (
            row
            for row in rows
            if row["status"] == "proposed" and row["proposed_destination"] in DESTINATION_REPO
        ),
        key=lambda row: (row["first_seen"], row["dedupe_key"]),
    )
    private: dict[str, bool] = {}
    new = 0
    for row in candidates:
        if new >= max_new:
            report.skip("cap_reached")
            continue
        which = DESTINATION_REPO[row["proposed_destination"]]
        repo = REPOS[which]
        try:
            # Only the rendering of the row's validated evidence may be sent: a row whose
            # stored text differs (an edited queue) is skipped, never filed.
            fq.check_row(row)
            title = r.check_text(row["title"])
            body = issue_body(row)
        except r.RedactionError as exc:
            why = (
                "text_not_from_template"
                if "text_not_from_template" in str(exc)
                else "redaction_failed"
            )
            report.skip(why)
            continue
        labels = [label for label in row["labels"] if label in REPO_LABELS[which]]
        try:
            if which == "business":
                if which not in private:
                    private[which] = github.is_private(repo)
                if not private[which]:
                    report.skip("business_repo_not_private")
                    continue
            existing = github.open_issue_with_marker(repo, row["dedupe_key"])
            if existing is not None:
                report.duplicates.append({"key": row["dedupe_key"], "issue": existing})
                if apply:
                    row["status"] = "duplicate"
                    row["issue"] = {"repo": which, "number": existing}
                    save(rows)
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
            number = github.create_issue(repo, title, body, labels)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            # Stop at the first failure: a missing label or an auth problem hits every row.
            report.errors.append(f"{row['dedupe_key']}: {exc}")
            return report
        row["status"] = "filed"
        row["issue"] = {"repo": which, "number": number}
        row["filed_at"] = today
        save(rows)
        report.filed.append({**entry, "issue": number})
        new += 1
    return report


def log_line(path: Path, report: Report, now: datetime) -> None:
    entry = {
        "at": files.iso(now),
        "dry_run": report.dry_run,
        "halted": report.halted,
        "filed": [(f["repo"], f["issue"]) for f in report.filed],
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
    stop_file: Path = STOP_FILE,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queue", type=Path, default=files.DEFAULT_HOME / "feedback-queue.jsonl")
    parser.add_argument("--log", type=Path, default=files.DEFAULT_HOME / "filer.log")
    parser.add_argument("--max", type=int, default=DEFAULT_MAX, help="new issues per run")
    parser.add_argument("--apply", action="store_true", help="really create issues")
    parser.add_argument("--deny-terms", type=Path, default=r.DEFAULT_DENY_TERMS)
    args = parser.parse_args(argv)
    now = (now or datetime.now(UTC)).astimezone(UTC)
    if not 1 <= args.max <= HARD_MAX:
        print(f"filer: --max must be between 1 and {HARD_MAX}", file=sys.stderr)
        return 2
    try:
        queue = files.check_out_path(args.queue)
        log = files.check_out_path(args.log)
    except ValueError as exc:
        print(f"filer: {exc}", file=sys.stderr)
        return 2
    halted = stop_engaged(stop_file)
    if halted:
        report = Report(dry_run=not args.apply, halted=halted)
        log_line(log, report, now)
        print(f"filer: halted by stop switch {halted}; nothing done", file=sys.stderr)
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
                today=files.jst_date(now),
                stop_file=stop_file,
                save=lambda rows: files.write_jsonl(queue, rows),
            )
    except r.RedactionError as exc:
        print(f"filer: queue failed validation, nothing filed: {exc}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print(f"filer: {exc}", file=sys.stderr)
        return 2
    log_line(log, report, now)
    print(json.dumps(report.summary(), ensure_ascii=False, indent=2))
    if report.halted:
        print(f"filer: halted by stop switch {report.halted}", file=sys.stderr)
        return 4
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
