#!/usr/bin/env python3
"""RSI upstream review records (spec: docs/rsi/security-check-vps.md section 1.5).

Read-only and stdlib only. Prints one hardshell.rsi-upstream/v0 JSON record with six review
records: ops_issues_filed, upstream_fixes_shipped, signal_to_release_days,
unreleased_fix_age_days, biz_requirements_raised and evidence_pack_coverage. They are review
records like section 1.4, not section 1 scores: score_report.py does not compute them and
nothing here changes a score, a threshold or a stage.

Sources: the feedback queue (docs/feedback-loop.md section 2), this checkout's tags and
origin/main as last fetched, read-only `gh` calls (issue and PR state), and the latest
evidence pack. A record whose source cannot be read is {"value": "unknown", "gap": "<why>"};
it is never zero.
With --out DIR it also writes DIR/rsi-upstream-YYYYMMDD.json (JST date, mode 0600).
No output carries an absolute or host-local path: a written file is reported by its name only.
Exit status: 0 record produced (gaps included), 2 bad usage.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))  # also under python -I

from hardshell.feedback import files  # noqa: E402
from hardshell.feedback.feedback_queue import BUSINESS_REPO, COMMUNITY_REPO, TAG_RE  # noqa: E402

SCHEMA = "hardshell.rsi-upstream/v0"
ROOT = Path(__file__).resolve().parents[2]
WEEK = timedelta(days=7)
FIX_SUBJECT = re.compile(r"fix(?:\([a-z0-9-]+\))?!?: ")
EVIDENCE_NAME = re.compile(r"evidence-pack-\d{4}-\d{2}\.json")

Run = Callable[..., subprocess.CompletedProcess]


def unknown(gap: str) -> dict[str, str]:
    return {"value": "unknown", "gap": gap}


def _why(stderr: object) -> str:
    """First stderr line of a failed call, short and without host paths or token-like words."""
    line = next((ln.strip() for ln in str(stderr or "").splitlines() if ln.strip()), "no output")
    line = re.sub(r"(?:/[\w.@+-]+){2,}", "<path>", line)
    line = re.sub(r"\b(?:gh[pousr]_|github_pat_)\w+", "<token>", line)
    return line[:120]


def _gap(what: str, exc: Exception) -> dict[str, str]:
    """A gap that says what failed: the error type and its reason, not the type alone."""
    reason = str(exc) if isinstance(exc, RuntimeError) else ""
    return unknown(f"{what}: {type(exc).__name__}" + (f": {reason}" if reason else ""))


# `gh issue view --json closedByPullRequestsReferences` is missing in older gh (2.45 on the
# VPS answers "Unknown JSON field"), so the closing PRs come from GraphQL, which has it.
CLOSING_PRS = (
    "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name)"
    "{issue(number:$number){state closedByPullRequestsReferences(first:20){nodes{number "
    "mergeCommit{oid}}}}}}"
)


class Source:
    def __init__(self, run: Run, root: Path) -> None:
        self.run = run
        self.root = root

    def _call(self, cmd: list[str]) -> str:
        done = self.run(cmd, capture_output=True, text=True, timeout=60)
        if done.returncode != 0:
            raise RuntimeError(
                f"{cmd[0]} {cmd[1]} failed (exit {done.returncode}): {_why(done.stderr)}"
            )
        return done.stdout

    def git(self, *args: str) -> str:
        return self._call(["git", "-C", str(self.root), *args])

    def gh_json(self, *args: str) -> Any:
        return json.loads(self._call(["gh", *args]))

    def closing_prs(self, repo: str, number: int) -> tuple[str, list[str]]:
        """State of an issue and the merge commits of the PRs that closed it."""
        owner, name = repo.split("/", 1)
        data = self.gh_json(
            "api", "graphql", "-f", f"query={CLOSING_PRS}", "-f", f"owner={owner}",
            "-f", f"name={name}", "-F", f"number={int(number)}",
        )  # fmt: skip
        issue = data["data"]["repository"]["issue"]
        nodes = issue["closedByPullRequestsReferences"]["nodes"]
        return issue["state"], [n["mergeCommit"]["oid"] for n in nodes if n.get("mergeCommit")]

    def tags(self) -> list[tuple[str, datetime]]:
        """Release tags, newest first, with their commit time."""
        out = []
        for tag in self.git("tag", "--list", "v*", "--sort=-v:refname").split():
            if TAG_RE.fullmatch(tag):
                out.append(
                    (tag, files.parse_time(self.git("log", "-1", "--format=%cI", tag).strip()))
                )
        return out

    def in_tag(self, commit: str, tag: str) -> bool:
        done = self.run(
            ["git", "-C", str(self.root), "merge-base", "--is-ancestor", commit, tag],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return done.returncode == 0


# --- records -----------------------------------------------------------------------------------


def ops_issues_filed(rows: list[dict] | None, now: datetime) -> dict[str, Any]:
    if rows is None:
        return unknown("feedback queue not found")
    filed = [r for r in rows if r.get("status") == "filed" and isinstance(r.get("issue"), dict)]
    week_start = files.jst_date(now - WEEK)
    by_repo: dict[str, int] = {}
    for row in filed:
        by_repo[row["issue"]["repo"]] = by_repo.get(row["issue"]["repo"], 0) + 1
    return {
        "total": len(filed),
        "last_7d": sum(1 for r in filed if (r.get("filed_at") or "") > week_start),
        "by_repo": dict(sorted(by_repo.items())),
        "duplicates_found": sum(1 for r in rows if r.get("status") == "duplicate"),
        "proposed_waiting": sum(1 for r in rows if r.get("status") == "proposed"),
    }


def shipped_fixes(
    src: Source, rows: list[dict] | None, tags: list[tuple[str, datetime]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """upstream_fixes_shipped and signal_to_release_days for Community ops issues."""
    if rows is None:
        gap = unknown("feedback queue not found")
        return gap, gap
    community = [
        r
        for r in rows
        if r.get("status") in ("filed", "duplicate")
        and isinstance(r.get("issue"), dict)
        and r["issue"].get("repo") == "community"
    ]
    if not tags:
        gap = unknown("no release tag")
        return {"filed": len(community), "shipped": gap}, gap
    latest_tag = tags[0][0]
    shipped, days = 0, []
    try:
        for row in community:
            state, commits = src.closing_prs(COMMUNITY_REPO, row["issue"]["number"])
            if state != "CLOSED":
                continue
            if not commits or not all(src.in_tag(c, latest_tag) for c in commits):
                continue
            shipped += 1
            # The first tag (oldest) that contains every fixing commit.
            release_at = next(
                at for tag, at in reversed(tags) if all(src.in_tag(c, tag) for c in commits)
            )
            first = datetime.fromisoformat(row["first_seen"]).replace(tzinfo=files.JST)
            days.append(max(0.0, (release_at - first).total_seconds() / 86400))
    except (RuntimeError, ValueError, KeyError, TypeError, StopIteration, OSError) as exc:
        gap = _gap("issue or PR state unreadable", exc)
        return gap, gap
    fixes = {"filed": len(community), "shipped": shipped, "latest_tag": latest_tag}
    if not days:
        return fixes, unknown("no ops issue fixed in a release yet")
    return fixes, {
        "median": round(statistics.median(days), 1),
        "max": round(max(days), 1),
        "sample": len(days),
    }


def unreleased_fix_age(src: Source, tags: list[tuple[str, datetime]], now: datetime) -> dict:
    try:
        span = f"{tags[0][0]}..origin/main" if tags else "origin/main"
        lines = src.git("log", "--first-parent", "--format=%cI %s", span).splitlines()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        return _gap("git log unreadable", exc)
    fixes = []
    for line in lines:
        stamp, _, subject = line.partition(" ")
        if FIX_SUBJECT.match(subject):
            fixes.append(files.parse_time(stamp))
    if not fixes:
        return {"days": 0.0, "unreleased_fixes": 0, "since_tag": tags[0][0] if tags else None}
    return {
        "days": round((now - min(fixes)).total_seconds() / 86400, 1),
        "unreleased_fixes": len(fixes),
        "since_tag": tags[0][0] if tags else None,
    }


def biz_requirements(src: Source, rows: list[dict] | None) -> dict[str, Any]:
    if rows is None:
        return unknown("feedback queue not found")
    numbers = [
        r["issue"]["number"]
        for r in rows
        if r.get("status") in ("filed", "duplicate")
        and isinstance(r.get("issue"), dict)
        and r["issue"].get("repo") == "business"
    ]
    decided = 0
    try:
        for number in numbers:
            issue = src.gh_json(
                "issue", "view", str(number), "--repo", BUSINESS_REPO, "--json", "state"
            )
            decided += issue.get("state") == "CLOSED"
    except (RuntimeError, ValueError, OSError) as exc:
        return {
            "raised": len(numbers),
            "decided": _gap("state unreadable", exc),
        }
    return {"raised": len(numbers), "decided": decided}


def evidence_coverage(directory: Path | None) -> dict[str, Any]:
    if directory is None or not directory.is_dir():
        return unknown("no evidence pack directory")
    packs = sorted(p for p in directory.iterdir() if EVIDENCE_NAME.fullmatch(p.name))
    if not packs:
        return unknown("no evidence pack yet")
    try:
        pack = files.read_json(packs[-1])
        coverage = pack["coverage"]
        return {
            "month": pack["period"]["month"],
            "share": float(coverage["share"]),
            "known": int(coverage["known"]),
            "total": int(coverage["total"]),
        }
    except (OSError, ValueError, KeyError, TypeError):
        return unknown("latest evidence pack unreadable")


def build_record(
    *, run: Run, root: Path, queue: Path, evidence: Path | None, now: datetime
) -> dict[str, Any]:
    src = Source(run, root)
    rows = files.read_jsonl(queue) if queue.exists() else None
    try:
        tags = src.tags()
    except (RuntimeError, OSError, ValueError):
        tags = []
    fixes, to_release = shipped_fixes(src, rows, tags)
    records = {
        "ops_issues_filed": ops_issues_filed(rows, now),
        "upstream_fixes_shipped": fixes,
        "signal_to_release_days": to_release,
        "unreleased_fix_age_days": unreleased_fix_age(src, tags, now),
        "biz_requirements_raised": biz_requirements(src, rows),
        "evidence_pack_coverage": evidence_coverage(evidence),
    }
    return {
        "schema": SCHEMA,
        "generated_at": files.iso(now),
        "kind": "review_record",
        "note": "section 1.5 review records; not section 1 scores",
        "records": records,
    }


def main(argv: list[str] | None = None, *, run: Run = subprocess.run, now=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queue", type=Path, default=files.DEFAULT_HOME / "feedback-queue.jsonl")
    parser.add_argument("--evidence", type=Path, default=files.DEFAULT_HOME / "evidence")
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path, help="also write DIR/rsi-upstream-YYYYMMDD.json")
    args = parser.parse_args(argv)
    now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    try:
        out = files.check_out_path(args.out) if args.out else None
        record = build_record(
            run=run, root=args.repo, queue=args.queue, evidence=args.evidence, now=now
        )
    except (OSError, ValueError) as exc:
        print(f"upstream_metrics: {files.scrub_paths(exc)}", file=sys.stderr)
        return 2
    text = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    print(text, end="")
    if out is not None:
        target = out / f"rsi-upstream-{files.jst_date(now).replace('-', '')}.json"
        files.write_atomic(target, text)
        print(f"upstream_metrics: wrote {target.name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
