"""RSI upstream review records (spec section 1.5): fake git and gh, unknown never zero."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rsi" / "upstream_metrics.py"
_spec = importlib.util.spec_from_file_location("rsi_upstream_metrics", SCRIPT)
assert _spec and _spec.loader
um = importlib.util.module_from_spec(_spec)
sys.modules["rsi_upstream_metrics"] = um
_spec.loader.exec_module(um)

NOW = datetime(2026, 12, 15, 0, 0, tzinfo=UTC)


def row(status: str, repo: str | None, number: int | None, first: str, filed: str | None):
    return {
        "status": status,
        "issue": {"repo": repo, "number": number} if repo else None,
        "first_seen": first,
        "filed_at": filed,
    }


ROWS = [
    row("filed", "community", 130, "2026-12-01", "2026-12-02"),
    row("filed", "community", 131, "2026-12-03", "2026-12-10"),
    row("duplicate", "community", 90, "2026-11-20", None),
    row("filed", "business", 12, "2026-11-01", "2026-12-12"),
    row("proposed", None, None, "2026-12-14", None),
]


class Fake:
    """git and gh answers for a repo with tags v0.1.0 (11-29) and v0.2.0 (12-31)."""

    def __init__(
        self, *, gh_fails: bool = False, tags: str = "v0.2.0\nv0.1.0\n", gh_stderr: str = "auth"
    ) -> None:
        self.gh_fails = gh_fails
        self.gh_stderr = gh_stderr
        self.tags = tags
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **_kw):
        self.calls.append(cmd)
        ok = lambda out: subprocess.CompletedProcess(cmd, 0, out, "")  # noqa: E731
        if cmd[0] == "git":
            args = cmd[3:]
            if args[:2] == ["tag", "--list"]:
                return ok(self.tags)
            if args[:2] == ["log", "-1"]:
                return ok(
                    {"v0.2.0": "2026-12-31T00:00:00Z", "v0.1.0": "2026-11-29T00:00:00Z"}[args[-1]]
                )
            if args[0] == "merge-base":
                commit, tag = args[2], args[3]
                inside = {"v0.2.0": {"c130", "c90"}, "v0.1.0": set()}[tag]
                return subprocess.CompletedProcess(cmd, 0 if commit in inside else 1, "", "")
            if args[0] == "log":
                return ok(
                    "2026-12-14T00:00:00+00:00 feat(x): y (#120)\n"
                    "2026-12-05T00:00:00+00:00 fix(opsd): z (#90)\n"
                    "2026-12-01T00:00:00+00:00 fix: older (#80)\n"
                )
        if cmd[0] == "gh":
            if self.gh_fails:
                return subprocess.CompletedProcess(cmd, 1, "", self.gh_stderr)
            if cmd[1] == "api":
                # Like gh 2.45: `issue view --json closedByPullRequestsReferences` is not
                # available, the closing PRs only come from GraphQL.
                number = cmd[-1].split("=")[1]
                closed = {
                    "130": [{"number": 140, "mergeCommit": {"oid": "c130"}}],
                    "90": [{"number": 95, "mergeCommit": {"oid": "c90"}}],
                    "131": [],
                }[number]
                state = "OPEN" if number == "131" else "CLOSED"
                data = {"repository": {"issue": {"state": state,
                        "closedByPullRequestsReferences": {"nodes": closed}}}}  # fmt: skip
                return ok(json.dumps({"data": data}))
            kind, number = cmd[1], cmd[3]
            if "closedByPullRequestsReferences" in cmd[-1]:
                return subprocess.CompletedProcess(
                    cmd, 1, "", 'Unknown JSON field: "closedByPullRequestsReferences"\n'
                )
            if (
                kind == "issue"
                and "--repo" in cmd
                and cmd[cmd.index("--repo") + 1].endswith("business")
            ):
                return ok(json.dumps({"state": "CLOSED"}))
            if kind == "issue":
                closed = {"130": [{"number": 140}], "90": [{"number": 95}], "131": []}[number]
                state = "OPEN" if number == "131" else "CLOSED"
                return ok(json.dumps({"state": state, "closedByPullRequestsReferences": closed}))
            if kind == "pr":
                return ok(
                    json.dumps({"mergeCommit": {"oid": {"140": "c130", "95": "c90"}[number]}})
                )
        raise AssertionError(cmd)


def build(tmp_path: Path, rows=ROWS, fake: Fake | None = None, evidence: Path | None = None):
    queue = tmp_path / "q.jsonl"
    if rows is not None:
        queue.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return um.build_record(
        run=fake or Fake(), root=tmp_path, queue=queue, evidence=evidence, now=NOW
    )["records"]


def test_all_six_records(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "evidence-pack-2026-11.json").write_text("{}")
    pack = {"period": {"month": "2026-12"}, "coverage": {"known": 1, "total": 6, "share": 0.1667}}
    (evidence / "evidence-pack-2026-12.json").write_text(json.dumps(pack))
    rec = build(tmp_path, evidence=evidence)
    assert rec["ops_issues_filed"] == {
        "total": 3,
        "last_7d": 2,
        "by_repo": {"business": 1, "community": 2},
        "duplicates_found": 1,
        "proposed_waiting": 1,
    }
    assert rec["upstream_fixes_shipped"] == {"filed": 3, "shipped": 2, "latest_tag": "v0.2.0"}
    # 12-01 JST -> 12-31 and 11-20 JST -> 12-31
    assert rec["signal_to_release_days"] == {"median": 35.9, "max": 41.4, "sample": 2}
    assert rec["unreleased_fix_age_days"] == {
        "days": 14.0,
        "unreleased_fixes": 2,
        "since_tag": "v0.2.0",
    }
    assert rec["biz_requirements_raised"] == {"raised": 1, "decided": 1}
    assert rec["evidence_pack_coverage"] == {
        "month": "2026-12",
        "share": 0.1667,
        "known": 1,
        "total": 6,
    }


def test_missing_sources_are_unknown_not_zero(tmp_path: Path) -> None:
    rec = build(tmp_path, rows=None, fake=Fake(gh_fails=True, tags=""))
    for name in ("ops_issues_filed", "signal_to_release_days", "biz_requirements_raised"):
        assert rec[name]["value"] == "unknown", name
    assert rec["upstream_fixes_shipped"]["value"] == "unknown"
    assert rec["evidence_pack_coverage"] == {
        "value": "unknown",
        "gap": "no evidence pack directory",
    }


def test_gh_failure_makes_linked_records_unknown(tmp_path: Path) -> None:
    rec = build(tmp_path, fake=Fake(gh_fails=True))
    assert rec["upstream_fixes_shipped"]["value"] == "unknown"
    assert rec["signal_to_release_days"]["value"] == "unknown"
    assert rec["biz_requirements_raised"]["raised"] == 1
    assert rec["biz_requirements_raised"]["decided"]["value"] == "unknown"
    # Local records still work.
    assert rec["ops_issues_filed"]["total"] == 3


def test_gap_says_what_failed(tmp_path: Path) -> None:
    stderr = "gh: HTTP 401 reading /home/x/.config/gh/hosts.yml token ghp_abc123\nmore"
    rec = build(tmp_path, fake=Fake(gh_fails=True, gh_stderr=stderr))
    gap = rec["upstream_fixes_shipped"]["gap"]
    assert gap.startswith("issue or PR state unreadable: RuntimeError: gh api failed (exit 1)")
    assert "HTTP 401" in gap and "more" not in gap
    assert "/home" not in gap and "ghp_" not in gap
    assert rec["signal_to_release_days"]["gap"] == gap
    assert "RuntimeError: gh issue failed" in rec["biz_requirements_raised"]["decided"]["gap"]


def test_closing_prs_come_from_graphql_not_issue_view(tmp_path: Path) -> None:
    fake = Fake()
    rec = build(tmp_path, fake=fake)
    assert rec["upstream_fixes_shipped"]["shipped"] == 2
    gh = [c for c in fake.calls if c[0] == "gh" and "--repo" in c and c[1] == "issue"]
    assert all("closedByPullRequestsReferences" not in c[-1] for c in gh)


def test_no_tag_means_shipped_is_unknown(tmp_path: Path) -> None:
    rec = build(tmp_path, fake=Fake(tags=""))
    assert rec["upstream_fixes_shipped"] == {
        "filed": 3,
        "shipped": {"value": "unknown", "gap": "no release tag"},
    }


def test_main_writes_record_and_refuses_production(tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    args = ["--queue", str(tmp_path / "none"), "--repo", str(tmp_path), "--out", str(out)]
    assert um.main(args, run=Fake(), now=NOW) == 0
    written = out / "rsi-upstream-20261215.json"
    record = json.loads(written.read_text())
    assert record["schema"] == um.SCHEMA and record["kind"] == "review_record"
    assert written.stat().st_mode & 0o777 == 0o600
    capsys.readouterr()
    assert um.main(["--out", "/home/shugo/hardshell/x"], run=Fake(), now=NOW) == 2


def test_never_writes_to_github(tmp_path: Path) -> None:
    fake = Fake()
    build(tmp_path, fake=fake)
    for cmd in fake.calls:
        if cmd[0] == "gh":
            assert cmd[1] in ("api", "issue", "pr"), cmd
            if cmd[1] == "api":
                assert cmd[2] == "graphql" and not any("mutation" in a.lower() for a in cmd), cmd
            else:
                assert cmd[2] == "view", cmd
        else:
            assert cmd[3] in ("tag", "log", "merge-base"), cmd


ABSOLUTE_PATH = re.compile(r"(?<![\w./:~-])/[\w.-]+")


def test_output_carries_no_absolute_path(tmp_path: Path, capsys) -> None:
    """The daily loop must not pass host paths on: stdout and stderr hold none."""
    out = tmp_path / "out"
    args = ["--queue", str(tmp_path / "none"), "--repo", str(tmp_path), "--out", str(out)]
    assert um.main(args, run=Fake(), now=NOW) == 0
    seen = capsys.readouterr()
    assert (out / "rsi-upstream-20261215.json").exists()  # the file really was written
    assert "wrote rsi-upstream-20261215.json" in seen.err
    for text in (seen.out, seen.err):
        assert str(tmp_path) not in text
        assert not ABSOLUTE_PATH.search(text), text


def test_error_message_carries_no_absolute_path(tmp_path: Path, capsys) -> None:
    assert um.main(["--out", "/home/shugo/hardshell/x"], run=Fake(), now=NOW) == 2
    seen = capsys.readouterr()
    assert seen.err.startswith("upstream_metrics: refusing to write under production path")
    assert "/home/shugo/hardshell/x" not in seen.err
