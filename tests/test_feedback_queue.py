"""Feedback-queue generator: signals from local records, redacted rows, merge and fail closed."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from hardshell.feedback import feedback_queue as fq
from hardshell.feedback import redact as r

NOW = datetime(2026, 12, 15, 1, 0, 0, tzinfo=UTC)
RELEASE = ("v0.1.0", datetime(2026, 11, 29, 3, 0, 0, tzinfo=UTC))


def score_record(day: str, **scores: object) -> dict:
    base = {
        "alert_volume": {
            "last_7d": {
                "by_alert": [
                    {
                        "alertname": "HardshellAIUnavailable",
                        "severity": "warning",
                        "series": 2,
                        "episodes": 11,
                        "firing_seconds": 497400,
                    },
                    {
                        "alertname": "HardshellFeedGaps",
                        "severity": "warning",
                        "series": 1,
                        "episodes": 1,
                        "firing_seconds": 600,
                    },
                    {
                        # A host-specific name that is not a HardShell alert.
                        "alertname": "web-1.example.com down",
                        "severity": "critical",
                        "series": 1,
                        "episodes": 9,
                        "firing_seconds": 9000,
                    },
                ]
            }
        },
        "case_reversal_rate": {
            "flagged_cases": 38,
            "reversed_by_reason": {"distro_backport_fixed": 2, "made up reason /home/x": 1},
        },
        "scanner_silent_failure_cross_check": {
            "daily": {
                "suspects": [
                    {"scanner": "grype", "previous": 120, "current": 0},
                    {"scanner": "db-container-7", "previous": 5, "current": 0},
                ]
            },
            "weekly": {"value": "unknown", "gap": "no earlier record"},
        },
        "ai_readiness_share": {
            "last_7d": {
                "jev": {"runs": 364, "ready_runs": 147, "share": 0.4038},
                "llm": {"runs": 364, "ready_runs": 300, "share": 0.82},
            }
        },
    }
    base.update(scores)
    return {
        "schema": "hardshell.rsi-score/v0",
        "generated_at": f"{day}T22:00:00Z",
        "scores": base,
    }


def write_scores(directory: Path, records: dict[str, dict]) -> None:
    directory.mkdir()
    for stamp, record in records.items():
        (directory / f"rsi-score-{stamp}.json").write_text(json.dumps(record), encoding="utf-8")


SELFEVAL = [
    {"date": "2026-11-28", "manual": 2, "asks": 3, "asks_unneeded": 1, "owner_roundtrips_3plus": 1},
    {"date": "2026-11-29", "manual": 0, "asks": 1, "asks_unneeded": 0, "owner_roundtrips_3plus": 0},
    {"date": "2026-12-13", "manual": 0, "asks": 3, "missed_proactive": 1, "burden": "自由記述"},
    {"date": "not a date", "manual": 99},
]

PRS = [
    {"number": 64, "title": "fix(opsd): early", "mergedAt": "2026-11-28T10:00:00Z"},
    {"number": 111, "title": "fix(opsd): a", "mergedAt": "2026-12-12T10:00:00Z"},
    {"number": 118, "title": "fix(opsd): b", "mergedAt": "2026-12-14T01:00:00Z"},
    {"number": 119, "title": "fix(opsd): c", "mergedAt": "2026-12-14T02:00:00Z"},
    {"number": 120, "title": "feat(opsd): d", "mergedAt": "2026-12-14T03:00:00Z"},
    {"number": 121, "title": "fix(unknownscope): e", "mergedAt": "2026-12-14T03:00:00Z"},
    {"number": "x", "title": "fix(opsd): bad", "mergedAt": "2026-12-14T03:00:00Z"},
]


def run(tmp_path: Path, existing=None, **kwargs) -> fq.Result:
    result = fq.Result(rows=[])
    scores = kwargs.pop("scores", [("2026-12-14", score_record("2026-12-14"))])
    return fq.generate(
        existing=existing or [],
        scores=scores,
        selfeval=kwargs.pop("selfeval", SELFEVAL),
        prs=kwargs.pop("prs", PRS),
        alerts=kwargs.pop("alerts", None),
        release=kwargs.pop("release", RELEASE),
        now=NOW,
        result=result,
    )


def by_signal(result: fq.Result) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for row in result.rows:
        out.setdefault(row["signal"], []).append(row)
    return out


def test_signals_become_rows_with_destinations(tmp_path: Path) -> None:
    result = run(tmp_path)
    rows = by_signal(result)
    chronic = rows["chronic_alert"]
    assert [row["evidence"]["alertname"] for row in chronic] == ["HardshellAIUnavailable"]
    # Chronic alerts show the host's live posture: private repository only.
    assert chronic[0]["proposed_destination"] == "business-issue"
    assert chronic[0]["labels"] == ["ops-origin"]
    assert chronic[0]["status"] == "proposed"
    assert "11 times in 7 days" in chronic[0]["redacted_summary"]

    assert rows["case_reversal"][0]["evidence"] == {
        "reason": "distro_backport_fixed",
        "reversed": 2,
        "flagged": 38,
    }
    silent = rows["scanner_silent_failure"]
    assert [row["evidence"]["scanner"] for row in silent] == ["grype"]
    assert silent[0]["labels"] == ["ops-origin", "missed-detection"]
    assert silent[0]["proposed_destination"] == "business-issue"
    ai = rows["ai_unavailable"]
    assert [row["evidence"]["provider"] for row in ai] == ["jev"]
    assert ai[0]["proposed_destination"] == "business-issue"
    assert rows["case_reversal"][0]["proposed_destination"] == "community-issue"

    burden = rows["owner_burden"]
    assert len(burden) == 1  # November is over; December is still running
    assert burden[0]["proposed_destination"] == "business-issue"
    assert burden[0]["evidence"] == {
        "month": "2026-11",
        "manual": 2,
        "asks": 4,
        "asks_unneeded": 1,
        "roundtrips_3plus": 1,
        "days_recorded": 2,
    }
    missed = rows["missed_proactive"][0]
    assert missed["proposed_destination"] == "weekly-review"
    assert missed["status"] == "held"
    assert "自由記述" not in json.dumps(result.rows, ensure_ascii=False)

    friction = rows["install_friction"][0]
    assert friction["evidence"] == {"scope": "opsd", "prs": [111, 118, 119]}
    assert friction["labels"] == ["ops-origin", "install-friction"]
    assert friction["proposed_destination"] == "community-issue"
    assert "#111, #118, #119" in friction["redacted_summary"]

    fixes = {row["evidence"]["pr"]: row for row in rows["unreleased_fix"]}
    assert set(fixes) == {111, 118, 119, 121}  # #64 is older than the tag
    assert all(row["status"] == "held" for row in fixes.values())


def test_rejected_values_are_dropped_and_counted(tmp_path: Path) -> None:
    result = run(tmp_path)
    assert result.rejected == {
        "chronic_alert:alert_name": 1,
        "case_reversal:reason": 1,
        "scanner_silent_failure:scanner": 1,
    }
    text = json.dumps(result.rows)
    for leak in ("web-1", "/home/x", "db-container-7"):
        assert leak not in text


def test_every_row_passes_the_row_spec_and_text_check(tmp_path: Path) -> None:
    for row in run(tmp_path).rows:
        assert r.redact(row, fq.ROW_SPEC) == row
        r.check_text(row["title"])
        r.check_text(row["redacted_summary"])


def test_rows_merge_by_dedupe_key_and_keep_status(tmp_path: Path) -> None:
    older = [("2026-12-10", score_record("2026-12-10")), ("2026-12-14", score_record("2026-12-14"))]
    first = run(tmp_path, scores=older)
    chronic = by_signal(first)["chronic_alert"][0]
    assert chronic["first_seen"] == "2026-12-10"
    assert chronic["last_seen"] == "2026-12-14"

    chronic["status"] = "filed"
    chronic["issue"] = {"repo": "business", "number": 130}
    chronic["filed_at"] = "2026-12-14"
    later = score_record("2026-12-15")
    later["scores"]["alert_volume"]["last_7d"]["by_alert"][0]["episodes"] = 20
    second = run(tmp_path, existing=first.rows, scores=[("2026-12-15", later)])
    again = by_signal(second)["chronic_alert"]
    assert len(again) == 1
    assert again[0]["status"] == "filed"
    assert again[0]["issue"] == {"repo": "business", "number": 130}
    assert again[0]["last_seen"] == "2026-12-15"
    # A filed row keeps the text that was filed.
    assert "11 times" in again[0]["redacted_summary"]
    assert second.added == 0


def test_release_marks_held_fixes_released(tmp_path: Path) -> None:
    first = run(tmp_path)
    release = ("v0.2.0", datetime(2026, 12, 14, 2, 30, tzinfo=UTC))
    second = run(tmp_path, existing=first.rows, release=release)
    status = {row["evidence"]["pr"]: row["status"] for row in by_signal(second)["unreleased_fix"]}
    assert status == {111: "released", 118: "released", 119: "released", 121: "held"}


def test_tampered_queue_stops_the_run(tmp_path: Path) -> None:
    rows = run(tmp_path).rows
    rows[0] = {**rows[0], "hostname": "web-1"}
    with pytest.raises(r.RedactionError, match="unknown_field"):
        run(tmp_path, existing=rows)
    rows = run(tmp_path).rows
    rows[0] = {**rows[0], "redacted_summary": "leaked 203.0.113.9"}
    with pytest.raises(r.RedactionError):
        run(tmp_path, existing=rows)


def test_unfiled_text_is_always_rerendered_from_evidence(tmp_path: Path) -> None:
    rows = run(tmp_path).rows
    original = rows[0]["redacted_summary"]
    rows[0] = {**rows[0], "redacted_summary": "Customer Acme has an unpaid balance."}
    again = run(tmp_path, existing=rows).rows
    assert again[0]["redacted_summary"] == original
    with pytest.raises(r.RedactionError, match="text_not_from_template"):
        fq.check_row(rows[0])


def test_held_row_takes_a_grown_count_on_the_same_day(tmp_path: Path) -> None:
    first = run(tmp_path, selfeval=SELFEVAL)
    more = [*SELFEVAL, {"date": "2026-12-12", "missed_proactive": 2}]  # same ISO week
    second = run(tmp_path, existing=first.rows, selfeval=more)
    missed = by_signal(second)["missed_proactive"]
    assert len(missed) == 1
    assert missed[0]["evidence"] == {"missed": 3}
    assert "3 item(s)" in missed[0]["redacted_summary"]


def test_release_by_ancestry_beats_timestamps(tmp_path: Path) -> None:
    prs = [
        # merged before the tag time but not in the tag (release cut from an older commit)
        {
            "number": 118,
            "title": "fix(opsd): b",
            "mergedAt": "2026-11-20T00:00:00Z",
            "mergeCommit": {"oid": "a" * 40},
        },
        # merged after the tag time but contained in it
        {
            "number": 119,
            "title": "fix(opsd): c",
            "mergedAt": "2026-12-01T00:00:00Z",
            "mergeCommit": {"oid": "b" * 40},
        },
        # no merge commit known: falls back to time
        {"number": 120, "title": "fix(opsd): d", "mergedAt": "2026-11-20T00:00:00Z"},
    ]
    inside = {"a" * 40: False, "b" * 40: True}
    result = fq.Result(rows=[])
    fq.generate(
        existing=[],
        scores=[],
        selfeval=[],
        prs=prs,
        alerts=None,
        release=RELEASE,
        now=NOW,
        result=result,
        contains=inside.get,
    )
    held = {row["evidence"]["pr"] for row in by_signal(result)["unreleased_fix"]}
    assert held == {118}


def test_alerts_file_is_summarised_like_score_report(tmp_path: Path) -> None:
    base = int(NOW.timestamp()) - 86400
    response = {
        "data": {
            "result": [
                {
                    "metric": {"alertname": "HardshellScannerFailed", "severity": "critical"},
                    # three separate runs of two samples, 300 s apart
                    "values": [[base + t, "1"] for t in (0, 300, 5000, 5300, 9000, 9300)],
                }
            ]
        }
    }
    result = run(tmp_path, scores=[], selfeval=[], prs=[], alerts=response)
    rows = by_signal(result)["chronic_alert"]
    assert rows[0]["evidence"]["episodes_7d"] == 3
    assert rows[0]["evidence"]["severity"] == "critical"


def test_alert_episodes_are_counted_per_series(tmp_path: Path) -> None:
    base = int(NOW.timestamp()) - 3600
    series = [
        {
            "metric": {"alertname": "HardshellFeedGaps", "severity": "warning", "i": str(i)},
            "values": [[base, "1"], [base + 300, "1"]],
        }
        for i in range(3)
    ]
    summary = fq.summarize_alerts({"data": {"result": series}}, NOW)
    assert summary["by_alert"][0]["episodes"] == 3


def test_alert_samples_outside_the_last_seven_days_are_ignored() -> None:
    now = int(NOW.timestamp())
    old = now - 8 * 86400
    series = [
        {
            "metric": {"alertname": "HardshellFeedGaps", "severity": "warning"},
            "values": [[old, "1"], [old + 300, "1"], [now - 600, "1"], [now + 600, "1"]],
        },
        {
            "metric": {"alertname": "HardshellFeedGaps", "severity": "critical"},
            "values": [[old, "1"]],
        },
    ]
    summary = fq.summarize_alerts({"data": {"result": series}}, NOW)
    assert summary["by_alert"] == [
        {
            "alertname": "HardshellFeedGaps",
            "severity": "warning",
            "episodes": 1,
            "firing_seconds": 300,
        }
    ]


def test_missed_proactive_rows_are_per_iso_week() -> None:
    rows = [
        {"date": "2026-12-12", "missed_proactive": 1},  # 2026-W50 (Saturday)
        {"date": "2026-12-13", "missed_proactive": 2},  # 2026-W50 (Sunday)
        {"date": "2026-12-14", "missed_proactive": 4},  # 2026-W51 (Monday)
    ]
    signals = [s for s in fq.selfeval_signals(rows, NOW) if s.signal == "missed_proactive"]
    assert [(s.key_parts, s.seen, s.evidence) for s in signals] == [
        (("2026-W50",), "2026-12-13", {"missed": 3}),
        (("2026-W51",), "2026-12-14", {"missed": 4}),
    ]
    later = fq.selfeval_signals(rows[1:], NOW)
    w50 = [s for s in later if s.key_parts == ("2026-W50",)]
    assert w50[0].evidence == {"missed": 2}


def test_row_missing_a_template_field_is_a_redaction_error(tmp_path: Path) -> None:
    rows = run(tmp_path, selfeval=SELFEVAL).rows
    row = next(row for row in rows if "missed" in row["evidence"])
    broken = {**row, "evidence": {}}
    with pytest.raises(r.RedactionError):
        fq.check_row(broken)


def test_main_writes_the_queue_0600_and_refuses_production(tmp_path: Path, capsys) -> None:
    scores = tmp_path / "scores"
    write_scores(scores, {"20261214": score_record("2026-12-14")})
    selfeval = tmp_path / "selfeval.jsonl"
    selfeval.write_text("".join(json.dumps(row) + "\n" for row in SELFEVAL), encoding="utf-8")
    prs = tmp_path / "prs.json"
    prs.write_text(json.dumps(PRS), encoding="utf-8")
    queue = tmp_path / "out" / "feedback-queue.jsonl"
    args = ["--queue", str(queue), "--scores", str(scores), "--selfeval", str(selfeval)]
    args += ["--merged-prs", str(prs), "--repo", str(tmp_path / "no-repo")]
    assert fq.main(args, now=NOW) == 0
    assert queue.stat().st_mode & 0o777 == 0o600
    rows = [json.loads(line) for line in queue.read_text().splitlines()]
    assert rows and all(row["schema"] == fq.SCHEMA for row in rows)
    summary = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert "release tag: none found" in summary["gaps"]
    # Without a tag every merged fix is unreleased.
    assert {row["evidence"]["pr"] for row in rows if row["signal"] == "unreleased_fix"} == {
        64,
        111,
        118,
        119,
        121,
    }

    # Re-running is idempotent.
    before = queue.read_text()
    assert fq.main(args, now=NOW) == 0
    assert queue.read_text() == before

    assert fq.main(["--queue", "/var/lib/hardshell-shared/q.jsonl"], now=NOW) == 2


def test_main_dry_run_writes_nothing(tmp_path: Path, capsys) -> None:
    queue = tmp_path / "q.jsonl"
    prs = tmp_path / "prs.json"
    prs.write_text(json.dumps(PRS), encoding="utf-8")
    args = ["--queue", str(queue), "--merged-prs", str(prs), "--dry-run"]
    assert fq.main([*args, "--repo", str(tmp_path)], now=NOW) == 0
    assert not queue.exists()
    out = capsys.readouterr().out.splitlines()
    assert all(json.loads(line)["schema"] == fq.SCHEMA for line in out)


def test_main_refuses_to_rewrite_a_bad_queue(tmp_path: Path) -> None:
    queue = tmp_path / "q.jsonl"
    queue.write_text(json.dumps({"schema": fq.SCHEMA, "note": "x"}) + "\n", encoding="utf-8")
    before = queue.read_text()
    assert fq.main(["--queue", str(queue), "--repo", str(tmp_path)], now=NOW) == 3
    assert queue.read_text() == before


def test_latest_release_reads_tags(tmp_path: Path) -> None:
    class Done:
        def __init__(self, stdout: str) -> None:
            self.stdout = stdout

    calls = []

    def fake(cmd, **_kw):
        calls.append(cmd)
        if "tag" in cmd:
            return Done("v0.2.0\nv0.1.0\nnightly\n")
        return Done("2026-12-31T10:00:00+09:00\n")

    tag, moment = fq.latest_release(tmp_path, run=fake)
    assert tag == "v0.2.0"
    assert moment == datetime(2026, 12, 31, 1, 0, tzinfo=UTC)


def test_every_row_takes_its_signals_fixed_route(tmp_path: Path) -> None:
    for row in run(tmp_path).rows:
        destination, labels = fq.ROUTES[row["signal"]]
        assert row["proposed_destination"] == destination
        assert row["labels"] == list(labels)
        assert fq.check_row(row) == row


@pytest.mark.parametrize("signal", ["chronic_alert", "missed_proactive", "ai_unavailable"])
def test_edited_destination_and_status_are_refused(tmp_path: Path, signal: str) -> None:
    rows = run(tmp_path).rows
    row = next(row for row in rows if row["signal"] == signal)
    edited = {
        **row,
        "proposed_destination": "community-issue",
        "labels": ["ops-origin"],
        "status": "proposed",
    }
    with pytest.raises(r.RedactionError, match="route_not_from_signal"):
        fq.check_row(edited)
    # The generator puts an unfiled row back on its fixed route.
    again = run(tmp_path, existing=[edited if x is row else x for x in rows]).rows
    fixed = next(x for x in again if x["dedupe_key"] == row["dedupe_key"])
    assert fixed["proposed_destination"] == fq.ROUTES[signal][0]
    assert fq.check_row(fixed) == fixed


def test_status_must_fit_the_destination(tmp_path: Path) -> None:
    row = by_signal(run(tmp_path))["missed_proactive"][0]
    with pytest.raises(r.RedactionError, match="status_not_for_destination"):
        fq.check_row({**row, "status": "proposed"})


def test_public_signal_naming_the_stack_goes_private() -> None:
    assert fq.route("case_reversal", {"reason": "distro_backport_fixed"})[0] == "community-issue"
    assert fq.route("case_reversal", {"reason": "coolify_proxy_exposed"})[0] == "business-issue"
    assert fq.route("install_friction", {"scope": "opsd", "prs": [1]})[0] == "community-issue"


def test_public_rows_wait_seven_days_unless_the_fix_is_merged() -> None:
    reversal = {"signal": "case_reversal", "first_seen": "2026-12-10"}
    assert not fq.public_ready(reversal, "2026-12-16")
    assert fq.public_ready(reversal, "2026-12-17")
    friction = {"signal": "install_friction", "first_seen": "2026-12-15"}
    assert fq.public_ready(friction, "2026-12-15")
