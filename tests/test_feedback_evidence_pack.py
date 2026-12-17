"""Evidence pack: six measures, unknown stays unknown, no identifiers, stop switch."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from hardshell.feedback import evidence_pack as ep
from hardshell.feedback import filer
from hardshell.feedback import redact as r

NOW = datetime(2026, 12, 20, 3, 0, 0, tzinfo=UTC)
STOP_FILE_AT_IMPORT = filer.STOP_FILE


@pytest.fixture(autouse=True)
def default_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The always-checked default stop file, moved into tmp_path for the test."""
    path = tmp_path / "default-hardshell-ops.STOP"
    monkeypatch.setattr(filer, "STOP_FILE", path)
    monkeypatch.delenv(filer.STOP_ENV, raising=False)
    return path


def score(day: str, case_ids: list[str]) -> tuple[datetime, dict]:
    moment = datetime.fromisoformat(f"{day}T00:00:00+00:00")
    record = {
        "schema": "hardshell.rsi-score/v0",
        "generated_at": f"{day}T00:00:00Z",
        "scores": {"cases": {"case_status": dict.fromkeys(case_ids, "potentially_affected")}},
    }
    return moment, record


CASES = [
    {
        "case_id": "c1",
        "advisory_id": "CVE-2026-1111",
        "asset_id": "web-1.example.com/app",
        "advisory_published_at": "2026-12-01T00:00:00Z",
        "ai_review": {"status": "needs_review", "jev": {"choice": "review"}},
    },
    {
        "case_id": "c2",
        "advisory_id": "CVE-2026-2222",
        "asset_id": "db-7",
        "ai_review": {"status": "deferred", "reason": "evidence_incomplete"},
    },
    {
        "case_id": "c4",
        "advisory_id": "CVE-2026-4444",
        "asset_id": "web-1.example.com/app",
        "advisory_published_at": "2026-12-01T00:00:00Z",
    },
    {
        "case_id": "c5",
        "advisory_id": "CVE-2026-5555",
        "asset_id": "web-1.example.com/app",
        "advisory_published_at": "2026-11-30T00:00:00Z",
    },
]
TIMED = ["c1", "c4", "c5"]


def done(advisory: str, verified: str) -> dict:
    return {
        "schema_version": 1,
        "advisory_id": advisory,
        "asset_id": "web-1.example.com/app",
        "status": "completed",
        "verified_at": verified,
        "after": {"image_digest": "sha256:" + "a" * 64},
    }


EARLY_WARNING = {
    "generated_at": "2026-12-19T22:00:00Z",
    "cases": CASES,
    "ai_budget_usage": [
        {"provider": "jev", "monthly": {"calls": 44, "nano_usd_reserved": 121_110_528}},
        {"provider": "llm", "monthly": {"calls": 67, "nano_usd_reserved": 0}},
    ],
}
RECEIPTS = [
    {
        "schema_version": 1,
        "advisory_id": "CVE-2026-1111",
        "asset_id": "web-1.example.com/app",
        "status": "completed",
        "verified_at": "2026-12-04T00:00:00Z",
        "after": {"image_digest": "sha256:" + "a" * 64},
    },
    {
        "schema_version": 1,
        "advisory_id": "CVE-2026-2222",
        "asset_id": "db-7",
        "status": "failed",
        "approved_at": "2026-12-05T00:00:00Z",
        "verified_at": None,
    },
    {"schema_version": 1, "status": "completed", "verified_at": "2026-11-02T00:00:00Z"},
    done("CVE-2026-4444", "2026-12-03T12:00:00Z"),
    done("CVE-2026-5555", "2026-12-05T00:00:00Z"),
]
LABELS = [
    {"date": "2026-12-08", "label": "real"},
    {"date": "2026-12-08", "label": "real"},
    {"date": "2026-12-08", "label": "real"},
    {"date": "2026-12-09", "label": "not_real"},
    {"date": "2026-12-09", "label": "real_unreachable"},
    {"date": "2026-12-09", "label": "unknown"},
    {"date": "2026-11-30", "label": "not_real"},
]
SELFEVAL = [{"date": f"2026-12-{d:02d}", "manual": 1, "asks": 2} for d in range(9, 16)]


def full_pack() -> dict:
    return ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=RECEIPTS,
        scores=[score("2026-12-02", TIMED), score("2026-12-03", [*TIMED, "c2"])],
        early_warning=EARLY_WARNING,
        labels=LABELS,
        selfeval=SELFEVAL,
    )


def test_all_six_measures_with_data() -> None:
    pack = full_pack()
    m = pack["measures"]
    assert m["verified_defense_outcomes"] == {"value": 0.75, "verified": 3, "total": 4}
    # Whole hours: 24, 24 and 48 h to detect; 48, 36 and 72 h to remediate.
    assert m["mttd_hours"] == {"value": 24, "max": 48, "sample": 3}
    assert m["mttr_hours"] == {"value": 48, "max": 72, "sample": 3}
    # real_unreachable and unknown leave the rate; November is outside the period.
    assert m["false_positive_rate"] == {"value": 0.25, "not_real": 1, "labelled": 4}
    assert m["cost_per_case_usd"] == {"value": 0.121111, "usd_reserved": 0.121111, "cases": 1}
    assert m["owner_burden_per_week"] == {"value": 21.0, "exceptions": 21, "days_recorded": 7}
    assert pack["coverage"] == {"known": 6, "total": 6, "share": 1.0}
    assert pack["period"] == {"month": "2026-12", "start": "2026-12-01", "end": "2026-12-20"}
    assert pack["signing"] == {"status": "unsigned"}


def test_no_identifier_leaves_the_host() -> None:
    text = json.dumps(full_pack())
    for leak in ("web-1", "db-7", "sha256", "CVE-2026-1111", "c1", "evidence_incomplete"):
        assert leak not in text


def test_missing_sources_stay_unknown_never_good() -> None:
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=None,
        scores=[],
        early_warning=None,
        labels=None,
        selfeval=None,
    )
    gaps = {name: m for name, m in pack["measures"].items()}
    assert all(m["value"] == "unknown" for m in gaps.values())
    assert gaps["verified_defense_outcomes"]["gap"] == "no_receipt_source"
    assert gaps["mttd_hours"]["gap"] == "no_case_history"
    assert gaps["false_positive_rate"]["gap"] == "no_label_source"
    assert gaps["cost_per_case_usd"]["gap"] == "no_budget_source"
    assert gaps["owner_burden_per_week"]["gap"] == "no_selfeval_source"
    assert pack["coverage"] == {"known": 0, "total": 6, "share": 0.0}


def test_empty_sources_are_unknown_not_zero() -> None:
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=[],
        scores=[score("2026-12-02", ["c1"])],
        early_warning={**EARLY_WARNING, "cases": [CASES[1]]},
        labels=[{"date": "2026-12-01", "label": "unknown"}],
        selfeval=SELFEVAL[:3],
    )
    m = pack["measures"]
    assert m["verified_defense_outcomes"] == {"value": "unknown", "gap": "no_receipt_in_period"}
    assert m["false_positive_rate"] == {"value": "unknown", "gap": "no_label_in_period"}
    assert m["cost_per_case_usd"] == {"value": "unknown", "gap": "no_case_with_ai_review"}
    assert m["owner_burden_per_week"] == {"value": "unknown", "gap": "fewer_than_7_days_recorded"}
    assert m["mttd_hours"] == {"value": "unknown", "gap": "no_advisory_publication_time"}
    assert m["mttr_hours"]["value"] == "unknown"


def test_remediated_case_is_found_through_the_local_index() -> None:
    # c1, c4 and c5 were fixed, so the latest early-warning report no longer lists them.
    index = ep.update_case_index({}, CASES)
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=RECEIPTS,
        scores=[score("2026-12-02", TIMED)],
        early_warning={**EARLY_WARNING, "cases": [CASES[1]]},
        labels=None,
        selfeval=None,
        case_index=index,
    )
    assert pack["measures"]["mttr_hours"] == {"value": 48, "max": 72, "sample": 3}
    assert pack["measures"]["mttd_hours"]["sample"] == 3


def test_skipped_or_deferred_providers_are_not_reviews() -> None:
    skipped = {
        "case_id": "c3",
        "ai_review": {
            "status": "needs_review",
            "jev": {"status": "deferred", "reason": "monthly_budget_exhausted"},
            "llm": {"status": "skipped", "reason": "llm_unavailable"},
        },
    }
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=None,
        scores=[],
        early_warning={**EARLY_WARNING, "cases": [skipped, CASES[1]]},
        labels=None,
        selfeval=None,
    )
    assert pack["measures"]["cost_per_case_usd"] == {
        "value": "unknown",
        "gap": "no_case_with_ai_review",
    }


def test_budget_counters_of_the_previous_utc_month_are_unknown() -> None:
    # 2026-12-01 05:00 JST is still November in UTC, where the budget ledger counts.
    early = {**EARLY_WARNING, "generated_at": "2026-11-30T20:00:00Z"}
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=None,
        scores=[],
        early_warning=early,
        labels=None,
        selfeval=None,
    )
    assert pack["measures"]["cost_per_case_usd"]["gap"] == "budget_month_differs"


def test_budget_of_another_month_is_unknown() -> None:
    pack = ep.build_pack(
        month="2026-11",
        now=NOW,
        receipts=None,
        scores=[],
        early_warning=EARLY_WARNING,
        labels=None,
        selfeval=None,
    )
    assert pack["measures"]["cost_per_case_usd"] == {
        "value": "unknown",
        "gap": "budget_month_differs",
    }
    assert pack["period"]["end"] == "2026-11-30"


def test_pack_spec_rejects_extra_or_bad_fields() -> None:
    pack = full_pack()
    with pytest.raises(r.RedactionError, match="unknown_field"):
        r.redact({**pack, "host": "web-1"}, ep.PACK_SPEC)
    bad = json.loads(json.dumps(pack))
    bad["measures"]["mttd_hours"] = {"value": "unknown", "gap": "probe to 10.0.0.1 failed"}
    with pytest.raises(r.RedactionError):
        r.redact(bad, ep.PACK_SPEC)
    bad = json.loads(json.dumps(pack))
    bad["signing"] = {"status": "signed", "key": "SHA256:abc"}
    with pytest.raises(r.RedactionError):
        r.redact(bad, ep.PACK_SPEC)


def test_canonical_bytes_are_stable() -> None:
    pack = full_pack()
    first = ep.canonical_bytes(pack)
    assert first == ep.canonical_bytes(json.loads(json.dumps(pack)))
    assert b" " not in first
    assert json.loads(first) == pack


def test_main_writes_pack_and_canonical_bytes(tmp_path: Path, capsys) -> None:
    receipts = tmp_path / "receipts"
    receipts.mkdir()
    for i, receipt in enumerate(RECEIPTS):
        (receipts / f"{i}.json").write_text(json.dumps(receipt))
    (receipts / "broken.json").write_text("{")
    ew = tmp_path / "early-warning.json"
    ew.write_text(json.dumps(EARLY_WARNING))
    out = tmp_path / "out"
    canon = tmp_path / "sign" / "pack.bytes"
    args = ["--month", "2026-12", "--receipts", str(receipts), "--early-warning", str(ew)]
    args += ["--out", str(out), "--canonical-out", str(canon)]
    args += ["--case-index", str(tmp_path / "idx" / "case-index.json")]
    assert ep.main(args, now=NOW, stop_file=tmp_path / "STOP") == 0
    index = json.loads((tmp_path / "idx" / "case-index.json").read_text())
    assert set(index) == {"c1", "c2", "c4", "c5"}
    assert (tmp_path / "idx" / "case-index.json").stat().st_mode & 0o777 == 0o600
    written = out / "evidence-pack-2026-12.json"
    pack = json.loads(written.read_text())
    assert written.stat().st_mode & 0o777 == 0o600
    assert pack["measures"]["verified_defense_outcomes"]["total"] == 4
    assert canon.read_bytes() == ep.canonical_bytes(pack)
    assert json.loads(capsys.readouterr().out) == pack


def test_main_stops_on_stop_switch(tmp_path: Path, capsys) -> None:
    stop = tmp_path / "STOP"
    stop.write_text("")
    out = tmp_path / "out"
    args = ["--month", "2026-12", "--out", str(out), "--early-warning", str(tmp_path / "x")]
    args += ["--case-index", str(tmp_path / "idx.json")]
    assert ep.main(args, now=NOW, stop_file=stop) == 4
    assert not (tmp_path / "idx.json").exists()
    assert not out.exists()
    assert "halted by stop switch" in capsys.readouterr().err


def test_default_stop_file_is_the_shared_one() -> None:
    assert Path("/etc/aoifuture/hardshell-ops.STOP") == STOP_FILE_AT_IMPORT


@pytest.mark.parametrize("month", ["2027-01", "2026-1", "x"])
def test_main_rejects_bad_or_future_month(tmp_path: Path, month: str) -> None:
    args = ["--month", month, "--case-index", str(tmp_path / "i.json")]
    assert ep.main(args, now=NOW, stop_file=tmp_path / "S") == 2


def test_main_refuses_production_output(tmp_path: Path) -> None:
    args = ["--out", "/var/lib/hardshell-shared", "--early-warning", str(tmp_path / "x")]
    args += ["--case-index", str(tmp_path / "i.json")]
    assert ep.main(args, now=NOW, stop_file=tmp_path / "S") == 2


def test_schema_file_lists_the_same_measures_and_gaps() -> None:
    root = Path(__file__).resolve().parents[1]
    schema = json.loads((root / "schemas" / "evidence-pack.v0.schema.json").read_text())
    assert schema["properties"]["schema"]["const"] == ep.SCHEMA
    assert set(schema["properties"]["measures"]["required"]) == set(ep.MEASURES)
    assert set(schema["$defs"]["unknown"]["properties"]["gap"]["enum"]) == set(ep.GAPS)


def test_durations_are_whole_hours_and_unknown_below_three_cases() -> None:
    assert ep._duration([1.4 * 3600, 1.6 * 3600, 30 * 60]) == {"value": 1, "max": 2, "sample": 3}
    assert ep._duration([3600.0, 7200.0]) == {"value": "unknown", "gap": "sample_below_3"}
    pack = ep.build_pack(
        month="2026-12",
        now=NOW,
        receipts=RECEIPTS,
        scores=[score("2026-12-02", ["c1", "c4"])],
        early_warning=EARLY_WARNING,
        labels=None,
        selfeval=None,
    )
    assert pack["measures"]["mttd_hours"] == {"value": "unknown", "gap": "sample_below_3"}
    assert pack["measures"]["mttr_hours"] == {"value": "unknown", "gap": "sample_below_3"}


def test_an_extra_stop_file_also_halts(tmp_path: Path) -> None:
    stop = tmp_path / "custom.STOP"
    stop.write_text("")
    args = ["--early-warning", str(tmp_path / "x"), "--case-index", str(tmp_path / "i.json")]
    assert ep.main([*args, "--stop-file", str(stop)], now=NOW) == 4


def test_default_stop_file_halts_even_with_another_stop_file(
    tmp_path: Path, default_stop: Path
) -> None:
    default_stop.write_text("")
    ew = tmp_path / "early-warning.json"
    ew.write_text(json.dumps(EARLY_WARNING))
    out = tmp_path / "out"
    canon = tmp_path / "canon.bytes"
    args = ["--month", "2026-12", "--early-warning", str(ew), "--out", str(out)]
    args += ["--canonical-out", str(canon), "--case-index", str(tmp_path / "i.json")]
    args += ["--stop-file", str(tmp_path / "elsewhere.STOP")]
    assert ep.main(args, now=NOW) == 4
    # Nothing published, nothing written.
    assert not out.exists()
    assert not canon.exists()
    assert not (tmp_path / "i.json").exists()


def test_halted_output_names_no_path(tmp_path: Path, capsys) -> None:
    stop = tmp_path / "STOP"
    stop.write_text("")
    args = ["--month", "2026-12", "--out", str(tmp_path / "out")]
    assert ep.main(args, now=NOW, stop_file=stop) == 4
    seen = capsys.readouterr()
    assert str(tmp_path) not in seen.out + seen.err


def test_main_default_case_index_is_next_to_the_packs_not_in_an_unwritable_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """Under hardshell-job@.service only the data dir is writable (ProtectSystem=strict)
    and ~/feedback is not: with no --case-index the run used to die with exit 2."""
    blocker = tmp_path / "home"
    blocker.write_text("not a directory")  # any write below it fails, even as root
    monkeypatch.setattr(ep.files, "DEFAULT_HOME", blocker / "feedback")
    ew = tmp_path / "early-warning.json"
    ew.write_text(json.dumps(EARLY_WARNING))
    out = tmp_path / "data" / "feedback" / "evidence"
    args = ["--month", "2026-12", "--early-warning", str(ew), "--out", str(out)]
    assert ep.main(args, now=NOW, stop_file=tmp_path / "STOP") == 0
    index = out / "case-index.json"
    assert set(json.loads(index.read_text())) == {"c1", "c2", "c4", "c5"}
    assert index.stat().st_mode & 0o777 == 0o600
    capsys.readouterr()
    # Not a pack: upstream metrics only read evidence-pack-YYYY-MM.json.
    assert sorted(p.name for p in out.iterdir()) == [
        "case-index.json",
        "evidence-pack-2026-12.json",
    ]


def test_main_without_out_still_uses_the_home_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(ep.files, "DEFAULT_HOME", tmp_path / "feedback")
    ew = tmp_path / "early-warning.json"
    ew.write_text(json.dumps(EARLY_WARNING))
    args = ["--month", "2026-12", "--early-warning", str(ew)]
    assert ep.main(args, now=NOW, stop_file=tmp_path / "STOP") == 0
    assert (tmp_path / "feedback" / "case-index.json").exists()
    capsys.readouterr()
