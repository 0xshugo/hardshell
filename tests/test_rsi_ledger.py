"""RSI improvement ledger: format validator and the seeded docs/rsi/ledger.jsonl."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "rsi" / "ledger.jsonl"
_spec = importlib.util.spec_from_file_location(
    "rsi_validate_ledger", ROOT / "scripts" / "rsi" / "validate_ledger.py"
)
assert _spec and _spec.loader
vl = importlib.util.module_from_spec(_spec)
sys.modules["rsi_validate_ledger"] = vl
_spec.loader.exec_module(vl)

SHA_A = "a" * 40
SHA_B = "b" * 40


def entry(event: str = "proposed", **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "rsi-20261204-001",
        "date": "2026-12-04",
        "event": event,
        "change": "class: rules. Tighten a threshold",
        "targets_score": ["section 1.1 Alert false-alarm rate: down"],
        "baseline": "unknown",
        "evidence": ["PR #1"],
        "guard_scores": ["No missed detection"],
        "risk_class": "low",
        "reduces_detection": False,
        "status": event,
        "approver": "" if event == "proposed" else "shugo; Orca item 1",
        "rollback": "git revert by PR",
        "links": {
            "pr": "#1",
            "commit": SHA_A if event == "adopted" else "",
            "linear": "",
            "orca_item": "",
        },
    }
    base.update(overrides)
    return base


def text(*entries: dict[str, Any]) -> str:
    return "".join(json.dumps(e) + "\n" for e in entries)


def errors_of(*entries: dict[str, Any]) -> list[str]:
    return vl.validate_text(text(*entries))


def lifecycle(**overrides: Any) -> list[dict[str, Any]]:
    return [entry(e, **overrides) for e in ("proposed", "approved", "adopted")]


# --- the real ledger ---


def test_repo_ledger_is_valid():
    assert vl.validate_file(LEDGER) == []


def test_repo_ledger_has_three_events_for_each_seeded_change():
    lines = [json.loads(line) for line in LEDGER.read_text().splitlines()]
    events: dict[str, list[str]] = {}
    for obj in lines:
        events.setdefault(obj["id"], []).append(obj["event"])
    assert events == {
        "rsi-20261204-001": ["proposed", "approved", "adopted"],
        "rsi-20261204-002": ["proposed", "approved", "adopted"],
        "rsi-20261204-003": ["proposed", "approved", "adopted"],
        "rsi-20261205-001": ["proposed", "approved", "adopted"],
        "rsi-20261205-002": ["proposed", "approved", "adopted"],
        "rsi-20261215-001": ["proposed"],
        "rsi-20261215-002": ["proposed"],
        "rsi-20261216-001": ["proposed"],
    }


def test_repo_ledger_states_reduces_detection_honestly():
    by_id = {}
    for line in LEDGER.read_text().splitlines():
        obj = json.loads(line)
        by_id[obj["id"]] = obj
    assert by_id["rsi-20261204-001"]["reduces_detection"] is True
    assert "Orca item 62" in by_id["rsi-20261204-001"]["approver"]
    assert by_id["rsi-20261204-001"]["risk_class"] == "high"  # section 4: reduces detection
    assert all(by_id[i]["reduces_detection"] is False for i in by_id if i != "rsi-20261204-001")
    assert by_id["rsi-20261205-001"]["links"]["orca_item"] == "59"
    assert by_id["rsi-20261204-003"]["links"]["orca_item"] == ""


def test_repo_ledger_adopted_lines_carry_merge_commits():
    for line in LEDGER.read_text().splitlines():
        obj = json.loads(line)
        if obj["event"] == "adopted":
            commits = obj["links"]["commit"].split(",")
            prs = obj["links"]["pr"].split(",")
            assert len(commits) == len(prs)
            assert all(len(c) == 40 for c in commits)
    lines = [json.loads(line) for line in LEDGER.read_text().splitlines()]
    adopted = {obj["links"]["pr"] for obj in lines if obj["event"] == "adopted"}
    assert adopted == {"#81", "#82,#83,#84", "#78", "#79", "#80"}


def test_repo_ledger_feedback_loop_entry_is_proposed():
    lines = [json.loads(line) for line in LEDGER.read_text().splitlines()]
    entry = [obj for obj in lines if obj["id"] == "rsi-20261215-002"]
    assert [obj["event"] for obj in entry] == ["proposed"]
    assert entry[0]["risk_class"] == "medium"
    assert entry[0]["reduces_detection"] is False
    assert entry[0]["approver"] == ""
    assert entry[0]["links"]["orca_item"] == "115"


def test_repo_ledger_has_no_secrets_or_hosts():
    content = LEDGER.read_text().lower()
    for needle in ("token", "password", "webhook", "api_key", "secret", "bearer", "@"):
        assert needle not in content


# --- accepted shapes ---


def test_a_complete_lifecycle_is_valid():
    assert errors_of(*lifecycle()) == []


def test_baseline_may_be_a_structured_value():
    baseline = {"value": 0.4, "window": "7d", "n": 12, "source": "alerts"}
    assert errors_of(entry(baseline=baseline)) == []


def test_interleaved_ids_are_valid():
    other = {"id": "rsi-20261205-001"}
    lines = [
        entry("proposed"),
        entry("proposed", **other),
        entry("approved"),
        entry("approved", **other),
    ]
    assert errors_of(*lines) == []


def test_rejected_and_rolled_back_paths():
    assert errors_of(entry("proposed"), entry("rejected")) == []
    after_adoption = [*lifecycle(), entry("rolled_back"), entry("approved")]
    assert errors_of(*after_adoption) == []


# --- line level problems ---


def test_empty_file_and_missing_final_newline():
    assert vl.validate_text("") == ["ledger is empty"]
    assert any("end with a newline" in e for e in vl.validate_text(json.dumps(entry())))


def test_blank_line_and_invalid_json_and_non_object():
    good = json.dumps(entry()) + "\n"
    assert any("blank line" in e for e in vl.validate_text(good + "\n"))
    assert any("not valid JSON" in e for e in vl.validate_text(good + "{oops}\n"))
    assert any("not a JSON object" in e for e in vl.validate_text(good + "[1]\n"))


def test_duplicate_keys_are_rejected():
    raw = json.dumps(entry())[:-1] + ', "event": "adopted"}\n'
    assert any("duplicate key" in e for e in vl.validate_text(raw))


@pytest.mark.parametrize("field", vl.FIELDS)
def test_every_required_field_is_enforced(field):
    bad = entry()
    del bad[field]
    errors = errors_of(bad)
    assert any("missing fields" in e and field in e for e in errors)


def test_unknown_fields_are_rejected():
    assert any("unknown fields: note" in e for e in errors_of(entry(note="x")))


@pytest.mark.parametrize(
    "bad_id",
    [
        "rsi-2026124-001",
        "rsi-20261204-01",
        "rsi-20261204-0001",
        "RSI-20261204-001",
        "rsi-20261304-001",
        "rsi-20261232-001",
        "rsi-20260230-001",
        "20261204-001",
        "",
        None,
        5,
    ],
)
def test_id_format(bad_id):
    assert any("id " in e for e in errors_of(entry(id=bad_id)))


@pytest.mark.parametrize(
    "bad_date", ["2026-12-4", "2026-13-01", "2026-02-30", "20261204", "", None]
)
def test_date_format(bad_date):
    assert any("date must be" in e for e in errors_of(entry(date=bad_date)))


@pytest.mark.parametrize("event", ["merged", "Proposed", "", None, ["proposed"]])
def test_event_must_be_in_the_allowed_set(event):
    assert any("event must be one of" in e for e in errors_of(entry(event=event)))


def test_all_allowed_events_are_the_spec_set():
    assert set(vl.EVENTS) == {
        "proposed",
        "approved",
        "rejected",
        "adopted",
        "rolled_back",
        "abandoned",
    }


def test_status_must_equal_the_event():
    assert any("must equal the line's event" in e for e in errors_of(entry(status="adopted")))
    assert any("status must be one of" in e for e in errors_of(entry(status="merged")))


@pytest.mark.parametrize("value", ["true", "True", 1, 0, None, "false", ""])
def test_reduces_detection_must_be_a_json_boolean(value):
    assert any("reduces_detection must be" in e for e in errors_of(entry(reduces_detection=value)))


@pytest.mark.parametrize("value", [True, False])
def test_reduces_detection_accepts_booleans(value):
    assert errors_of(entry(reduces_detection=value)) == []


@pytest.mark.parametrize("value", ["urgent", "", None, "LOW"])
def test_risk_class(value):
    assert any("risk_class" in e for e in errors_of(entry(risk_class=value)))


@pytest.mark.parametrize(
    "change", ["Tighten a threshold", "class: other. x", "", None, ["class: rules"]]
)
def test_change_must_name_a_section_3_class(change):
    assert any("change must be" in e for e in errors_of(entry(change=change)))


@pytest.mark.parametrize("cls", ["rules", "reporting", "scan"])
def test_change_accepts_each_class(cls):
    assert errors_of(entry(change=f"class: {cls}. Something")) == []


@pytest.mark.parametrize("field", ["targets_score", "guard_scores", "evidence"])
@pytest.mark.parametrize("value", [[], "text", [""], [1], None])
def test_list_fields_need_non_empty_string_lists(field, value):
    assert any(field in e for e in errors_of(entry(**{field: value})))


@pytest.mark.parametrize("value", ["", "  ", None, {}, 0, []])
def test_baseline_must_not_be_empty(value):
    assert any("baseline" in e for e in errors_of(entry(baseline=value)))


def test_rollback_must_not_be_empty():
    assert any("rollback" in e for e in errors_of(entry(rollback=" ")))


# --- approver and links ---


def test_approver_empty_until_approved():
    assert any("empty on a proposed" in e for e in errors_of(entry("proposed", approver="shugo")))
    approved = errors_of(entry("proposed"), entry("approved", approver=""))
    assert any("approver must be set on an approved" in e for e in approved)
    adopted = errors_of(entry("proposed"), entry("approved"), entry("adopted", approver=" "))
    assert any("approver must be set on an adopted" in e for e in adopted)


def test_links_shape():
    bad = entry()
    bad["links"] = {"pr": "#1"}
    assert any("exactly the keys" in e for e in errors_of(bad))
    bad = entry()
    bad["links"] = "#1"
    assert any("links must be an object" in e for e in errors_of(bad))
    bad = entry()
    bad["links"]["pr"] = 81
    assert any("links.pr must be a string" in e for e in errors_of(bad))


@pytest.mark.parametrize("pr", ["81", "#", "#81, #82", "PR #81", "https://x/pull/1"])
def test_pr_link_format(pr):
    bad = entry()
    bad["links"]["pr"] = pr
    assert any("links.pr has an invalid format" in e for e in errors_of(bad))


@pytest.mark.parametrize("commit", ["abc1234", "G" * 40, "a" * 39, f"{SHA_A}, {SHA_B}"])
def test_commit_link_format(commit):
    bad = entry()
    bad["links"]["commit"] = commit
    assert any("links.commit has an invalid format" in e for e in errors_of(bad))


def test_multiple_prs_and_commits_are_comma_separated():
    event = entry("adopted")
    event["links"]["pr"] = "#1,#2"
    event["links"]["commit"] = f"{SHA_A},{SHA_B}"
    assert errors_of(entry("proposed"), entry("approved"), event) == []


def test_orca_item_is_a_number_or_empty():
    bad = entry()
    bad["links"]["orca_item"] = "item 62"
    assert any("links.orca_item" in e for e in errors_of(bad))
    ok = entry()
    ok["links"]["orca_item"] = "62"
    assert errors_of(ok) == []


def test_adopted_needs_pr_and_commit():
    for key in ("pr", "commit"):
        events = lifecycle()
        events[2]["links"][key] = ""
        assert any(f"needs links.{key}" in e for e in errors_of(*events))


# --- history ---


def test_first_event_must_be_proposed():
    assert any("cannot go from None to approved" in e for e in errors_of(entry("approved")))


def test_adopted_requires_approved_first():
    assert any(
        "from proposed to adopted" in e for e in errors_of(entry("proposed"), entry("adopted"))
    )


def test_terminal_events_end_the_history():
    after_rejected = errors_of(entry("proposed"), entry("rejected"), entry("approved"))
    assert any("from rejected to approved" in e for e in after_rejected)
    after_abandoned = errors_of(entry("proposed"), entry("abandoned"), entry("proposed"))
    assert any("from abandoned to proposed" in e for e in after_abandoned)


def test_duplicate_event_is_rejected():
    assert any(
        "from proposed to proposed" in e for e in errors_of(entry("proposed"), entry("proposed"))
    )


def test_dates_must_not_go_back():
    events = lifecycle()
    events[1]["date"] = "2026-12-03"
    assert any("date goes back" in e for e in errors_of(*events))


def test_reduces_detection_and_change_are_fixed_per_id():
    events = lifecycle()
    events[2]["reduces_detection"] = True
    assert any("changed reduces_detection" in e for e in errors_of(*events))
    events = lifecycle()
    events[1]["change"] = "class: scan. Something else"
    assert any("changed change" in e for e in errors_of(*events))


def test_history_is_not_checked_across_different_ids():
    other = entry("proposed", id="rsi-20261204-002")
    assert errors_of(entry("proposed"), other) == []


def test_validation_does_not_mutate_input():
    events = lifecycle()
    snapshot = copy.deepcopy(events)
    errors_of(*events)
    assert events == snapshot


# --- CLI ---


def test_cli_exit_codes(tmp_path, capsys):
    good = tmp_path / "good.jsonl"
    good.write_text(text(*lifecycle()))
    bad = tmp_path / "bad.jsonl"
    bad.write_text(text(entry("adopted")))

    assert vl.main([str(good)]) == 0
    assert "ok" in capsys.readouterr().out
    assert vl.main([str(bad)]) == 1
    assert "cannot go from None to adopted" in capsys.readouterr().out
    assert vl.main([str(tmp_path / "missing.jsonl")]) == 2
    assert vl.main(["a", "b"]) == 2
    assert vl.main([]) == 0  # default path is the repo ledger
