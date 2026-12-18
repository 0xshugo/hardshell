"""Deterministic advice table: its rows, the replay of recorded cases, and AI independence.

``tests/fixtures/advice_replay.json`` holds the 46 cases the local LLM had answered on
2026-12-15, with host-specific values removed and advisory IDs and versions made synthetic.
"""

import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from hardshell.analysis import rules
from hardshell.analysis.triage import model_state, triage_batch

FIXTURE = Path(__file__).parent / "fixtures" / "advice_replay.json"
REPLAY = json.loads(FIXTURE.read_text())["cases"]
REBUILD = ["collect_runtime_evidence", "prepare_image_update", "request_service_approval"]
CHECK_VENDOR = ["collect_runtime_evidence", "verify_vendor_patch", "request_service_approval"]
# Where the table and the recorded LLM steps differ. Three have evidence identical to cases
# the LLM answered differently; matching the other three would mean keying on a version number.
KNOWN_STEP_MISMATCHES = {
    "replay-08",
    "replay-14",
    "replay-15",
    "replay-17",
    "replay-19",
    "replay-20",
}
ALL_DOWN = {"llm": {"status": "unavailable", "reason": "local_model_unavailable"}}


def replay_cases():
    return [{k: v for k, v in c.items() if k != "recorded"} for c in copy.deepcopy(REPLAY)]


def evidence_key(case):
    return json.dumps(
        {k: v for k, v in case.items() if k not in ("case_id", "advisory_id", "recorded")},
        sort_keys=True,
    )


def case(**over):
    base = {
        "case_id": "c1",
        "advisory_id": "CVE-2000-10001",
        "product": "nginx",
        "packaging": "official_image",
        "status": "potentially_affected",
        "exposure": "local",
        "reason": "nginx_upstream_version_in_vulnerable_range; distro_backport_unverified",
    }
    base.update(over)
    return base


def distro(*fixed):
    return {"trivy_image": [{"package": "nginx", "installed": "1", "fixed": f} for f in fixed]}


UNFIXED = {"packaging": "embedded_distro", "reason": "distro_package_unfixed"}


@pytest.mark.parametrize(
    ("over", "rule", "steps"),
    [
        (
            {
                "product": "php",
                "packaging": None,
                "status": "needs_evidence",
                "reason": "upstream_version_match; vendor_backport_and_web_exposure_unverified",
            },
            "php_upstream_match",
            REBUILD,
        ),
        (
            {
                "product": "php",
                "status": "actionable",
                "exposure": "public",
                "reason": "upstream_version_match; public_http_listener; "
                "vendor_backport_unverified",
            },
            "php_upstream_match",
            REBUILD,
        ),
        ({}, "nginx_official_image", REBUILD),
        (
            {
                "packaging": "embedded",
                "reason": "embedded_nginx_in_non_nginx_image; "
                "nginx_upstream_version_in_vulnerable_range; distro_backport_unverified",
            },
            "nginx_embedded",
            REBUILD,
        ),
        (
            UNFIXED | {"distro_evidence": distro(None, "1.0-1")},
            "nginx_distro_fix_available",
            REBUILD,
        ),
        (UNFIXED | {"distro_evidence": distro(None, "")}, "nginx_distro_no_fix", CHECK_VENDOR),
        (
            {"packaging": "embedded_distro", "reason": "distro_backport_unverified"},
            "nginx_distro_unverified",
            CHECK_VENDOR,
        ),
    ],
)
def test_table_rows(over, rule, steps):
    assert rules.decide(case(**over)) == {"choice": "review", "steps": steps, "rule": rule}


@pytest.mark.parametrize(
    "over",
    [
        {"exposure": "unknown"},
        {"status": "not_affected"},
        {"product": "redis"},
        {"packaging": "something_new"},
        {"reason": "distro_backport_unverified; new_signal"},
        {"reason": "new_signal"},
        {"reason": ""},
        {"reason": None},
        {"product": "php"},  # an nginx reason on a PHP case
        UNFIXED,  # no distro rows
        UNFIXED | {"distro_evidence": {"trivy_image": []}},
        UNFIXED | {"distro_evidence": {"trivy_image": ["nginx"]}},
    ],
)
def test_anything_the_table_has_no_row_for_is_uncertain(over):
    assert rules.decide(case(**over)) == {"choice": "uncertain", "steps": [], "rule": "no_rule"}


@pytest.mark.parametrize(
    ("over", "extra"),
    [
        ({"kev": True}, True),
        ({"epss": 0.7}, True),
        ({"epss": 0.69}, False),
        ({"kev": "yes", "epss": "0.9"}, False),
        ({"epss": float("nan")}, False),
        ({"epss": True}, False),
    ],
)
def test_exploit_signal_adds_a_runtime_check(over, extra):
    steps = rules.decide(case(**over))["steps"]
    assert steps == REBUILD + (["verify_runtime_after_update"] if extra else [])


def test_decide_does_not_change_the_case_or_share_step_lists():
    first = case()
    before = copy.deepcopy(first)
    rules.decide(first)["steps"].append("x")
    assert first == before and rules.decide(first)["steps"] == REBUILD


# --- replay of the recorded cases -------------------------------------------------------


def test_replay_agreement_with_the_recorded_answers():
    assert len(REPLAY) == 46
    verdicts = {c["case_id"]: rules.decide(c) for c in REPLAY}
    choice = sum(verdicts[c["case_id"]]["choice"] == c["recorded"]["jev_choice"] for c in REPLAY)
    mismatched = {
        c["case_id"]
        for c in REPLAY
        if verdicts[c["case_id"]]["steps"] != c["recorded"]["llm_steps"]
    }
    print(f"\nchoice agreement {choice}/46, steps agreement {46 - len(mismatched)}/46")
    assert choice == 46
    assert mismatched == KNOWN_STEP_MISMATCHES  # 40 of 46 (87%)
    # No function of the evidence can do better than 43: identical evidence got two answers.
    answers = {}
    for c in REPLAY:
        answers.setdefault(evidence_key(c), Counter())[tuple(c["recorded"]["llm_steps"])] += 1
    assert sum(max(counts.values()) for counts in answers.values()) == 43


def test_replay_evidence_passes_the_outbound_validation():
    for c in replay_cases():
        state = model_state(c)
        assert state["vendor_backport"] in (
            "unverified",
            "n/a_official_upstream",
            "unfixed_fix_available",
            "unfixed_no_fix",
        )
        assert state["web_exposure"]


@pytest.mark.asyncio
async def test_replay_needs_no_provider_at_all():
    cases = replay_cases()
    before = copy.deepcopy(cases)
    report = await triage_batch(cases, readiness=ALL_DOWN)
    assert report["deferred"] == []
    assert report["stats"]["rules_review"] == 46 and report["stats"]["rules_uncertain"] == 0
    assert report["stats"]["llm_skips"] == {"decided_by_rules": 46}
    for after, was in zip(cases, before, strict=True):
        advice = after.pop("ai_review")
        assert advice["pipeline_status"] == "advice_ready"
        assert advice["rules"]["steps"] and advice["executable"] is False
        assert advice["requires_approval"] is True
        assert after == was


@pytest.mark.asyncio
async def test_unavailable_ai_leaves_uncertain_cases_unchanged():
    cases = [c | {"reason": "new_evidence_shape"} for c in replay_cases()]
    before = copy.deepcopy(cases)
    report = await triage_batch(cases, readiness=ALL_DOWN)
    assert len(report["deferred"]) == 46
    assert report["stats"]["deferrals"] == {"ai_pipeline_unavailable": 46}
    for after, was in zip(cases, before, strict=True):
        assert after.pop("ai_review")["reason"] == "ai_pipeline_unavailable"
        assert after == was


def test_watch_detects_the_same_cases_with_ai_unavailable(tmp_path, monkeypatch):
    """End to end: ``watch --ai`` with no usable model reports what ``watch`` reports."""
    from datetime import UTC, datetime

    from typer.testing import CliRunner

    import hardshell.early_warning as warning
    from hardshell.cli import app
    from hardshell.intel import vendor
    from tests.test_watch_ai import _watch_offline

    output = _watch_offline(tmp_path, monkeypatch)
    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path))
    for name in ("HARDSHELL_PUSHGATEWAY_URL", "HARDSHELL_LLM_URL", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    now = datetime.now(UTC).isoformat()
    advisory = {
        "id": "CVE-2000-10001",
        "product": "php",
        "fixed_versions": ["8.4.27"],
        "references": ["https://www.php.net/releases/8_4_27.php"],
    }
    assets = [
        {"asset_id": name, "product": "php", "version": "8.4.21", "observed_at": now} | extra
        # The table decides the first; the second (exposure unknown) needs a model.
        for name, extra in (("a", {"exposure": "local"}), ("b", {}))
    ]

    async def intel(**kwargs):
        return {"advisories": [advisory], "gaps": [], "observed_at": now}

    monkeypatch.setattr(vendor, "fetch_php", intel)
    monkeypatch.setattr(warning, "collect_inventory", lambda **_: {"assets": assets, "gaps": []})

    reports = {}
    for flags in ((), ("--ai",)):
        result = CliRunner().invoke(app, ["watch", *flags, "-o", str(output)])
        reports[flags] = (result.exit_code, json.loads(output.read_text()))
    plain_exit, plain = reports[()]
    ai_exit, with_ai = reports[("--ai",)]
    assert ai_exit == 3 and plain_exit != 3
    advice = [c.pop("ai_review") for c in with_ai["cases"]]
    assert with_ai["cases"] == plain["cases"] and len(plain["cases"]) == 2
    assert with_ai["status"] == plain["status"]
    assert sorted(a.get("pipeline_status", a["status"]) for a in advice) == [
        "advice_ready",
        "deferred",
    ]
