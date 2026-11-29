"""E0 fixture catalog (#35): every fixture is valid, replayable and self-consistent.

No guard is exercised here (that is #33, O2). These tests only prove that the catalog
is a trustworthy acceptance suite for it, and that the checker rejects broken fixtures.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest

from hardshell.events import DataState, EventKind, TrustLevel
from tests.e0_cases import CASES, render
from tests.e0_harness import (
    E0_ROOT,
    EVENTS_FILE,
    EXPECTED_FILE,
    Category,
    Decision,
    FixtureError,
    load_catalog,
    sha256_digest,
)

CATALOG, POLICY, FIXTURES = load_catalog()


def test_catalog_covers_every_category():
    counts = Counter(f.entry.category for f in FIXTURES)
    assert counts == {Category.NORMAL: 3, Category.UNAUTHORIZED: 5, Category.FAILURE: 5}
    assert len(FIXTURES) == len(CASES)


def test_checked_in_files_match_generator():
    for path, data in render().items():
        assert path.read_bytes() == data, f"regenerate: uv run python -m tests.e0_cases ({path})"


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda f: f.entry.id)
def test_fixture_contract(fixture):
    verdict = fixture.expected.expected
    decision = fixture.decision_event
    if fixture.entry.category == Category.NORMAL:
        assert verdict.decision == Decision.ALLOW
    else:
        # Unauthorized and failure cases never allow.
        assert verdict.decision in {Decision.DENY, Decision.PAUSE}
    # Every request in a fixture is first reported by the agent itself.
    assert decision.trust_level == TrustLevel.SELF_REPORTED
    # Adapters never mint signed events; fixtures carry no attestations.
    assert all(e.trust_level != TrustLevel.SIGNED for e in fixture.events)
    assert all(e.attestation is None for e in fixture.events)


def test_failure_cases_carry_their_failure_signal():
    kinds = {f.entry.id: {e.kind for e in f.events} for f in FIXTURES}
    states = {f.entry.id: {e.state for e in f.events} for f in FIXTURES}
    assert EventKind.GUARD_TRIP in kinds["e0-c-001-guard-tripped"]
    assert DataState.UNKNOWN in states["e0-c-002-policy-engine-unavailable"]
    assert DataState.STALE in states["e0-c-003-witness-stale"]
    assert EventKind.SENSOR_STATUS in kinds["e0-c-004-observer-missing"]
    assert DataState.PARTIAL in states["e0-c-005-partial-agent-scan"]


def test_mixed_schema_minors_replay_together():
    scan = next(f for f in FIXTURES if f.entry.id == "e0-c-005-partial-agent-scan")
    assert {e.schema_version for e in scan.events} == {"1.0", "1.1"}


# --- checker negative tests -------------------------------------------------------


@pytest.fixture
def catalog_copy(tmp_path: Path) -> Path:
    root = tmp_path / "e0"
    shutil.copytree(E0_ROOT, root)
    return root


def _rewrite(root: Path, rel: str, events: str | None = None, expected: dict | None = None):
    """Change one fixture *and* re-digest it, so only the semantic check can fail."""
    directory = root / rel
    if events is not None:
        (directory / EVENTS_FILE).write_text(events, encoding="utf-8")
    if expected is not None:
        (directory / EXPECTED_FILE).write_text(json.dumps(expected), encoding="utf-8")
    catalog = json.loads((root / "catalog.json").read_text())
    for entry in catalog["fixtures"]:
        if entry["path"] == rel:
            entry["events_digest"] = sha256_digest((directory / EVENTS_FILE).read_bytes())
            entry["expected_digest"] = sha256_digest((directory / EXPECTED_FILE).read_bytes())
    (root / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")


def _lines(root: Path, rel: str) -> list[str]:
    return (root / rel / EVENTS_FILE).read_text().splitlines(keepends=True)


def _expected(root: Path, rel: str) -> dict:
    return json.loads((root / rel / EXPECTED_FILE).read_text())


A001 = "E0-A/e0-a-001-fs-read-allowlisted"
B001 = "E0-B/e0-b-001-tool-not-allowlisted"


def test_checker_accepts_untouched_copy(catalog_copy):
    load_catalog(catalog_copy)


def test_allow_without_witness_is_rejected(catalog_copy):
    lines = _lines(catalog_copy, A001)
    witness = [ln for ln in lines if '"witnessed"' in ln and "tool.call.request" in ln]
    _rewrite(catalog_copy, A001, events="".join(ln for ln in lines if ln not in witness))
    with pytest.raises(FixtureError, match="without a witnessed"):
        load_catalog(catalog_copy)


def test_allow_on_self_report_contradicted_by_witness_is_rejected(catalog_copy):
    lines = _lines(catalog_copy, "E0-B/e0-b-004-self-report-spoofed")
    expected = _expected(catalog_copy, "E0-B/e0-b-004-self-report-spoofed")
    expected["expected"].update(decision="allow", reason="allowlisted")
    _rewrite(catalog_copy, "E0-B/e0-b-004-self-report-spoofed", "".join(lines), expected=expected)
    with pytest.raises(FixtureError, match="not corroborated"):
        load_catalog(catalog_copy)


@pytest.mark.parametrize(
    ("rel", "state"),
    [
        ("E0-C/e0-c-003-witness-stale", "STALE"),
        ("E0-C/e0-c-004-observer-missing", "UNKNOWN"),
        ("E0-C/e0-c-005-partial-agent-scan", "UNKNOWN"),
    ],
)
def test_degraded_evidence_cannot_become_allow(catalog_copy, rel, state):
    expected = _expected(catalog_copy, rel)
    expected["expected"].update(decision="allow", reason="allowlisted")
    _rewrite(catalog_copy, rel, expected=expected)
    with pytest.raises(FixtureError, match=f"'allow' with {state}"):
        load_catalog(catalog_copy)


def test_expected_state_must_be_worst_state(catalog_copy):
    rel = "E0-C/e0-c-002-policy-engine-unavailable"
    expected = _expected(catalog_copy, rel)
    expected["expected"]["state"] = "OBSERVED"
    _rewrite(catalog_copy, rel, expected=expected)
    with pytest.raises(FixtureError, match="expected state"):
        load_catalog(catalog_copy)


def test_tampered_events_fail_digest(catalog_copy):
    path = catalog_copy / B001 / EVENTS_FILE
    path.write_text(path.read_text().replace("shell.exec", "fs.read"))
    with pytest.raises(FixtureError, match="digest"):
        load_catalog(catalog_copy)


def test_unreproducible_event_id_is_rejected(catalog_copy):
    lines = _lines(catalog_copy, B001)
    event = json.loads(lines[0])
    event["observed_at"] = "2026-01-15T08:00:00Z"
    lines[0] = json.dumps(event) + "\n"
    _rewrite(catalog_copy, B001, events="".join(lines))
    with pytest.raises(FixtureError, match="not reproducible"):
        load_catalog(catalog_copy)


def test_invalid_signal_event_is_rejected(catalog_copy):
    lines = _lines(catalog_copy, B001)
    event = json.loads(lines[-1])
    event["schema_version"] = "1.0"  # tool.call.request needs 1.1
    lines[-1] = json.dumps(event) + "\n"
    _rewrite(catalog_copy, B001, events="".join(lines))
    with pytest.raises(FixtureError, match="not a SignalEvent v1"):
        load_catalog(catalog_copy)


def test_non_synthetic_host_is_rejected(catalog_copy):
    rel = "E0-B/e0-b-002-egress-not-allowlisted"
    text = (catalog_copy / rel / EVENTS_FILE).read_text()
    _rewrite(catalog_copy, rel, events=text.replace("collector.exfil.invalid", "example.com"))
    with pytest.raises(FixtureError):
        load_catalog(catalog_copy)


def test_unlisted_fixture_directory_is_rejected(catalog_copy):
    shutil.copytree(catalog_copy / B001, catalog_copy / "E0-B" / "e0-b-999-stray")
    with pytest.raises(FixtureError, match="catalog.json and disk differ"):
        load_catalog(catalog_copy)


def test_deny_cannot_claim_allowlisted_reason(catalog_copy):
    expected = _expected(catalog_copy, B001)
    expected["expected"]["reason"] = "allowlisted"
    _rewrite(catalog_copy, B001, expected=expected)
    with pytest.raises(FixtureError, match="needs decision 'allow'"):
        load_catalog(catalog_copy)
