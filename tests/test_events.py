"""SignalEvent v1 (Autonomous Defense O0): schema, adapters, redaction, determinism."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from hardshell.adapters.base import EvidenceRecord, ResourceKind, ResourceRef
from hardshell.cli import app
from hardshell.events import (
    LATEST_SCHEMA_VERSION,
    SCHEMA_VERSION,
    Confidence,
    DataState,
    EventKind,
    EvidenceRef,
    ReportRef,
    SignalEvent,
    SignalSource,
    Subject,
    SubjectKind,
    TrustLevel,
    detect_report_kind,
    guard_status_events,
    json_schema,
    make_event,
    report_events,
    scan_report_events,
    schema_version_for,
    to_ndjson,
    watch_report_events,
)
from hardshell.models import Severity

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "events"
EMITTED = datetime(2026, 11, 29, 4, 0, tzinfo=UTC)


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _by_kind(events, kind):
    return [e for e in events if e.kind == kind]


# --- schema -----------------------------------------------------------------


def test_checked_in_schema_matches_model():
    checked_in = json.loads((ROOT / "schemas" / "signal-event.v1.schema.json").read_text())
    assert checked_in == json_schema(), "regenerate with: hardshell events schema"
    assert checked_in["$id"].endswith("signal-event.v1.schema.json")
    assert checked_in["additionalProperties"] is False
    states = checked_in["$defs"]["DataState"]["enum"]
    assert states == ["OBSERVED", "PARTIAL", "STALE", "UNKNOWN"]
    assert checked_in["$defs"]["TrustLevel"]["enum"] == ["self_reported", "witnessed", "signed"]


def _valid_payload() -> dict:
    event = make_event(
        source=SignalSource.SCANNER,
        source_component="trivy",
        subject=Subject(kind=SubjectKind.HOST, id="vps-test"),
        kind=EventKind.SCAN_FINDING,
        discriminator=["trivy", "CVE-2026-0001"],
        observed_at=EMITTED,
        emitted_at=EMITTED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        state=DataState.OBSERVED,
        trust_level=TrustLevel.WITNESSED,
        title="example",
    )
    return json.loads(event.model_dump_json())


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("state",), "SECURE"),
        (("trust_level",), "trusted"),
        (("schema_version",), "2.0"),
        (("observed_at",), "2026-11-29T04:00:00"),
        (("subject", "image_digest"), "sha256:nothex"),
        (("event_id",), "not-an-id"),
        (("unexpected",), 1),
        (("trust_level",), "signed"),  # signed without attestation = forged claim
    ],
)
def test_schema_rejects_invalid_events(path, value):
    payload = _valid_payload()
    target = payload
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        SignalEvent.model_validate(payload)


def test_valid_payload_and_version():
    event = SignalEvent.model_validate(_valid_payload())
    assert event.schema_version == SCHEMA_VERSION == "1.0"


MINOR_1_1_KINDS = ["tool.call.request", "egress.attempt", "secret.access", "policy.status"]


def test_1_0_event_still_parses_unchanged():
    """Additive 1.1: a 1.0 record (as a 1.0 producer wrote it) is still valid."""
    payload = _valid_payload()
    assert payload["schema_version"] == "1.0"
    event = SignalEvent.model_validate(payload)
    assert json.loads(event.model_dump_json()) == payload
    # The O0 adapters only emit 1.0 kinds, so their output stays 1.0.
    for name, kind in [("scan-report.json", "scan"), ("watch-report.json", "watch")]:
        for e in report_events(_load(name), kind, emitted_at=EMITTED):
            assert e.schema_version == "1.0"
            assert e.kind.value not in MINOR_1_1_KINDS


def test_1_0_kind_set_is_unchanged_prefix():
    kinds = json_schema()["$defs"]["EventKind"]["enum"]
    assert kinds[:8] == [
        "report.status",
        "scan.finding",
        "sensor.status",
        "watch.case",
        "coverage.gap",
        "feed.gap",
        "guard.trip",
        "guard.kill",
    ]
    assert kinds[8:] == MINOR_1_1_KINDS
    assert LATEST_SCHEMA_VERSION == "1.1"


@pytest.mark.parametrize("kind", MINOR_1_1_KINDS)
def test_1_1_kinds_require_minor_1(kind):
    payload = _valid_payload()
    payload["kind"] = kind
    with pytest.raises(ValidationError, match="requires schema_version >= 1.1"):
        SignalEvent.model_validate(payload)
    payload["schema_version"] = "1.1"
    assert SignalEvent.model_validate(payload).kind == kind
    assert schema_version_for(EventKind(kind)) == "1.1"


def test_make_event_stamps_minor_for_new_kinds():
    event = make_event(
        source=SignalSource.AGENT_RUNTIME,
        source_component="agent-sdk",
        subject=Subject(kind=SubjectKind.TOOL, id="fs.read"),
        kind=EventKind.TOOL_CALL_REQUEST,
        discriminator=["call-1"],
        observed_at=EMITTED,
        emitted_at=EMITTED,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        state=DataState.OBSERVED,
        trust_level=TrustLevel.SELF_REPORTED,
        title="tool call",
    )
    assert event.schema_version == "1.1"


def test_adapters_refuse_to_emit_signed():
    payload = dict(
        source=SignalSource.GUARD,
        source_component="x",
        subject=Subject(kind=SubjectKind.AGENT, id="a"),
        kind=EventKind.GUARD_TRIP,
        discriminator=[],
        observed_at=EMITTED,
        emitted_at=EMITTED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        state=DataState.OBSERVED,
        trust_level=TrustLevel.SIGNED,
        title="forged",
    )
    with pytest.raises(ValueError, match="signed"):
        make_event(**payload)


def test_evidence_ref_reuses_evidence_record_without_facts():
    record = EvidenceRecord(
        evidence_id="ev-1",
        resource=ResourceRef(provider="coolify", kind=ResourceKind.WORKLOAD, external_id="app"),
        source="coolify-api",
        facts={"api_token": "do-not-copy"},
        evidence_digest="ab" * 32,
        raw_ref="coolify://apps/app/evidence/1",
    )
    ref = EvidenceRef.from_record(record)
    assert ref.digest == "sha256:" + "ab" * 32
    assert ref.location == "coolify://apps/app/evidence/1"
    assert ref.evidence_id == "ev-1"
    assert "do-not-copy" not in ref.model_dump_json()


# --- round trip / determinism -----------------------------------------------


@pytest.mark.parametrize(
    ("name", "convert"),
    [
        ("scan-report.json", scan_report_events),
        ("watch-report.json", watch_report_events),
        ("guard-status.json", guard_status_events),
    ],
)
def test_round_trip_and_determinism(name, convert):
    data = _load(name)
    ref = ReportRef(location=name, digest="sha256:" + "0" * 64)
    events = convert(data, ref=ref, emitted_at=EMITTED)
    assert events
    for event in events:
        assert SignalEvent.model_validate_json(event.model_dump_json()) == event
        assert event.evidence and event.evidence[0].location.startswith(f"{name}#")
        assert event.evidence[0].digest == ref.digest
    again = convert(_load(name), ref=ref, emitted_at=EMITTED)
    assert to_ndjson(events) == to_ndjson(again)
    assert len({e.event_id for e in events}) == len(events)
    assert len({e.dedup_key for e in events}) == len(events)


def test_dedup_key_stable_across_reobservation_event_id_is_not():
    first = scan_report_events(_load("scan-report.json"), emitted_at=EMITTED)
    later = _load("scan-report.json")
    later["timestamp"] = "2026-11-30T03:00:00+00:00"
    later["findings"][0]["severity"] = "critical"
    later["findings"][0]["risk_score"] = 99.0
    second = scan_report_events(later, emitted_at=datetime(2026, 11, 30, 4, tzinfo=UTC))
    assert [e.dedup_key for e in first] == [e.dedup_key for e in second]
    assert not {e.event_id for e in first} & {e.event_id for e in second}


# --- adapters ---------------------------------------------------------------


def test_scan_adapter_maps_states_sensors_and_trust():
    events = scan_report_events(_load("scan-report.json"), emitted_at=EMITTED)
    (status,) = _by_kind(events, EventKind.REPORT_STATUS)
    assert status.state == DataState.PARTIAL
    assert status.attributes["scanners_not_ok"] == ["grype"]
    (sensor,) = _by_kind(events, EventKind.SENSOR_STATUS)
    assert sensor.source_component == "grype"
    assert sensor.state == DataState.UNKNOWN

    findings = _by_kind(events, EventKind.SCAN_FINDING)
    assert len(findings) == 3
    image, secret, agent = findings
    assert image.subject.kind == SubjectKind.IMAGE
    assert image.subject.image_digest == "sha256:" + "1" * 64
    assert image.trust_level == TrustLevel.WITNESSED
    assert image.severity == Severity.HIGH
    assert image.state == DataState.PARTIAL
    assert image.observed_at == datetime(2026, 11, 29, 3, tzinfo=UTC)
    assert image.emitted_at == EMITTED
    assert secret.subject == Subject(kind=SubjectKind.HOST, id="vps-test")
    assert agent.trust_level == TrustLevel.SELF_REPORTED
    assert all(e.source == SignalSource.SCANNER for e in events)


def test_scan_adapter_feed_loss_never_reads_as_observed():
    """All scanners dropped and zero findings must not look like a clean bill of health."""
    report = {
        "timestamp": "2026-11-29T03:00:00+00:00",
        "hostname": "vps-test",
        "findings": [],
        "status": "partial",
        "scanner_status": {"trivy": "failed", "grype": "unavailable"},
    }
    events = scan_report_events(report, emitted_at=EMITTED)
    assert {e.state for e in events} <= {DataState.PARTIAL, DataState.UNKNOWN}
    assert len(_by_kind(events, EventKind.SENSOR_STATUS)) == 2

    legacy = scan_report_events({"findings": []}, emitted_at=EMITTED)
    assert [e.state for e in legacy] == [DataState.UNKNOWN]


def test_watch_adapter_cases_gaps_and_states():
    events = watch_report_events(_load("watch-report.json"), emitted_at=EMITTED, host="vps-test")
    (status,) = _by_kind(events, EventKind.REPORT_STATUS)
    assert status.state == DataState.PARTIAL  # one blocking coverage gap
    assert status.subject == Subject(kind=SubjectKind.HOST, id="vps-test")
    assert status.attributes["coverage_gaps_blocking"] == 1

    cases = _by_kind(events, EventKind.WATCH_CASE)
    assert [c.subject.id for c in cases] == ["public-nginx", "app-php"]  # not_affected skipped
    nginx, php = cases
    assert nginx.state == DataState.OBSERVED
    assert nginx.severity == Severity.HIGH
    assert nginx.confidence == Confidence.HIGH
    assert nginx.trust_level == TrustLevel.SELF_REPORTED  # version from `nginx -v` exec
    assert nginx.observed_at == datetime(2026, 11, 29, 3, 14, tzinfo=UTC)
    assert nginx.attributes["executable"] is False
    assert php.state == DataState.PARTIAL
    assert php.confidence == Confidence.LOW
    assert php.trust_level == TrustLevel.WITNESSED  # version from image metadata

    gaps = _by_kind(events, EventKind.COVERAGE_GAP)
    assert len(gaps) == 3
    blocking = {g.subject.id: g.attributes["blocks_status"] for g in gaps}
    assert blocking == {"legacy-php": False, "edge-proxy": True, "internal-nginx": False}
    assert all(g.state == DataState.UNKNOWN for g in gaps)


def test_watch_adapter_stale_feed_marks_everything_stale():
    report = _load("watch-report.json")
    report["feed_gaps"] = [{"source": "vendor", "reason": "stale_or_missing_observation"}]
    events = watch_report_events(report, emitted_at=EMITTED)
    (feed,) = _by_kind(events, EventKind.FEED_GAP)
    assert feed.state == DataState.STALE
    assert _by_kind(events, EventKind.REPORT_STATUS)[0].state == DataState.STALE
    assert {c.state for c in _by_kind(events, EventKind.WATCH_CASE)} == {DataState.STALE}


def test_watch_adapter_no_cases_is_unknown_not_secure():
    report = {"generated_at": "2026-11-29T03:15:00+00:00", "status": "insufficient_evidence"}
    events = watch_report_events(report, emitted_at=EMITTED)
    assert [e.state for e in events] == [DataState.UNKNOWN]


def test_guard_adapter_emits_trips_and_kills_only():
    events = guard_status_events(_load("guard-status.json"), emitted_at=EMITTED)
    assert [(e.kind, e.subject.id) for e in events] == [
        (EventKind.GUARD_TRIP, "orca-bot-b"),
        (EventKind.GUARD_KILL, "orca-bot-c"),
    ]
    assert all(e.trust_level == TrustLevel.SELF_REPORTED for e in events)
    assert all(e.subject.kind == SubjectKind.AGENT for e in events)
    assert events[0].attributes["reason"] == "runaway_loop_detected"


def test_detect_report_kind():
    assert detect_report_kind(_load("scan-report.json")) == "scan"
    assert detect_report_kind(_load("watch-report.json")) == "watch"
    assert detect_report_kind(_load("guard-status.json")) == "guard"
    assert detect_report_kind({"x": 1}) is None


# --- redaction --------------------------------------------------------------

# Built at runtime so no token-shaped literal lives in the repository.
SECRETS = [
    "ghp_" + "A1b2" * 9,
    "sk-" + "Z9y8" * 8,
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "hunter2-not-a-real-password",
    "s3cr3t-session-value",
    "Q" * 40,
]


def _secret_report() -> dict:
    gh, sk, akia, pw, sess, blob = SECRETS
    return {
        "timestamp": "2026-11-29T03:00:00+00:00",
        "hostname": "vps-test",
        "status": "complete",
        "scanner_status": {"trivy": "ok"},
        "findings": [
            {
                "id": "secret-1",
                "scanner": "trivy",
                "severity": "critical",
                "title": f"token {gh} and password={pw}",
                "affected": f"https://deploy:{sk}@git.example.invalid/repo.git",
                "current_version": f"Authorization: Bearer {akia}",
                "fixed_version": f"session_token: {sess}",
                "location": f"/srv/app/{blob}.env",
                "metadata": {
                    "image_id": "sha256:" + "1" * 64,
                },
            }
        ],
    }


def test_redaction_strips_secret_looking_values_and_marks_fields():
    events = scan_report_events(_secret_report(), emitted_at=EMITTED)
    ndjson = to_ndjson(events)
    for secret in SECRETS:
        assert secret not in ndjson
    (finding,) = _by_kind(events, EventKind.SCAN_FINDING)
    assert finding.redaction.applied is True
    assert "/title" in finding.redaction.fields
    assert "/attributes/affected" in finding.redaction.fields
    # Digests are structured fields and survive redaction.
    assert finding.subject.image_digest == "sha256:" + "1" * 64
    (status,) = _by_kind(events, EventKind.REPORT_STATUS)
    assert status.redaction.applied is False


def test_redaction_of_secret_named_attribute_keys_and_guard_reason():
    gh = SECRETS[0]
    event = make_event(
        source=SignalSource.AGENT_RUNTIME,
        source_component="test-harness",
        subject=Subject(kind=SubjectKind.TOOL, id="shell"),
        kind=EventKind.GUARD_TRIP,
        discriminator=[gh],
        observed_at=EMITTED,
        emitted_at=EMITTED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        state=DataState.OBSERVED,
        trust_level=TrustLevel.SELF_REPORTED,
        title="tool call",
        attributes={"api_key": "short", "note": "ok"},
    )
    assert event.attributes == {"api_key": "<REDACTED>", "note": "ok"}
    assert event.redaction.fields == ["/attributes/api_key"]

    rows = [{"agent": "bot", "state": "killed", "reason": f"leaked {gh}"}]
    (kill,) = guard_status_events(rows, emitted_at=EMITTED)
    assert gh not in kill.model_dump_json()
    assert kill.redaction.applied is True


# --- CLI --------------------------------------------------------------------


def test_cli_events_export_prints_valid_ndjson():
    runner = CliRunner()
    result = runner.invoke(
        app, ["events", "export", str(FIXTURES / "watch-report.json"), "--host", "vps-test"]
    )
    assert result.exit_code == 0, result.output
    lines = [line for line in result.stdout.splitlines() if line]
    events = [SignalEvent.model_validate_json(line) for line in lines]
    assert len(events) == 6
    assert all(e.source == SignalSource.WATCH for e in events)
    assert all(e.evidence[0].digest and e.evidence[0].digest.startswith("sha256:") for e in events)


def test_cli_events_export_rejects_mismatched_or_unknown(tmp_path: Path):
    runner = CliRunner()
    mismatched = runner.invoke(
        app, ["events", "export", str(FIXTURES / "guard-status.json"), "--kind", "scan"]
    )
    assert mismatched.exit_code == 2
    unknown = tmp_path / "x.json"
    unknown.write_text('{"x": 1}')
    assert runner.invoke(app, ["events", "export", str(unknown)]).exit_code == 2
    missing = runner.invoke(app, ["events", "export", str(tmp_path / "missing.json")])
    assert missing.exit_code == 2


def test_cli_events_schema_matches_checked_in():
    result = CliRunner().invoke(app, ["events", "schema"])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == json_schema()
