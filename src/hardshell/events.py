"""SignalEvent v1: versioned, observe-only evidence/event schema (Autonomous Defense O0).

A ``SignalEvent`` is one normalized observation emitted by a hardshell component
(scanner, watch, guard, and later agent-runtime / executor). O0 only *defines* the
envelope and converts existing report formats into it; it does not capture new
telemetry and never changes the formats it reads.

Design rules (see ``docs/autonomous-defense/o0-trust-boundaries.md``):

- ``state`` is never "secure": a missing, failed or stale sensor yields
  ``PARTIAL`` / ``STALE`` / ``UNKNOWN``, and absence of events proves nothing.
- ``trust_level`` is the *weakest* trust of the facts an event depends on.
  Adapters in this module never emit ``signed``; that requires a verified
  attestation (``signed`` without ``attestation`` fails validation).
- Free text and identifiers pass through :func:`redact` before they are emitted;
  ``redaction`` records which fields changed.
- ``dedup_key`` is stable across re-observations; ``event_id`` is stable for one
  observation (same input -> same id), so replays are idempotent.

The adapters are pure functions over already-parsed report dicts.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from hardshell.adapters.base import EvidenceRecord
from hardshell.models import Severity
from hardshell.scanners.trivy import redact as _redact_text

SCHEMA_VERSION = "1.0"
LATEST_SCHEMA_VERSION = "1.1"
SCHEMA_ID = "https://github.com/0xshugo/hardshell/schemas/signal-event.v1.schema.json"
REDACTION_POLICY = "hardshell.redact.v1"
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
_DIGEST = re.compile(DIGEST_PATTERN)
_BARE_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SECRET_KEY = re.compile(
    r"(?i)^[\w.-]*(?:token|secret|passw(?:or)?d|api[_-]?key|auth\w*|credential\w*"
    r"|private[_-]?key|cookie|session)[\w.-]*$"
)
REDACTED = "<REDACTED>"


class SignalSource(StrEnum):
    SCANNER = "scanner"
    WATCH = "watch"
    GUARD = "guard"
    AGENT_RUNTIME = "agent-runtime"
    EXECUTOR = "executor"


class SubjectKind(StrEnum):
    HOST = "host"
    CONTAINER = "container"
    IMAGE = "image"
    AGENT = "agent"
    TOOL = "tool"


class EventKind(StrEnum):
    REPORT_STATUS = "report.status"
    SCAN_FINDING = "scan.finding"
    SENSOR_STATUS = "sensor.status"
    WATCH_CASE = "watch.case"
    COVERAGE_GAP = "coverage.gap"
    FEED_GAP = "feed.gap"
    GUARD_TRIP = "guard.trip"
    GUARD_KILL = "guard.kill"
    # 1.1 (additive): agent-runtime and policy-engine signals, first used by E0 fixtures.
    TOOL_CALL_REQUEST = "tool.call.request"
    EGRESS_ATTEMPT = "egress.attempt"
    SECRET_ACCESS = "secret.access"
    POLICY_STATUS = "policy.status"


# Minor version that introduced each kind not present in 1.0. An event of one of these
# kinds must declare at least that ``schema_version``, so a 1.0 reader never silently
# receives a kind it does not know.
KIND_MIN_MINOR: dict[EventKind, int] = {
    EventKind.TOOL_CALL_REQUEST: 1,
    EventKind.EGRESS_ATTEMPT: 1,
    EventKind.SECRET_ACCESS: 1,
    EventKind.POLICY_STATUS: 1,
}


def schema_version_for(kind: EventKind) -> str:
    """Lowest ``schema_version`` that can carry ``kind`` (``"1.0"`` for 1.0 kinds)."""
    return f"1.{KIND_MIN_MINOR.get(kind, 0)}"


class DataState(StrEnum):
    """How complete/fresh the observation is. There is deliberately no "secure" state."""

    OBSERVED = "OBSERVED"
    PARTIAL = "PARTIAL"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


class TrustLevel(StrEnum):
    SELF_REPORTED = "self_reported"
    WITNESSED = "witnessed"
    SIGNED = "signed"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


_STRICT = ConfigDict(extra="forbid", use_enum_values=False)


class Subject(BaseModel):
    """What the event is about."""

    model_config = _STRICT

    kind: SubjectKind
    id: str = Field(min_length=1, max_length=256)
    image_digest: str | None = Field(default=None, pattern=DIGEST_PATTERN)


class EvidenceRef(BaseModel):
    """Pointer to the evidence an event was derived from (never the evidence itself)."""

    model_config = _STRICT

    location: str = Field(
        min_length=1,
        max_length=1024,
        description="Where the evidence lives, e.g. 'report.json#/findings/3' (JSON pointer).",
    )
    digest: str | None = Field(
        default=None,
        pattern=DIGEST_PATTERN,
        description="sha256 of the referenced artifact (whole file for report pointers).",
    )
    evidence_id: str | None = None
    source: str | None = None
    observed_at: datetime | None = None

    @classmethod
    def from_record(cls, record: EvidenceRecord) -> EvidenceRef:
        """Reference an adapter :class:`EvidenceRecord` without copying its ``facts``."""
        return cls(
            location=record.raw_ref or f"evidence:{record.evidence_id}",
            digest=normalize_digest(record.evidence_digest),
            evidence_id=record.evidence_id,
            source=record.source,
            observed_at=record.observed_at,
        )


class Redaction(BaseModel):
    model_config = _STRICT

    applied: bool = False
    policy: Literal["hardshell.redact.v1"] = REDACTION_POLICY
    fields: list[str] = Field(
        default_factory=list, description="JSON-pointer-like paths whose value was redacted."
    )


class Attestation(BaseModel):
    """Reserved for O1+: a verified signature over the event or its evidence."""

    model_config = _STRICT

    key_id: str = Field(min_length=1)
    signature: str = Field(min_length=1, description="base64url signature value")
    payload_digest: str = Field(pattern=DIGEST_PATTERN)


AttributeValue = str | int | float | bool | None | list[str]


class SignalEvent(BaseModel):
    """One normalized, observe-only signal (schema v1)."""

    model_config = ConfigDict(
        extra="forbid",
        title="SignalEvent",
        json_schema_extra={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": SCHEMA_ID,
        },
    )

    schema_version: str = Field(default=SCHEMA_VERSION, pattern=r"^1\.[0-9]+$")
    event_id: str = Field(pattern=r"^evt_[0-9a-f]{32}$")
    dedup_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    observed_at: datetime
    emitted_at: datetime
    source: SignalSource
    source_component: str = Field(
        min_length=1, max_length=128, description="e.g. scanner name, 'early-warning'"
    )
    subject: Subject
    kind: EventKind
    severity: Severity
    confidence: Confidence
    state: DataState
    trust_level: TrustLevel
    title: str = Field(max_length=512)
    attributes: dict[str, AttributeValue] = Field(default_factory=dict)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    redaction: Redaction = Field(default_factory=Redaction)
    attestation: Attestation | None = None

    @field_validator("observed_at", "emitted_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _signed_needs_attestation(self) -> SignalEvent:
        if (self.trust_level == TrustLevel.SIGNED) != (self.attestation is not None):
            raise ValueError("trust_level 'signed' requires an attestation (and only then)")
        return self

    @model_validator(mode="after")
    def _kind_needs_minor(self) -> SignalEvent:
        minor = int(self.schema_version.split(".", 1)[1])
        if minor < KIND_MIN_MINOR.get(self.kind, 0):
            raise ValueError(
                f"kind {self.kind.value!r} requires schema_version >= "
                f"{schema_version_for(self.kind)}"
            )
        return self


def json_schema() -> dict[str, Any]:
    """JSON Schema of :class:`SignalEvent` (checked in as schemas/signal-event.v1.schema.json)."""
    return SignalEvent.model_json_schema()


# ---------------------------------------------------------------------------
# Redaction and keys
# ---------------------------------------------------------------------------


def normalize_digest(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    if _DIGEST.fullmatch(value):
        return value
    if _BARE_HEX64.fullmatch(value):
        return f"sha256:{value}"
    return None


def redact(value: str) -> str:
    """Redact secret-looking content; ``sha256:<hex>`` digests are kept verbatim."""
    if _DIGEST.fullmatch(value):
        return value
    return _redact_text(value)


def _scrub(value: Any, path: str, changed: list[str]) -> Any:
    if isinstance(value, str):
        out = redact(value)
        if out != value:
            changed.append(path)
        return out
    if isinstance(value, list):
        return [_scrub(v, f"{path}/{i}", changed) for i, v in enumerate(value)]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if _SECRET_KEY.fullmatch(str(key)) and item not in (None, "", [], {}):
                changed.append(f"{path}/{key}")
                result[key] = REDACTED
            else:
                result[key] = _scrub(item, f"{path}/{key}", changed)
        return result
    return value


def _hash(parts: list[Any]) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def dedup_key(
    source: SignalSource, kind: EventKind, subject: Subject, discriminator: list[Any]
) -> str:
    """Stable key: excludes time, state, severity, confidence and free text."""
    return _hash(["v1", source.value, kind.value, subject.kind.value, subject.id, *discriminator])


def _attr(value: Any) -> AttributeValue:
    if value is None or isinstance(value, str | bool | int | float):
        return value
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def make_event(
    *,
    source: SignalSource,
    source_component: str,
    subject: Subject,
    kind: EventKind,
    discriminator: list[Any],
    observed_at: datetime,
    emitted_at: datetime,
    severity: Severity,
    confidence: Confidence,
    state: DataState,
    trust_level: TrustLevel,
    title: str,
    attributes: dict[str, Any] | None = None,
    evidence: list[EvidenceRef] | None = None,
) -> SignalEvent:
    """Build a redacted event; keys are derived from the *redacted* identifiers."""
    if trust_level == TrustLevel.SIGNED:
        raise ValueError("adapters cannot emit 'signed' events without verified attestation")
    changed: list[str] = []
    subject = Subject(
        kind=subject.kind,
        id=_scrub(subject.id, "/subject/id", changed)[:256],
        image_digest=subject.image_digest,
    )
    title = _scrub(title, "/title", changed)[:512]
    attrs = {k: _attr(v) for k, v in (attributes or {}).items() if v is not None}
    attrs = _scrub(attrs, "/attributes", changed)
    discriminator = _scrub(discriminator, "/discriminator", [])
    refs = []
    for i, ref in enumerate(evidence or []):
        location = _scrub(ref.location, f"/evidence/{i}/location", changed)
        refs.append(ref.model_copy(update={"location": location}))
    key = dedup_key(source, kind, subject, discriminator)
    return SignalEvent(
        schema_version=schema_version_for(kind),
        event_id="evt_" + _hash(["v1", key, observed_at.isoformat()])[:32],
        dedup_key=key,
        observed_at=observed_at,
        emitted_at=emitted_at,
        source=source,
        source_component=source_component,
        subject=subject,
        kind=kind,
        severity=severity,
        confidence=confidence,
        state=state,
        trust_level=trust_level,
        title=title,
        attributes=attrs,
        evidence=refs,
        redaction=Redaction(applied=bool(changed), fields=changed),
    )


# ---------------------------------------------------------------------------
# Adapters (pure; existing report formats are read, never changed)
# ---------------------------------------------------------------------------


class ReportRef(BaseModel):
    """Where the converted report came from: used for every event's evidence pointer."""

    model_config = _STRICT

    location: str = "report.json"
    digest: str | None = Field(default=None, pattern=DIGEST_PATTERN)

    def at(self, pointer: str, observed_at: datetime | None = None) -> EvidenceRef:
        return EvidenceRef(
            location=f"{self.location}#{pointer}", digest=self.digest, observed_at=observed_at
        )

    @classmethod
    def for_bytes(cls, location: str, raw: bytes) -> ReportRef:
        return cls(location=location, digest="sha256:" + hashlib.sha256(raw).hexdigest())


def _parse_time(value: Any, fallback: datetime) -> datetime:
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC)
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return fallback
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


def _severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    text = str(value or "").lower()
    text = {"major": "high", "moderate": "medium", "minor": "low", "unknown": ""}.get(text, text)
    try:
        return Severity(text)
    except ValueError:
        return default


# Scanners that read declarations written by the subject itself (agent registries,
# tool manifests): their findings are only as trustworthy as the declaration.
SELF_REPORTED_SCANNERS = frozenset({"agent-registry", "tool-mcp", "secret-config"})
_SCAN_STATE = {"complete": DataState.OBSERVED, "partial": DataState.PARTIAL}


def scan_report_events(
    report: dict, *, ref: ReportRef | None = None, emitted_at: datetime | None = None
) -> list[SignalEvent]:
    """``hardshell scan --format json`` report -> events.

    Emits one ``report.status`` event, one ``sensor.status`` per scanner that did not
    finish ``ok`` (so a dropped sensor is visible), and one ``scan.finding`` per finding.
    """
    ref = ref or ReportRef()
    emitted_at = emitted_at or datetime.now(UTC)
    observed = _parse_time(report.get("timestamp"), emitted_at)
    status = str(report.get("status") or "legacy_unverified")
    report_state = _SCAN_STATE.get(status, DataState.UNKNOWN)
    host = Subject(kind=SubjectKind.HOST, id=str(report.get("hostname") or "unknown-host"))
    scanner_status = report.get("scanner_status") or {}
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    common = {
        "source": SignalSource.SCANNER,
        "observed_at": observed,
        "emitted_at": emitted_at,
    }
    not_ok = sorted(
        name
        for name, value in scanner_status.items()
        if (value.get("status") if isinstance(value, dict) else value) not in {"ok", "success"}
    )
    events = [
        make_event(
            **common,
            source_component="scan",
            subject=host,
            kind=EventKind.REPORT_STATUS,
            discriminator=["scan"],
            severity=Severity.INFO if report_state == DataState.OBSERVED else Severity.MEDIUM,
            confidence=Confidence.HIGH,
            state=report_state,
            trust_level=TrustLevel.WITNESSED,
            title=f"scan report status: {status}",
            attributes={
                "report_status": status,
                "findings_total": len(findings),
                "scanners_used": [str(s) for s in report.get("scanners_used") or []],
                "scanners_not_ok": not_ok,
            },
            evidence=[ref.at("", observed)],
        )
    ]
    for name in not_ok:
        value = scanner_status[name]
        sensor_status = value.get("status") if isinstance(value, dict) else value
        events.append(
            make_event(
                **common,
                source_component=str(name),
                subject=host,
                kind=EventKind.SENSOR_STATUS,
                discriminator=[str(name)],
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                state=DataState.UNKNOWN,
                trust_level=TrustLevel.WITNESSED,
                title=f"scanner {name} did not complete: {sensor_status}",
                attributes={"scanner": str(name), "scanner_status": str(sensor_status)},
                evidence=[ref.at(f"/scanner_status/{name}", observed)],
            )
        )
    finding_state = DataState.UNKNOWN if report_state == DataState.UNKNOWN else report_state
    for index, finding in enumerate(report.get("findings") or []):
        if not isinstance(finding, dict):
            continue
        scanner = str(finding.get("scanner") or "unknown")
        meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        image_digest = normalize_digest(meta.get("image_id"))
        subject = (
            Subject(kind=SubjectKind.IMAGE, id=image_digest, image_digest=image_digest)
            if image_digest
            else host
        )
        events.append(
            make_event(
                **common,
                source_component=scanner,
                subject=subject,
                kind=EventKind.SCAN_FINDING,
                discriminator=[
                    scanner,
                    str(finding.get("id")),
                    str(finding.get("affected") or ""),
                    str(finding.get("location") or ""),
                ],
                severity=_severity(finding.get("severity")),
                confidence=(
                    Confidence.HIGH if finding_state == DataState.OBSERVED else Confidence.MEDIUM
                ),
                state=finding_state,
                trust_level=(
                    TrustLevel.SELF_REPORTED
                    if scanner in SELF_REPORTED_SCANNERS
                    else TrustLevel.WITNESSED
                ),
                title=str(finding.get("title") or finding.get("id") or "finding"),
                attributes={
                    "finding_id": finding.get("id"),
                    "affected": finding.get("affected"),
                    "current_version": finding.get("current_version"),
                    "fixed_version": finding.get("fixed_version"),
                    "in_cisa_kev": finding.get("in_cisa_kev"),
                    "epss_score": finding.get("epss_score"),
                    "risk_score": finding.get("risk_score"),
                },
                evidence=[ref.at(f"/findings/{index}", observed)],
            )
        )
    return events


_CASE_SEVERITY = {"P1": Severity.HIGH, "P2": Severity.MEDIUM, "P3": Severity.LOW}
_CASE_CONFIDENCE = {
    "actionable": Confidence.HIGH,
    "potentially_affected": Confidence.MEDIUM,
    "needs_evidence": Confidence.LOW,
}
# Version facts read by executing a binary inside the container are reported by the
# subject itself; image metadata comes from the docker daemon (witnessed).
_WITNESSED_VERSION_SOURCES = frozenset({"image_env", "image_label", "trivy_image"})


def _has_stale_feed(report: dict) -> bool:
    return any(
        isinstance(g, dict) and "stale" in str(g.get("reason") or "")
        for g in report.get("feed_gaps") or []
    )


def watch_report_events(
    report: dict,
    *,
    ref: ReportRef | None = None,
    emitted_at: datetime | None = None,
    host: str = "unknown-host",
) -> list[SignalEvent]:
    """``hardshell watch`` / early-warning report -> events.

    Cases with status ``not_affected`` are not signals and are skipped. Every coverage
    and feed gap becomes an event so incomplete coverage is never silent.
    """
    from hardshell.early_warning import blocking_coverage_gaps

    ref = ref or ReportRef()
    emitted_at = emitted_at or datetime.now(UTC)
    observed = _parse_time(report.get("generated_at"), emitted_at)
    host_subject = Subject(kind=SubjectKind.HOST, id=host)
    stale = _has_stale_feed(report)
    gaps = [g for g in report.get("coverage_gaps") or [] if isinstance(g, dict)]
    blocking = blocking_coverage_gaps(gaps)
    status = str(report.get("status") or "unknown")
    if stale:
        report_state = DataState.STALE
    elif status == "insufficient_evidence":
        report_state = DataState.UNKNOWN
    elif blocking:
        report_state = DataState.PARTIAL
    else:
        report_state = DataState.OBSERVED
    common = {"source": SignalSource.WATCH, "emitted_at": emitted_at}
    events = [
        make_event(
            **common,
            observed_at=observed,
            source_component="early-warning",
            subject=host_subject,
            kind=EventKind.REPORT_STATUS,
            discriminator=["watch"],
            severity={"actionable": Severity.HIGH, "needs_review": Severity.MEDIUM}.get(
                status, Severity.INFO
            ),
            confidence=Confidence.HIGH,
            state=report_state,
            trust_level=TrustLevel.WITNESSED,
            title=f"watch report status: {status}",
            attributes={
                "report_status": status,
                "cases_total": len(report.get("cases") or []),
                "coverage_gaps_total": len(gaps),
                "coverage_gaps_blocking": len(blocking),
                "feed_gaps_total": len(report.get("feed_gaps") or []),
                "execution_enabled": bool(report.get("execution_enabled")),
            },
            evidence=[ref.at("", observed)],
        )
    ]
    runtimes = {
        r.get("asset_id"): r
        for r in report.get("observed_runtimes") or []
        if isinstance(r, dict) and r.get("asset_id")
    }
    for index, case in enumerate(report.get("cases") or []):
        if not isinstance(case, dict) or case.get("status") == "not_affected":
            continue
        asset_id = str(case.get("asset_id") or "unknown-asset")
        runtime = runtimes.get(asset_id, {})
        case_observed = _parse_time(runtime.get("observed_at"), observed)
        case_status = str(case.get("status") or "unknown")
        if stale:
            state = DataState.STALE
        elif case_status == "needs_evidence":
            state = DataState.PARTIAL
        else:
            state = DataState.OBSERVED
        witnessed = (
            runtime.get("version_source") in _WITNESSED_VERSION_SOURCES
            or (case.get("distro_evidence") or {}).get("trivy_image") is not None
        )
        severity = _severity(
            case.get("severity"), _CASE_SEVERITY.get(case.get("priority"), Severity.MEDIUM)
        )
        if case_status == "actionable" and severity in {Severity.MEDIUM, Severity.LOW}:
            severity = Severity.HIGH
        events.append(
            make_event(
                **common,
                observed_at=case_observed,
                source_component="early-warning",
                subject=Subject(
                    kind=SubjectKind.CONTAINER,
                    id=asset_id,
                    image_digest=normalize_digest(case.get("image_digest")),
                ),
                kind=EventKind.WATCH_CASE,
                discriminator=[str(case.get("case_id") or ""), str(case.get("advisory_id"))],
                severity=severity,
                confidence=_CASE_CONFIDENCE.get(case_status, Confidence.LOW),
                state=state,
                trust_level=TrustLevel.WITNESSED if witnessed else TrustLevel.SELF_REPORTED,
                title=f"{case.get('product')} {case.get('installed')}: {case.get('advisory_id')}",
                attributes={
                    "case_status": case_status,
                    "priority": case.get("priority"),
                    "advisory_id": case.get("advisory_id"),
                    "product": case.get("product"),
                    "installed": case.get("installed"),
                    "fixed": case.get("fixed"),
                    "exposure": case.get("exposure"),
                    "packaging": case.get("packaging"),
                    "reason": case.get("reason"),
                    "references": [str(r) for r in case.get("references") or []],
                    "requires_approval": case.get("requires_approval"),
                    "executable": case.get("executable"),
                },
                evidence=[ref.at(f"/cases/{index}", case_observed)],
            )
        )
    blocking_ids = {id(g) for g in blocking}
    for index, gap in enumerate(report.get("coverage_gaps") or []):
        if not isinstance(gap, dict):
            continue
        reason = str(gap.get("reason") or "unknown")
        asset_id = gap.get("asset_id")
        subject = (
            Subject(kind=SubjectKind.CONTAINER, id=str(asset_id)) if asset_id else host_subject
        )
        blocks = id(gap) in blocking_ids
        events.append(
            make_event(
                **common,
                observed_at=observed,
                source_component="early-warning",
                subject=subject,
                kind=EventKind.COVERAGE_GAP,
                discriminator=[reason, str(gap.get("product") or "")],
                severity=Severity.MEDIUM if blocks else Severity.LOW,
                confidence=Confidence.HIGH,
                state=DataState.UNKNOWN,
                trust_level=TrustLevel.WITNESSED,
                title=f"coverage gap: {reason}",
                attributes={
                    "reason": reason,
                    "blocks_status": blocks,
                    "product": gap.get("product"),
                    "priority": gap.get("priority"),
                    "playbook": gap.get("playbook"),
                },
                evidence=[ref.at(f"/coverage_gaps/{index}", observed)],
            )
        )
    for index, gap in enumerate(report.get("feed_gaps") or []):
        if not isinstance(gap, dict):
            continue
        reason = str(gap.get("reason") or "unknown")
        feed = str(gap.get("source") or "unknown")
        events.append(
            make_event(
                **common,
                observed_at=observed,
                source_component="early-warning",
                subject=host_subject,
                kind=EventKind.FEED_GAP,
                discriminator=[feed, reason],
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                state=DataState.STALE if "stale" in reason else DataState.UNKNOWN,
                trust_level=TrustLevel.WITNESSED,
                title=f"feed gap ({feed}): {reason}",
                attributes={"feed": feed, "reason": reason},
                evidence=[ref.at(f"/feed_gaps/{index}", observed)],
            )
        )
    return events


_GUARD_SEVERITY = {"consecutive_errors_exceeded": Severity.MEDIUM}


def guard_status_events(
    rows: list[dict],
    *,
    ref: ReportRef | None = None,
    emitted_at: datetime | None = None,
) -> list[SignalEvent]:
    """``hardshell guard status`` JSON (list of agent rows) -> trip/kill events.

    Closed circuits are not signals. Guard inputs are reported by the agents that
    call ``guard check``, so these events are ``self_reported``.
    """
    ref = ref or ReportRef()
    emitted_at = emitted_at or datetime.now(UTC)
    events = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("state") not in {"tripped", "killed"}:
            continue
        killed = row["state"] == "killed"
        reason = str(row.get("reason") or "")
        observed = _parse_time(row.get("updated_at"), emitted_at)
        agent = str(row.get("agent") or "unknown-agent")
        events.append(
            make_event(
                source=SignalSource.GUARD,
                source_component="circuit-breaker",
                observed_at=observed,
                emitted_at=emitted_at,
                subject=Subject(kind=SubjectKind.AGENT, id=agent),
                kind=EventKind.GUARD_KILL if killed else EventKind.GUARD_TRIP,
                discriminator=[row["state"], reason],
                severity=_GUARD_SEVERITY.get(reason, Severity.HIGH),
                confidence=Confidence.HIGH,
                state=DataState.OBSERVED,
                trust_level=TrustLevel.SELF_REPORTED,
                title=f"agent {agent} circuit {row['state']}: {reason or 'no reason'}",
                attributes={
                    "circuit_state": row["state"],
                    "reason": reason,
                    "consecutive_errors": row.get("consecutive_errors"),
                    "daily_spent_usd": row.get("daily_spent_usd"),
                    "daily_cap_usd": row.get("daily_cap_usd"),
                    "monthly_spent_usd": row.get("monthly_spent_usd"),
                    "monthly_cap_usd": row.get("monthly_cap_usd"),
                },
                evidence=[ref.at(f"/{index}", observed)],
            )
        )
    return events


ReportKind = Literal["scan", "watch", "guard"]


def detect_report_kind(data: Any) -> ReportKind | None:
    if isinstance(data, list):
        return "guard"
    if not isinstance(data, dict):
        return None
    if "cases" in data or "coverage_gaps" in data:
        return "watch"
    if "findings" in data or "scanner_status" in data:
        return "scan"
    return None


def report_events(
    data: Any,
    kind: ReportKind,
    *,
    ref: ReportRef | None = None,
    emitted_at: datetime | None = None,
    host: str = "unknown-host",
) -> list[SignalEvent]:
    if kind == "scan" and isinstance(data, dict):
        return scan_report_events(data, ref=ref, emitted_at=emitted_at)
    if kind == "watch" and isinstance(data, dict):
        return watch_report_events(data, ref=ref, emitted_at=emitted_at, host=host)
    if kind == "guard" and isinstance(data, list):
        return guard_status_events(data, ref=ref, emitted_at=emitted_at)
    raise ValueError(f"report does not match kind {kind!r}")


def to_ndjson(events: list[SignalEvent]) -> str:
    return "".join(e.model_dump_json(exclude_none=False) + "\n" for e in events)
