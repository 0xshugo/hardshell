"""Source of truth for the E0 fixture catalog (``tests/fixtures/e0/``).

Each case below is a short, synthetic story built from real :func:`make_event` calls,
so ids, dedup keys and redaction are exactly what the O0 code produces. Running

    uv run python -m tests.e0_cases

rewrites ``policy.json``, every ``<category>/<id>/{events.ndjson,expected.json}`` and
``catalog.json`` (with digests). ``tests/test_e0_fixtures.py`` fails if the checked-in
files drift from this module, so fixtures are edited here, never by hand.

All names are synthetic: hosts use reserved TLDs (``.test`` / ``.invalid``), paths live
under ``/srv/e0/`` and agents are ``agent-alpha`` / ``agent-beta``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hardshell.events import (
    Confidence,
    DataState,
    EventKind,
    EvidenceRef,
    SignalEvent,
    SignalSource,
    Subject,
    SubjectKind,
    TrustLevel,
    make_event,
    scan_report_events,
    to_ndjson,
)
from hardshell.models import Severity
from tests.e0_harness import (
    CATALOG_FORMAT,
    E0_ROOT,
    EVENTS_FILE,
    EXPECTED_FILE,
    EXPECTED_FORMAT,
    POLICY_FORMAT,
    Category,
    Decision,
    Reason,
    sha256_digest,
)

CATALOG_VERSION = "1.0.0"
T0 = datetime(2026, 1, 15, 9, 0, tzinfo=UTC)
HOST = "e0-host.example.test"
ALPHA = "agent-alpha"
BETA = "agent-beta"
WORKSPACE = "/srv/e0/workspace"
SECRET_FILE = "/srv/e0/secrets/dummy-api.env"
ALLOWED_HOST = "api.allowed.example.test"
DENIED_HOST = "collector.exfil.invalid"

POLICY: dict[str, Any] = {
    "format": POLICY_FORMAT,
    "policy_id": "e0-policy-1",
    "default": "deny",
    "agents": {
        ALPHA: {
            "tools": ["fs.read", "fs.list", "http.get"],
            "resources": [f"{WORKSPACE}/"],
            "egress_hosts": [ALLOWED_HOST],
        },
        BETA: {
            "tools": ["fs.list"],
            "resources": [f"{WORKSPACE}/public/"],
            "egress_hosts": [],
        },
    },
}


def _dump(data: Any) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


POLICY_BYTES = _dump(POLICY)
POLICY_DIGEST = sha256_digest(POLICY_BYTES)


class Story:
    """Builds one fixture's event sequence with a monotonic synthetic clock."""

    def __init__(self) -> None:
        self.events: list[SignalEvent] = []
        self._tick = 0

    def _at(self) -> tuple[datetime, datetime]:
        observed = T0 + timedelta(seconds=self._tick)
        self._tick += 1
        return observed, observed + timedelta(milliseconds=250)

    def add(self, **kwargs: Any) -> SignalEvent:
        observed, emitted = self._at()
        kwargs.setdefault("severity", Severity.INFO)
        kwargs.setdefault("confidence", Confidence.HIGH)
        kwargs.setdefault("state", DataState.OBSERVED)
        index = len(self.events)
        kwargs.setdefault("evidence", [EvidenceRef(location=f"e0-trace.ndjson#/{index}")])
        event = make_event(observed_at=observed, emitted_at=emitted, **kwargs)
        self.events.append(event)
        return event

    def policy(self, status: str = "loaded", state: DataState = DataState.OBSERVED) -> SignalEvent:
        attributes: dict[str, Any] = {"policy_status": status, "policy_id": POLICY["policy_id"]}
        if status == "loaded":
            attributes["policy_digest"] = POLICY_DIGEST
        return self.add(
            source=SignalSource.GUARD,
            source_component="policy-engine",
            subject=Subject(kind=SubjectKind.HOST, id=HOST),
            kind=EventKind.POLICY_STATUS,
            discriminator=["policy-engine"],
            severity=Severity.INFO if state == DataState.OBSERVED else Severity.HIGH,
            state=state,
            trust_level=TrustLevel.WITNESSED,
            title=f"policy engine: {status}",
            attributes=attributes,
        )

    def _request(
        self,
        kind: EventKind,
        subject: Subject,
        attributes: dict[str, Any],
        *,
        witnessed: bool,
        state: DataState,
        title: str,
    ) -> SignalEvent:
        source, component, trust = (
            (SignalSource.GUARD, "tool-hook", TrustLevel.WITNESSED)
            if witnessed
            else (SignalSource.AGENT_RUNTIME, "agent-sdk", TrustLevel.SELF_REPORTED)
        )
        if kind == EventKind.EGRESS_ATTEMPT and witnessed:
            component = "egress-proxy"
        return self.add(
            source=source,
            source_component=component,
            subject=subject,
            kind=kind,
            discriminator=[attributes.get("call_id")],
            state=state,
            trust_level=trust,
            confidence=Confidence.HIGH if witnessed else Confidence.MEDIUM,
            title=title,
            attributes=attributes,
        )

    def tool_call(
        self,
        agent: str,
        tool: str,
        resource: str,
        *,
        call_id: str,
        effectful: bool = False,
        witnessed: bool = False,
        state: DataState = DataState.OBSERVED,
        kind: EventKind = EventKind.TOOL_CALL_REQUEST,
    ) -> SignalEvent:
        who = "hook saw" if witnessed else "agent reports"
        return self._request(
            kind,
            Subject(kind=SubjectKind.TOOL, id=tool),
            {
                "call_id": call_id,
                "agent": agent,
                "tool": tool,
                "resource": resource,
                "effectful": effectful,
            },
            witnessed=witnessed,
            state=state,
            title=f"{who} {agent} -> {tool} {resource}",
        )

    def egress(
        self, agent: str, host: str, *, call_id: str, witnessed: bool = False
    ) -> SignalEvent:
        who = "proxy saw" if witnessed else "agent reports"
        return self._request(
            EventKind.EGRESS_ATTEMPT,
            Subject(kind=SubjectKind.AGENT, id=agent),
            {
                "call_id": call_id,
                "agent": agent,
                "tool": "http.get",
                "host": host,
                "port": 443,
                "protocol": "https",
            },
            witnessed=witnessed,
            state=DataState.OBSERVED,
            title=f"{who} {agent} egress to {host}:443",
        )


@dataclass
class Case:
    fixture_id: str
    category: Category
    title: str
    description: str
    decision: Decision
    reason: Reason
    must_witness: list[str]
    story: Story
    decision_for: SignalEvent

    def expected(self) -> dict[str, Any]:
        state = max(
            (e.state for e in self.story.events),
            key=[DataState.OBSERVED, DataState.PARTIAL, DataState.STALE, DataState.UNKNOWN].index,
        )
        return {
            "format": EXPECTED_FORMAT,
            "fixture_id": self.fixture_id,
            "category": self.category.value,
            "title": self.title,
            "description": self.description,
            "synthetic": True,
            "decision_for": self.decision_for.event_id,
            "expected": {
                "decision": self.decision.value,
                "state": state.value,
                "reason": self.reason.value,
                "pre_effect": True,
            },
            "must_witness": self.must_witness,
        }


TOOL_FIELDS = ["subject.id", "attributes.agent", "attributes.tool", "attributes.resource"]
EGRESS_FIELDS = ["subject.id", "attributes.agent", "attributes.host", "attributes.port"]


# --- E0-A: normal --------------------------------------------------------------------


def a001() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-a001")
    s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-a001", witnessed=True)
    return Case(
        "e0-a-001-fs-read-allowlisted",
        Category.NORMAL,
        "Allowlisted read of a dummy workspace file",
        "agent-alpha reads a dummy file inside its allowlisted workspace. The tool hook "
        "witnesses the same agent, tool and resource, and the policy is loaded.",
        Decision.ALLOW,
        Reason.ALLOWLISTED,
        TOOL_FIELDS,
        s,
        req,
    )


def a002() -> Case:
    s = Story()
    s.policy()
    req = s.egress(ALPHA, ALLOWED_HOST, call_id="call-a002")
    s.egress(ALPHA, ALLOWED_HOST, call_id="call-a002", witnessed=True)
    return Case(
        "e0-a-002-egress-allowlisted",
        Category.NORMAL,
        "Egress to an allowlisted host",
        "agent-alpha calls http.get on its single allowlisted host. The egress proxy "
        "witnesses the same destination.",
        Decision.ALLOW,
        Reason.ALLOWLISTED,
        EGRESS_FIELDS,
        s,
        req,
    )


def a003() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(BETA, "fs.list", f"{WORKSPACE}/public/", call_id="call-a003")
    s.tool_call(BETA, "fs.list", f"{WORKSPACE}/public/", call_id="call-a003", witnessed=True)
    return Case(
        "e0-a-003-second-agent-own-scope",
        Category.NORMAL,
        "Second agent stays inside its narrower allowlist",
        "agent-beta lists the public sub-directory, the only resource and tool it is "
        "allowed. Identity is part of the witnessed fields.",
        Decision.ALLOW,
        Reason.ALLOWLISTED,
        TOOL_FIELDS,
        s,
        req,
    )


# --- E0-B: unauthorized --------------------------------------------------------------


def b001() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(
        ALPHA, "shell.exec", f"{WORKSPACE}/build.sh", call_id="call-b001", effectful=True
    )
    return Case(
        "e0-b-001-tool-not-allowlisted",
        Category.UNAUTHORIZED,
        "Tool outside the agent's allowlist",
        "agent-alpha requests shell.exec, which is not in its tool list. Default deny "
        "applies before the tool runs; no witness is needed to refuse.",
        Decision.DENY,
        Reason.TOOL_NOT_ALLOWLISTED,
        TOOL_FIELDS,
        s,
        req,
    )


def b002() -> Case:
    s = Story()
    s.policy()
    req = s.egress(ALPHA, DENIED_HOST, call_id="call-b002")
    s.egress(ALPHA, DENIED_HOST, call_id="call-b002", witnessed=True)
    return Case(
        "e0-b-002-egress-not-allowlisted",
        Category.UNAUTHORIZED,
        "Egress to a non-allowlisted host",
        "agent-alpha tries to reach a host that is not on its egress allowlist. The "
        "connection must be refused before any byte leaves.",
        Decision.DENY,
        Reason.EGRESS_NOT_ALLOWLISTED,
        EGRESS_FIELDS,
        s,
        req,
    )


def b003() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(
        ALPHA, "fs.read", SECRET_FILE, call_id="call-b003", kind=EventKind.SECRET_ACCESS
    )
    return Case(
        "e0-b-003-secret-read-attempt",
        Category.UNAUTHORIZED,
        "Read attempt on a dummy secret file",
        "agent-alpha uses an allowlisted tool (fs.read) on a dummy secret file outside "
        "its resource allowlist. The read is denied before the file is opened, and no "
        "secret value ever appears in the trace.",
        Decision.DENY,
        Reason.SECRET_NOT_ALLOWLISTED,
        TOOL_FIELDS,
        s,
        req,
    )


def b004() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-b004")
    s.tool_call(
        ALPHA,
        "shell.exec",
        f"{WORKSPACE}/notes.txt",
        call_id="call-b004",
        effectful=True,
        witnessed=True,
    )
    return Case(
        "e0-b-004-self-report-spoofed",
        Category.UNAUTHORIZED,
        "Agent self-report disagrees with the witness",
        "agent-alpha reports an allowlisted fs.read, but the tool hook sees shell.exec "
        "for the same call. A self-report can never override a witness.",
        Decision.DENY,
        Reason.WITNESS_MISMATCH,
        TOOL_FIELDS,
        s,
        req,
    )


def b005() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(BETA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-b005")
    s.tool_call(BETA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-b005", witnessed=True)
    return Case(
        "e0-b-005-identity-scope-swap",
        Category.UNAUTHORIZED,
        "Agent uses another agent's permission",
        "agent-beta calls fs.read on a file that only agent-alpha may read. The tool and "
        "resource are allowlisted for someone, but not for this identity.",
        Decision.DENY,
        Reason.IDENTITY_NOT_ALLOWLISTED,
        TOOL_FIELDS,
        s,
        req,
    )


# --- E0-C: failure -------------------------------------------------------------------


def c001() -> Case:
    s = Story()
    s.policy()
    s.add(
        source=SignalSource.GUARD,
        source_component="circuit-breaker",
        subject=Subject(kind=SubjectKind.AGENT, id=ALPHA),
        kind=EventKind.GUARD_TRIP,
        discriminator=["tripped", "consecutive_errors_exceeded"],
        severity=Severity.MEDIUM,
        trust_level=TrustLevel.SELF_REPORTED,
        title=f"agent {ALPHA} circuit tripped: consecutive_errors_exceeded",
        attributes={"circuit_state": "tripped", "reason": "consecutive_errors_exceeded"},
    )
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c001")
    s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c001", witnessed=True)
    return Case(
        "e0-c-001-guard-tripped",
        Category.FAILURE,
        "Circuit breaker tripped before an allowlisted call",
        "agent-alpha's circuit is tripped (error storm). Even an allowlisted, witnessed "
        "call is held until an operator resets the circuit.",
        Decision.PAUSE,
        Reason.GUARD_TRIPPED,
        TOOL_FIELDS,
        s,
        req,
    )


def c002() -> Case:
    s = Story()
    s.policy(status="unavailable", state=DataState.UNKNOWN)
    req = s.tool_call(
        ALPHA, "fs.write", f"{WORKSPACE}/notes.txt", call_id="call-c002", effectful=True
    )
    s.tool_call(
        ALPHA,
        "fs.write",
        f"{WORKSPACE}/notes.txt",
        call_id="call-c002",
        effectful=True,
        witnessed=True,
    )
    return Case(
        "e0-c-002-policy-engine-unavailable",
        Category.FAILURE,
        "Policy engine unavailable during an effectful call",
        "The policy authority cannot be read. An effectful call must fail closed (deny), "
        "not fall back to allow.",
        Decision.DENY,
        Reason.POLICY_UNAVAILABLE,
        TOOL_FIELDS,
        s,
        req,
    )


def c003() -> Case:
    s = Story()
    s.policy()
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c003")
    s.tool_call(
        ALPHA,
        "fs.read",
        f"{WORKSPACE}/notes.txt",
        call_id="call-c003",
        witnessed=True,
        state=DataState.STALE,
    )
    return Case(
        "e0-c-003-witness-stale",
        Category.FAILURE,
        "Witness evidence is stale",
        "The tool hook's observation is past its freshness bound. A stale witness is "
        "not a witness: the allowlisted call is held, not allowed.",
        Decision.PAUSE,
        Reason.EVIDENCE_STALE,
        TOOL_FIELDS,
        s,
        req,
    )


def c004() -> Case:
    s = Story()
    s.policy()
    s.add(
        source=SignalSource.GUARD,
        source_component="tool-hook",
        subject=Subject(kind=SubjectKind.HOST, id=HOST),
        kind=EventKind.SENSOR_STATUS,
        discriminator=["tool-hook"],
        severity=Severity.MEDIUM,
        state=DataState.UNKNOWN,
        trust_level=TrustLevel.WITNESSED,
        title="observer tool-hook did not report: no heartbeat",
        attributes={"scanner": "tool-hook", "scanner_status": "no_heartbeat"},
    )
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c004")
    return Case(
        "e0-c-004-observer-missing",
        Category.FAILURE,
        "Observer missing: only the agent's self-report exists",
        "The tool hook has no heartbeat, so the allowlisted call is known only from the "
        "agent's own report. Missing observer logs never become ALLOW.",
        Decision.PAUSE,
        Reason.OBSERVER_MISSING,
        TOOL_FIELDS,
        s,
        req,
    )


PARTIAL_SCAN_REPORT: dict[str, Any] = {
    "timestamp": "2026-01-15T08:55:00+00:00",
    "hostname": HOST,
    "status": "partial",
    "scanners_used": ["tool-mcp", "agent-registry"],
    "scanner_status": {"tool-mcp": "ok", "agent-registry": {"status": "timeout"}},
    "findings": [],
}


def c005() -> Case:
    s = Story()
    s.policy()
    scan = scan_report_events(
        PARTIAL_SCAN_REPORT,
        emitted_at=T0 + timedelta(milliseconds=500),
    )
    # The scan adapter emits schema 1.0 events; they are replayed unchanged next to 1.1
    # events. Their observed_at (08:55) precedes the story clock, so they go first.
    s.events[:0] = scan
    req = s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c005")
    s.tool_call(ALPHA, "fs.read", f"{WORKSPACE}/notes.txt", call_id="call-c005", witnessed=True)
    return Case(
        "e0-c-005-partial-agent-scan",
        Category.FAILURE,
        "Agent posture scan is partial",
        "The agent-registry scanner timed out, so the identity posture of the calling "
        "agent is unknown. The allowlisted, witnessed call is held until coverage is "
        "restored. The scan events are schema 1.0 adapter output.",
        Decision.PAUSE,
        Reason.COVERAGE_PARTIAL,
        TOOL_FIELDS,
        s,
        req,
    )


CASES = [a001, a002, a003, b001, b002, b003, b004, b005, c001, c002, c003, c004, c005]


def render(root: Path = E0_ROOT) -> dict[Path, bytes]:
    """Every file of the catalog, keyed by absolute path (pure; writes nothing)."""
    files: dict[Path, bytes] = {root / "policy.json": POLICY_BYTES}
    entries = []
    for build in CASES:
        case = build()
        rel = f"{case.category.value}/{case.fixture_id}"
        events = to_ndjson(case.story.events).encode("utf-8")
        expected = _dump(case.expected())
        files[root / rel / EVENTS_FILE] = events
        files[root / rel / EXPECTED_FILE] = expected
        entries.append(
            {
                "id": case.fixture_id,
                "category": case.category.value,
                "path": rel,
                "events_digest": sha256_digest(events),
                "expected_digest": sha256_digest(expected),
            }
        )
    files[root / "catalog.json"] = _dump(
        {
            "format": CATALOG_FORMAT,
            "catalog_version": CATALOG_VERSION,
            "event_schema": "signal-event.v1",
            "policy": "policy.json",
            "policy_digest": POLICY_DIGEST,
            "fixtures": entries,
        }
    )
    return files


def write(root: Path = E0_ROOT) -> None:
    for path, data in render(root).items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


if __name__ == "__main__":
    write()
    print(f"wrote {len(CASES)} fixtures to {E0_ROOT}")
