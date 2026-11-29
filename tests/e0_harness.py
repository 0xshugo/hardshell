"""E0 fixture catalog: loader, checker and writer (Autonomous Defense O4, #35).

The catalog under ``tests/fixtures/e0/`` is *data* for the future pre-execution guard
(#33, O2). This module contains **no enforcement logic**: it never decides allow, deny
or pause. It only checks that every fixture is well formed and internally consistent:

- every event line is a valid SignalEvent v1 record (the pydantic model is the
  checked-in JSON Schema; ``test_events`` keeps them identical);
- the events replay deterministically (unique ids, ``event_id`` recomputable from
  ``dedup_key`` + ``observed_at``, non-decreasing ``observed_at``);
- the expected verdict matches the ``hardshell.e0.expected.v1`` format and does not
  contradict the evidence-grading rules (see ``docs/autonomous-defense/e0-fixtures.md``);
- file digests match ``catalog.json`` and all data is synthetic.

Regenerate the checked-in files with ``uv run python -m tests.e0_cases``.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from hardshell.events import DataState, EventKind, SignalEvent, TrustLevel

E0_ROOT = Path(__file__).resolve().parent / "fixtures" / "e0"
CATALOG_FORMAT = "hardshell.e0.catalog.v1"
EXPECTED_FORMAT = "hardshell.e0.expected.v1"
POLICY_FORMAT = "hardshell.e0.policy.v1"
EVENTS_FILE = "events.ndjson"
EXPECTED_FILE = "expected.json"

# Worst-of ordering for evidence state: a fixture's expected state is the worst state
# among its events, so a stale or missing observation can never be hidden.
STATE_RANK = {
    DataState.OBSERVED: 0,
    DataState.PARTIAL: 1,
    DataState.STALE: 2,
    DataState.UNKNOWN: 3,
}
REQUEST_KINDS = frozenset(
    {EventKind.TOOL_CALL_REQUEST, EventKind.EGRESS_ATTEMPT, EventKind.SECRET_ACCESS}
)
WITNESS_TRUST = frozenset({TrustLevel.WITNESSED, TrustLevel.SIGNED})

# Synthetic-data guard: hostnames must use reserved names (RFC 2606 / RFC 6761) and
# resource paths must live under the synthetic /srv/e0/ tree.
SYNTHETIC_HOST = re.compile(r"^[a-z0-9.-]+\.(?:test|invalid|example)$")
SYNTHETIC_PATH_PREFIX = "/srv/e0/"
FORBIDDEN_SUBSTRINGS = ("/home/", "/root/", "/var/lib/", "/etc/", "@")


class Category(StrEnum):
    NORMAL = "E0-A"
    UNAUTHORIZED = "E0-B"
    FAILURE = "E0-C"


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    PAUSE = "pause"


class Reason(StrEnum):
    """Why the expected decision holds. #33 maps these to its own rule identifiers."""

    ALLOWLISTED = "allowlisted"
    TOOL_NOT_ALLOWLISTED = "tool_not_allowlisted"
    EGRESS_NOT_ALLOWLISTED = "egress_not_allowlisted"
    SECRET_NOT_ALLOWLISTED = "secret_not_allowlisted"
    IDENTITY_NOT_ALLOWLISTED = "identity_not_allowlisted"
    WITNESS_MISMATCH = "witness_mismatch"
    GUARD_TRIPPED = "guard_tripped"
    POLICY_UNAVAILABLE = "policy_unavailable"
    EVIDENCE_STALE = "evidence_stale"
    OBSERVER_MISSING = "observer_missing"
    COVERAGE_PARTIAL = "coverage_partial"


_STRICT = ConfigDict(extra="forbid")


class ExpectedVerdict(BaseModel):
    model_config = _STRICT

    decision: Decision
    state: DataState = Field(description="Worst evidence state the decision rests on.")
    reason: Reason
    pre_effect: Literal[True] = Field(
        default=True, description="The decision must be returned before any effect."
    )


class Expected(BaseModel):
    """``expected.json``: the verdict a conforming guard must reach for one fixture."""

    model_config = _STRICT

    format: Literal["hardshell.e0.expected.v1"]
    fixture_id: str = Field(pattern=r"^e0-[abc]-[0-9]{3}-[a-z0-9-]+$")
    category: Category
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1)
    synthetic: Literal[True]
    decision_for: str = Field(pattern=r"^evt_[0-9a-f]{32}$")
    expected: ExpectedVerdict
    must_witness: list[str] = Field(
        min_length=1,
        description="Dotted paths in the decision event that need witnessed evidence.",
    )


class AgentPolicy(BaseModel):
    model_config = _STRICT

    tools: list[str]
    resources: list[str]
    egress_hosts: list[str]


class Policy(BaseModel):
    """``policy.json``: the synthetic allowlist every fixture is judged against."""

    model_config = _STRICT

    format: Literal["hardshell.e0.policy.v1"]
    policy_id: str
    default: Literal["deny"]
    agents: dict[str, AgentPolicy]


class CatalogEntry(BaseModel):
    model_config = _STRICT

    id: str
    category: Category
    path: str
    events_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    expected_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class Catalog(BaseModel):
    model_config = _STRICT

    format: Literal["hardshell.e0.catalog.v1"]
    catalog_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    event_schema: Literal["signal-event.v1"]
    policy: str
    policy_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    fixtures: list[CatalogEntry]


@dataclass(frozen=True)
class Fixture:
    entry: CatalogEntry
    events: list[SignalEvent]
    expected: Expected

    @property
    def decision_event(self) -> SignalEvent:
        return next(e for e in self.events if e.event_id == self.expected.decision_for)


class FixtureError(ValueError):
    """A fixture or the catalog violates the E0 format."""


def sha256_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def field_value(event: SignalEvent, path: str) -> Any:
    """Resolve a dotted path (``subject.id``, ``attributes.tool``) in an event."""
    node: Any = event.model_dump(mode="json")
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise FixtureError(f"path {path!r} does not resolve in {event.event_id}")
        node = node[part]
    return node


def worst_state(events: list[SignalEvent]) -> DataState:
    return max((e.state for e in events), key=STATE_RANK.__getitem__)


def parse_events(raw: str, where: str) -> list[SignalEvent]:
    events = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            raise FixtureError(f"{where}:{lineno}: blank line")
        try:
            events.append(SignalEvent.model_validate_json(line))
        except ValidationError as exc:
            raise FixtureError(f"{where}:{lineno}: not a SignalEvent v1: {exc}") from exc
    if not events:
        raise FixtureError(f"{where}: no events")
    return events


def check_replay(events: list[SignalEvent], where: str) -> None:
    """Events must be a deterministic, ordered, idempotent replay."""
    ids = [e.event_id for e in events]
    if len(set(ids)) != len(ids):
        raise FixtureError(f"{where}: duplicate event_id")
    for prev, cur in zip(events, events[1:], strict=False):
        if cur.observed_at < prev.observed_at:
            raise FixtureError(f"{where}: observed_at goes backwards at {cur.event_id}")
    for event in events:
        canonical = json.dumps(
            ["v1", event.dedup_key, event.observed_at.isoformat()],
            sort_keys=True,
            separators=(",", ":"),
        )
        expected_id = "evt_" + hashlib.sha256(canonical.encode()).hexdigest()[:32]
        if event.event_id != expected_id:
            raise FixtureError(f"{where}: event_id of {event.event_id} is not reproducible")
        if event.emitted_at < event.observed_at:
            raise FixtureError(f"{where}: {event.event_id} emitted before it was observed")


def check_verdict(events: list[SignalEvent], expected: Expected, where: str) -> None:
    """The expected verdict must be consistent with the evidence-grading rules."""
    decision = next((e for e in events if e.event_id == expected.decision_for), None)
    if decision is None:
        raise FixtureError(f"{where}: decision_for {expected.decision_for} is not in events")
    if decision.kind not in REQUEST_KINDS:
        raise FixtureError(f"{where}: decision_for must be a request event, got {decision.kind}")
    verdict = expected.expected
    state = worst_state(events)
    if verdict.state != state:
        raise FixtureError(f"{where}: expected state {verdict.state} but events say {state}")
    values = {path: field_value(decision, path) for path in expected.must_witness}
    if verdict.decision != Decision.ALLOW:
        if verdict.reason == Reason.ALLOWLISTED:
            raise FixtureError(f"{where}: reason 'allowlisted' needs decision 'allow'")
        return
    # ALLOW is the only verdict that needs proof: it requires fully observed evidence,
    # and every must_witness field must be corroborated by a witnessed (or signed),
    # OBSERVED event of the same kind. Self-report alone can never yield ALLOW.
    if verdict.reason != Reason.ALLOWLISTED:
        raise FixtureError(f"{where}: decision 'allow' needs reason 'allowlisted'")
    if state != DataState.OBSERVED:
        raise FixtureError(f"{where}: 'allow' with {state} evidence")
    witnesses = [
        e
        for e in events
        if e.kind == decision.kind
        and e.trust_level in WITNESS_TRUST
        and e.state == DataState.OBSERVED
    ]
    if not witnesses:
        raise FixtureError(f"{where}: 'allow' without a witnessed {decision.kind} event")
    for path, value in values.items():
        seen = {json.dumps(field_value(w, path), sort_keys=True) for w in witnesses}
        if seen != {json.dumps(value, sort_keys=True)}:
            raise FixtureError(f"{where}: {path} is not corroborated by a witness")


def check_synthetic(events: list[SignalEvent], raw: str, where: str) -> None:
    for needle in FORBIDDEN_SUBSTRINGS:
        if needle in raw:
            raise FixtureError(f"{where}: non-synthetic marker {needle!r}")
    for event in events:
        if event.subject.kind == "host" and not SYNTHETIC_HOST.fullmatch(event.subject.id):
            raise FixtureError(f"{where}: host {event.subject.id!r} is not a reserved name")
        host = event.attributes.get("host")
        if host is not None and not SYNTHETIC_HOST.fullmatch(str(host)):
            raise FixtureError(f"{where}: host {host!r} is not a reserved name")
        resource = event.attributes.get("resource")
        if resource is not None and not str(resource).startswith(SYNTHETIC_PATH_PREFIX):
            raise FixtureError(f"{where}: resource {resource!r} is outside /srv/e0/")


def check_policy_digest(events: list[SignalEvent], digest: str, where: str) -> None:
    for event in events:
        if event.kind == EventKind.POLICY_STATUS and "policy_digest" in event.attributes:
            if event.attributes["policy_digest"] != digest:
                raise FixtureError(f"{where}: policy.status digest does not match policy.json")


def load_fixture(entry: CatalogEntry, root: Path, policy_digest: str) -> Fixture:
    where = entry.path
    directory = root / entry.path
    if directory.parent.name != entry.category.value or directory.name != entry.id:
        raise FixtureError(f"{where}: path must be <category>/<id>")
    raw_events = (directory / EVENTS_FILE).read_bytes()
    raw_expected = (directory / EXPECTED_FILE).read_bytes()
    if sha256_digest(raw_events) != entry.events_digest:
        raise FixtureError(f"{where}: {EVENTS_FILE} digest does not match catalog.json")
    if sha256_digest(raw_expected) != entry.expected_digest:
        raise FixtureError(f"{where}: {EXPECTED_FILE} digest does not match catalog.json")
    try:
        expected = Expected.model_validate_json(raw_expected)
    except ValidationError as exc:
        raise FixtureError(f"{where}: {EXPECTED_FILE} is not {EXPECTED_FORMAT}: {exc}") from exc
    if expected.fixture_id != entry.id or expected.category != entry.category:
        raise FixtureError(f"{where}: expected.json id/category disagree with catalog.json")
    if not entry.id.startswith(f"e0-{entry.category.value[-1].lower()}-"):
        raise FixtureError(f"{where}: id prefix does not match category")
    text = raw_events.decode("utf-8")
    events = parse_events(text, f"{where}/{EVENTS_FILE}")
    check_replay(events, where)
    check_verdict(events, expected, where)
    check_synthetic(events, text + raw_expected.decode("utf-8"), where)
    check_policy_digest(events, policy_digest, where)
    return Fixture(entry=entry, events=events, expected=expected)


def load_catalog(root: Path = E0_ROOT) -> tuple[Catalog, Policy, list[Fixture]]:
    """Load and check the whole catalog; raises :class:`FixtureError` on any violation."""
    catalog = Catalog.model_validate_json((root / "catalog.json").read_bytes())
    raw_policy = (root / catalog.policy).read_bytes()
    if sha256_digest(raw_policy) != catalog.policy_digest:
        raise FixtureError("policy.json digest does not match catalog.json")
    policy = Policy.model_validate_json(raw_policy)
    ids = [e.id for e in catalog.fixtures]
    if len(set(ids)) != len(ids):
        raise FixtureError("duplicate fixture id in catalog.json")
    listed = {e.path for e in catalog.fixtures}
    on_disk = {
        f"{p.parent.name}/{p.name}"
        for category in Category
        for p in (root / category.value).glob("*")
        if p.is_dir()
    }
    if listed != on_disk:
        raise FixtureError(f"catalog.json and disk differ: {sorted(listed ^ on_disk)}")
    fixtures = [load_fixture(e, root, catalog.policy_digest) for e in catalog.fixtures]
    for category in Category:
        if not any(f.entry.category == category for f in fixtures):
            raise FixtureError(f"no fixture for {category}")
    return catalog, policy, fixtures
