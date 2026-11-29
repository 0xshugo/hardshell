"""Executable boundary: trusted readback, signed gate, then finite typed handlers.

#26 adds a fenced resource lease around every apply:

1. the lease is taken in the same ledger transaction as the replay claim, and a
   second plan for the same resource is denied with ``resource_locked``;
2. the handler receives the fencing token, and the commit is a compare-and-set on
   it, so a holder whose lease expired (or was reconciled away) cannot commit;
3. after an accepted effect the executor re-observes the resource and releases the
   lease only when the readback matches the plan's expected post-state. Mismatch,
   timeout or a missing readback marks the lease and the plan UNKNOWN and keeps
   the lease latched until ``hardshell executor reconcile``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from hardshell.adapters.base import (
    EvidenceRecord,
    ExecutionReceipt,
    ExecutionStatus,
    ResourceKind,
    ResourceRef,
)
from hardshell.executor.contract import AuthorizedPlan, SignedExecutorPlan
from hardshell.executor.coolify import DEFAULT_EXPECTED_POST_STATES
from hardshell.executor.replay import (
    FenceRejected,
    LeaseGrant,
    PersistentReplayStore,
    ResourceLocked,
)
from hardshell.executor.verify import ExecutorDenied, ExecutorVerifier

TypedOperation = Callable[[AuthorizedPlan, LeaseGrant], Awaitable[list[str]]]
Readback = Callable[[AuthorizedPlan, list[str]], Awaitable[Mapping[str, Any]]]

READBACK_MATCH = "match"


def expected_post_state(
    plan: AuthorizedPlan, defaults: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any] | None:
    """The signed expectation, else the adapter default for the operation."""
    if plan.expected_post_state is not None:
        return dict(plan.expected_post_state)
    default = defaults.get(plan.operation)
    return dict(default) if default else None


def readback_matches(expected: Mapping[str, Any], observed: Mapping[str, Any]) -> bool:
    """Every expected fact must be present and equal (type included)."""
    for key, want in expected.items():
        if key not in observed:
            return False
        got = observed[key]
        if type(got) is not type(want) or got != want:
            return False
    return True


class BoundedExecutor:
    """Keep keys, readback, replay ledger and operation handlers local.

    This is a reference dispatcher, not a hardened system service. In production,
    put it in an independently sandboxed process with a privileged local owner.
    """

    def __init__(
        self,
        verifier: ExecutorVerifier,
        replay: PersistentReplayStore,
        observe_digest: Callable[[AuthorizedPlan], Awaitable[str]],
        handlers: Mapping[str, TypedOperation],
        readback: Readback | None = None,
        *,
        lease_ttl_seconds: float = 120.0,
        readback_timeout_seconds: float = 60.0,
        default_post_states: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        if lease_ttl_seconds <= 0 or readback_timeout_seconds <= 0:
            raise ValueError("lease TTL and readback timeout must be positive")
        self.verifier = verifier
        self.replay = replay
        self.observe_digest = observe_digest
        self.handlers = dict(handlers)
        self.readback = readback
        self.lease_ttl_seconds = lease_ttl_seconds
        self.readback_timeout_seconds = readback_timeout_seconds
        self.default_post_states = dict(
            DEFAULT_EXPECTED_POST_STATES if default_post_states is None else default_post_states
        )

    async def preflight(self, request: SignedExecutorPlan) -> AuthorizedPlan:
        """Observe and authorize without claiming or contacting a write handler.

        Used for dry runs. Raises ExecutorDenied exactly as execute() would before
        its replay claim; never has side effects on the provider or the ledger.
        """
        # Use a deep copy, not a caller-owned mutable parameters dictionary.
        plan = request.plan.model_copy(deep=True)
        # Reading current provider state is mandatory and owned by this executor.
        current_digest = await self.observe_digest(plan)
        self.verifier.authorize(request, current_digest)
        if plan != request.plan:
            raise ExecutorDenied("request mutated during authorization")
        return plan

    def check_resource_free(self, plan: AuthorizedPlan) -> None:
        """Read-only lease check (dry run and the pre-claim gate)."""
        if self.replay.lease_for(plan) is not None:
            raise ResourceLocked()

    async def _post_effect_readback(
        self, plan: AuthorizedPlan, change_ids: list[str]
    ) -> tuple[str, dict[str, Any]]:
        expected = expected_post_state(plan, self.default_post_states)
        facts: dict[str, Any] = {"expected": expected, "observed": None}
        if expected is None:
            return "no_expectation", facts
        if self.readback is None:
            return "unavailable", facts
        try:
            observed = await asyncio.wait_for(
                self.readback(plan, list(change_ids)), timeout=self.readback_timeout_seconds
            )
        except TimeoutError:
            return "timeout", facts
        except Exception:
            return "unavailable", facts
        if not isinstance(observed, Mapping):
            return "unavailable", facts
        facts["observed"] = {str(k): v for k, v in observed.items()}
        if readback_matches(expected, facts["observed"]):
            return READBACK_MATCH, facts
        return "mismatch", facts

    async def execute(self, request: SignedExecutorPlan) -> ExecutionReceipt:
        plan = await self.preflight(request)
        handler = self.handlers.get(plan.operation)
        if handler is None:
            raise ExecutorDenied("no trusted handler for the approved operation")
        # Claim once, durably, and take the resource lease before contacting the
        # provider: both or neither. A duplicate plan is denied first, then a
        # resource another plan holds (resource_locked); either way nothing changes.
        lease = self.replay.claim(plan, lease_ttl_seconds=self.lease_ttl_seconds)
        assert lease is not None
        started = datetime.now(UTC)
        status = ExecutionStatus.ACCEPTED
        error_code: str | None = None
        change_ids: list[str] = []
        try:
            # The fencing token travels with the adapter call.
            change_ids = await handler(plan, lease)
            if not isinstance(change_ids, list) or not all(isinstance(x, str) for x in change_ids):
                raise TypeError("handler returned invalid receipt identifiers")
        except Exception:
            # After claim, we cannot safely infer whether the provider acted.
            status = ExecutionStatus.UNKNOWN
            # Never let a malformed handler result into the ledger or the receipt.
            if not isinstance(change_ids, list) or not all(isinstance(x, str) for x in change_ids):
                change_ids = []
        try:
            # Fenced commit: compare-and-set on the token.
            self.replay.record_outcome(plan, status.value, change_ids, lease=lease)
        except FenceRejected:
            # Our lease expired or was reconciled while we were in the provider.
            status = ExecutionStatus.UNKNOWN
            error_code = "fencing_token_stale"
        except Exception:
            # The side effect may already have happened: never surface this as a
            # denial. The ledger row stays CLAIMED, which reconciles as UNKNOWN.
            status = ExecutionStatus.UNKNOWN
            error_code = "ledger_record_failed"

        resource = ResourceRef(
            provider=plan.adapter_id,
            kind=ResourceKind(plan.resource_kind),
            external_id=plan.resource_id,
            environment=plan.environment,
        )
        evidence: list[EvidenceRecord] = []
        lease_state = "held"
        message = "Outcome unknown; reconcile before any retry."
        if status == ExecutionStatus.ACCEPTED:
            verdict, facts = await self._post_effect_readback(plan, change_ids)
            evidence.append(
                EvidenceRecord(
                    evidence_id=f"executor-readback-{uuid4()}",
                    resource=resource,
                    source="hardshell.executor.readback",
                    facts={**facts, "verdict": verdict},
                )
            )
            if verdict != READBACK_MATCH:
                status = ExecutionStatus.UNKNOWN
                error_code = f"readback_{verdict}"
            elif self.replay.release(lease):
                lease_state = "released"
                message = "Post-effect readback matched the expected state; lease released."
            else:
                # Matched, but the lease is no longer ours to release (expired).
                status = ExecutionStatus.UNKNOWN
                error_code = "lease_release_failed"
        if status == ExecutionStatus.UNKNOWN:
            error_code = error_code or "handler_outcome_unknown"
            if self.replay.latch_unknown(plan, lease, error_code):
                lease_state = "unknown"
        evidence.append(
            EvidenceRecord(
                evidence_id=f"executor-lease-{uuid4()}",
                resource=resource,
                source="hardshell.executor.lease",
                facts={
                    "fence": lease.fence,
                    "state": lease_state,
                    "expires_at": lease.expires_at,
                },
            )
        )
        return ExecutionReceipt(
            receipt_id=f"executor-{uuid4()}",
            adapter_id=plan.adapter_id,
            plan_id=str(plan.plan_id),
            resource=resource,
            status=status,
            started_at=started,
            external_change_ids=change_ids,
            evidence=evidence,
            error_code=error_code,
            message=message,
        )
