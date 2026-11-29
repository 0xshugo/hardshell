"""#26 resource leases: serialization, fencing, post-effect readback, reconcile.

No real Coolify: providers are in-process fakes or httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from typer.testing import CliRunner

from hardshell.adapters.base import ExecutionStatus
from hardshell.cli import app
from hardshell.executor import (
    BoundedExecutor,
    CoolifyReadback,
    CoolifyWriteHandler,
    ExecutorDenied,
    ExecutorVerifier,
    FenceRejected,
    KeyPurpose,
    OperationScope,
    PersistentReplayStore,
    ResourceLocked,
    signed_bytes,
)
from hardshell.executor.contract import payload_bytes
from hardshell.executor.daemon import (
    ACCEPTED,
    DENIED,
    UNKNOWN,
    AuditLog,
    ExecutorDaemon,
    lease_ttl_seconds,
    verify_audit_chain,
)
from hardshell.executor.reconcile import (
    ReconcileRefused,
    ack_file_allows,
    clear_lease,
    list_leases,
    reconcilable,
)
from tests.test_executor_daemon import ME, envelope, make_config
from tests.test_executor_security import bundle, keys, signed_request  # noqa: F401

POST_OK = {"deployment_status": "finished", "status_phase": "running"}


class WallClock:
    """Injected wall clock for lease expiry (the store uses time.time by default)."""

    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def ledger_dir(tmp_path: Path) -> Path:
    path = tmp_path / "ledger"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture()
def audit_dir(tmp_path: Path) -> Path:
    path = tmp_path / "log"
    path.mkdir(mode=0o750)
    return path


def fresh(plan, **update):
    return plan.model_copy(update={"plan_id": uuid4(), "nonce": uuid4(), **update})


def two_resource_policy(policy):
    scope = policy.allowed_operations["coolify.deploy"]
    wider = OperationScope(
        adapter_id=scope.adapter_id,
        resource_kind=scope.resource_kind,
        resource_ids=frozenset({"postiz-only", "other-app-1"}),
        permitted_parameters=scope.permitted_parameters,
    )
    return policy.model_copy(update={"allowed_operations": {"coolify.deploy": wider}})


def make_executor(store, policy, evidence, *, handler=None, readback=None, **kwargs):
    async def observe(_plan):
        return evidence

    async def deploy(_plan, _lease):
        return ["deployment-1"]

    async def matching(_plan, _ids):
        return dict(POST_OK)

    return BoundedExecutor(
        ExecutorVerifier(policy),
        store,
        observe,
        {"coolify.deploy": handler or deploy},
        matching if readback is None else readback,
        **kwargs,
    )


def claim_status(path: Path, plan) -> str | None:
    with sqlite3.connect(path) as db:
        row = db.execute(
            "SELECT status FROM claims WHERE plan_id=?", (str(plan.plan_id),)
        ).fetchone()
    return row[0] if row else None


# ------------------------------------------------------------ serialization


async def test_concurrent_plans_on_same_resource_one_wins(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    path = ledger_dir / "replay.sqlite3"
    entered = asyncio.Event()
    release = asyncio.Event()
    calls: list[str] = []

    async def slow(p, lease):
        calls.append(str(p.plan_id))
        entered.set()
        await release.wait()
        return ["deployment-1"]

    # Two executors on separate store handles = two processes sharing the ledger.
    first = make_executor(PersistentReplayStore(path), policy, plan.evidence_digest, handler=slow)
    second = make_executor(PersistentReplayStore(path), policy, plan.evidence_digest, handler=slow)
    other = fresh(plan)
    task = asyncio.create_task(first.execute(signed_request(keys_, plan, tmp_path)))
    await entered.wait()
    with pytest.raises(ExecutorDenied, match="resource_locked"):
        await second.execute(signed_request(keys_, other, tmp_path))
    release.set()
    receipt = await task
    assert receipt.status == ExecutionStatus.ACCEPTED
    assert calls == [str(plan.plan_id)]
    # The loser was denied before claim: its plan is not consumed.
    assert claim_status(path, other) is None
    # After a matching readback the lease is released and the next plan proceeds.
    assert (await second.execute(signed_request(keys_, other, tmp_path))).status == "accepted"


def test_racing_claims_from_threads_have_exactly_one_winner(bundle, ledger_dir):  # noqa: F811
    _, plan, _ = bundle
    path = ledger_dir / "replay.sqlite3"
    PersistentReplayStore(path)
    plans = [fresh(plan) for _ in range(8)]
    barrier = threading.Barrier(len(plans))
    results: list[object] = []
    lock = threading.Lock()

    def worker(candidate):
        store = PersistentReplayStore(path)
        barrier.wait()
        try:
            outcome: object = store.claim(candidate, lease_ttl_seconds=60)
        except ExecutorDenied as exc:
            outcome = str(exc)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker, args=(p,)) for p in plans]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    grants = [r for r in results if not isinstance(r, str)]
    assert len(grants) == 1
    assert sorted(r for r in results if isinstance(r, str)) == ["resource_locked"] * 7
    # Only the winner's claim exists: denied plans were rolled back entirely.
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM claims").fetchone() == (1,)


async def test_different_resources_both_proceed(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    policy = two_resource_policy(policy)
    path = ledger_dir / "replay.sqlite3"
    gate = asyncio.Event()
    fences: list[int] = []

    async def held(_p, lease):
        fences.append(lease.fence)
        await gate.wait()
        return ["deployment-1"]

    a = make_executor(PersistentReplayStore(path), policy, plan.evidence_digest, handler=held)
    b = make_executor(PersistentReplayStore(path), policy, plan.evidence_digest, handler=held)
    other = fresh(plan, resource_id="other-app-1")
    tasks = [
        asyncio.create_task(a.execute(signed_request(keys_, plan, tmp_path / "a"))),
        asyncio.create_task(b.execute(signed_request(keys_, other, tmp_path / "b"))),
    ]
    while len(fences) < 2:
        await asyncio.sleep(0.01)
    gate.set()
    receipts = await asyncio.gather(*tasks)
    assert [r.status for r in receipts] == ["accepted", "accepted"]
    assert sorted(fences) == [1, 2]  # one monotonic counter across resources
    assert PersistentReplayStore(path).leases() == []


@pytest.fixture(autouse=True)
def _sign_dirs(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()


# ------------------------------------------------------------------ fencing


async def test_expired_holder_cannot_commit(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    clock = WallClock()
    path = ledger_dir / "replay.sqlite3"
    store = PersistentReplayStore(path, clock=clock)

    async def stalls_past_ttl(_p, _lease):
        clock.now += 61  # the provider call outlives the lease
        return ["deployment-1"]

    executor = make_executor(
        store, policy, plan.evidence_digest, handler=stalls_past_ttl, lease_ttl_seconds=60
    )
    receipt = await executor.execute(signed_request(keys_, plan, tmp_path))
    assert receipt.status == ExecutionStatus.UNKNOWN
    assert receipt.error_code == "fencing_token_stale"
    # The commit was refused, then the plan and lease were latched UNKNOWN.
    assert claim_status(path, plan) == "unknown"
    [lease] = store.leases()
    assert lease.state == "unknown" and lease.expired(clock.now)
    # And the resource stays locked: no blind TTL reuse.
    with pytest.raises(ResourceLocked):
        store.claim(fresh(plan), lease_ttl_seconds=60)


def test_split_brain_old_fence_is_rejected_after_takeover(bundle, ledger_dir):  # noqa: F811
    _, plan, _ = bundle
    clock = WallClock()
    path = ledger_dir / "replay.sqlite3"
    store = PersistentReplayStore(path, clock=clock)
    old = store.claim(plan, lease_ttl_seconds=30)
    clock.now += 31
    store.reconcile_clear(str(plan.plan_id))  # operator clears the expired lease
    newer_plan = fresh(plan)
    new = store.claim(newer_plan, lease_ttl_seconds=30)
    assert new.fence > old.fence
    # The paused old holder wakes up: commit, release and assert all refuse.
    with pytest.raises(FenceRejected):
        store.record_outcome(plan, "accepted", ["x"], lease=old)
    with pytest.raises(FenceRejected):
        store.assert_fence(old)
    assert store.release(old) is False
    assert store.latch_unknown(plan, old, "late") is False
    # The new holder is unaffected.
    store.record_outcome(newer_plan, "accepted", ["y"], lease=new)
    assert store.release(new) is True


async def test_handler_receives_fencing_token_and_coolify_sends_it(bundle):  # noqa: F811
    _, plan, _ = bundle
    seen = {}

    def transport(request):
        seen["fence"] = request.headers.get("X-Hardshell-Fencing-Token")
        return httpx.Response(200, json={"deployment_uuid": "dep-123456"})

    from hardshell.executor.replay import LeaseGrant

    lease = LeaseGrant("coolify", "application", "postiz-only", str(plan.plan_id), 42, 1, 0, 9)
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        handler = CoolifyWriteHandler("https://coolify.example/api/v1", "tok", client=client)
        assert await handler(plan, lease) == ["dep-123456"]
        assert seen["fence"] == "42"
        wrong = LeaseGrant("coolify", "application", "postiz-only", str(uuid4()), 43, 1, 0, 9)
        with pytest.raises(ExecutorDenied, match="lease"):
            await handler(plan, wrong)


# ----------------------------------------------------------------- readback


@pytest.mark.parametrize(
    ("observed", "code"),
    [
        ({"deployment_status": "failed", "status_phase": "running"}, "readback_mismatch"),
        ({"status_phase": "running"}, "readback_mismatch"),  # missing fact
        ({"deployment_status": "finished", "status_phase": "exited"}, "readback_mismatch"),
        (RuntimeError("readback api down"), "readback_unavailable"),
        ("hang", "readback_timeout"),
    ],
)
async def test_readback_mismatch_or_timeout_latches_unknown(
    bundle,  # noqa: F811
    ledger_dir,
    tmp_path,
    observed,
    code,
):
    keys_, plan, policy = bundle
    path = ledger_dir / "replay.sqlite3"
    store = PersistentReplayStore(path)

    async def readback(_p, _ids):
        if isinstance(observed, Exception):
            raise observed
        if observed == "hang":
            await asyncio.sleep(5)
        return observed

    executor = make_executor(
        store, policy, plan.evidence_digest, readback=readback, readback_timeout_seconds=0.05
    )
    receipt = await executor.execute(signed_request(keys_, plan, tmp_path))
    assert receipt.status == ExecutionStatus.UNKNOWN
    assert receipt.error_code == code
    assert claim_status(path, plan) == "unknown"
    [lease] = store.leases()
    assert lease.state == "unknown" and lease.reason == code
    sources = {e.source: e.facts for e in receipt.evidence}
    assert sources["hardshell.executor.lease"]["state"] == "unknown"
    assert sources["hardshell.executor.readback"]["expected"] == POST_OK
    with pytest.raises(ExecutorDenied, match="resource_locked"):
        await executor.execute(signed_request(keys_, fresh(plan), tmp_path))


async def test_missing_readback_is_unknown_not_released(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    store = PersistentReplayStore(ledger_dir / "replay.sqlite3")
    executor = make_executor(store, policy, plan.evidence_digest)
    executor.readback = None
    receipt = await executor.execute(signed_request(keys_, plan, tmp_path))
    assert receipt.error_code == "readback_unavailable"
    assert [lease.state for lease in store.leases()] == ["unknown"]


async def test_signed_expected_post_state_overrides_default(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    store = PersistentReplayStore(ledger_dir / "replay.sqlite3")
    strict = fresh(plan, expected_post_state={"status": "running:healthy"})

    async def readback(_p, _ids):
        return {"status": "running:unhealthy", **POST_OK}

    executor = make_executor(store, policy, plan.evidence_digest, readback=readback)
    receipt = await executor.execute(signed_request(keys_, strict, tmp_path))
    assert receipt.error_code == "readback_mismatch"


def test_unset_expected_post_state_keeps_signed_bytes_stable(bundle):  # noqa: F811
    _, plan, _ = bundle
    assert b"expected_post_state" not in payload_bytes(plan)
    with_state = plan.model_copy(update={"expected_post_state": {"status_phase": "running"}})
    assert b'"expected_post_state"' in signed_bytes(with_state, KeyPurpose.APPROVAL)
    with pytest.raises(ValueError):
        type(plan).model_validate(
            {**plan.model_dump(mode="json"), "expected_post_state": {"Bad Key": "x"}}
        )


async def test_coolify_readback_polls_deployment_then_app_status(bundle):  # noqa: F811
    _, plan, _ = bundle
    statuses = iter(["queued", "in_progress", "finished"])
    paths: list[str] = []
    sleeps: list[float] = []

    def transport(request):
        paths.append(request.url.path)
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Bearer read-token"
        if "/deployments/" in request.url.path:
            return httpx.Response(200, json={"status": next(statuses)})
        return httpx.Response(200, json={"status": "running:healthy", "secret": "nope"})

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        readback = CoolifyReadback(
            "https://coolify.example/api/v1",
            "read-token",
            client=client,
            poll_interval_seconds=2,
            sleep=fake_sleep,
        )
        facts = await readback(plan, ["dep-123456"])
    assert facts == {
        "deployment_status": "finished",
        "status": "running:healthy",
        "status_phase": "running",
        "health": "healthy",
    }
    assert paths[-1] == "/api/v1/applications/postiz-only"
    assert sleeps == [2, 2]


# ------------------------------------------------------------------ restart


async def test_lease_survives_restart_and_is_never_blindly_reused(bundle, ledger_dir, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    clock = WallClock()
    path = ledger_dir / "replay.sqlite3"
    # Process dies between claim and commit: lease and claim remain.
    grant = PersistentReplayStore(path, clock=clock).claim(plan, lease_ttl_seconds=60)
    restarted = PersistentReplayStore(path, clock=clock)
    [lease] = restarted.leases()
    assert (lease.plan_id, lease.fence, lease.state) == (str(plan.plan_id), grant.fence, "held")
    assert claim_status(path, plan) == "claimed"
    executor = make_executor(restarted, policy, plan.evidence_digest)
    with pytest.raises(ExecutorDenied, match="resource_locked"):
        await executor.execute(signed_request(keys_, fresh(plan), tmp_path))
    clock.now += 3600  # long expired: still locked until an operator reconciles
    with pytest.raises(ExecutorDenied, match="resource_locked"):
        await executor.execute(signed_request(keys_, fresh(plan), tmp_path))
    assert [item.plan_id for item in reconcilable(restarted)] == [str(plan.plan_id)]


# --------------------------------------------------------------- reconcile


@pytest.fixture()
def latched(bundle, ledger_dir, audit_dir):  # noqa: F811
    """An UNKNOWN lease, an expired lease and a live lease on three resources."""
    _, plan, _ = bundle
    clock = WallClock()
    store = PersistentReplayStore(ledger_dir / "replay.sqlite3", clock=clock)
    unknown_plan = plan
    expired_plan = fresh(plan, resource_id="other-app-1")
    live_plan = fresh(plan, resource_id="third-app-1")
    unknown = store.claim(unknown_plan, lease_ttl_seconds=600)
    store.latch_unknown(unknown_plan, unknown, "readback_mismatch")
    store.claim(expired_plan, lease_ttl_seconds=10)
    clock.now += 20
    store.claim(live_plan, lease_ttl_seconds=600)
    audit = AuditLog(audit_dir / "audit.jsonl")
    return store, audit, unknown_plan, expired_plan, live_plan


def _ack(tmp_path: Path, *plan_ids: str, mode: int = 0o644) -> Path:
    path = tmp_path / "reconcile.ack"
    path.write_text("\n".join(plan_ids) + "\n")
    path.chmod(mode)
    return path


def test_reconcile_lists_unknown_and_expired_only(latched):
    store, audit, unknown_plan, expired_plan, _live = latched
    listed = list_leases(store, audit)
    assert {item["plan_id"] for item in listed} == {
        str(unknown_plan.plan_id),
        str(expired_plan.plan_id),
    }
    states = {item["plan_id"]: (item["state"], item["expired"]) for item in listed}
    assert states[str(unknown_plan.plan_id)] == ("unknown", False)
    assert states[str(expired_plan.plan_id)] == ("held", True)
    records = [json.loads(x) for x in audit.path.read_text().splitlines()]
    assert records[-1]["event"] == "reconcile.list" and records[-1]["count"] == 2


def test_reconcile_clear_is_fail_closed(latched, tmp_path):
    store, audit, unknown_plan, _expired, live_plan = latched
    pid = str(unknown_plan.plan_id)
    me = (os.getuid(),)
    # No acknowledgement at all.
    with pytest.raises(ReconcileRefused, match="acknowledgement_required"):
        clear_lease(store, audit, pid, ack_file=tmp_path / "missing.ack", euid=1000)
    # --operator without root.
    with pytest.raises(ReconcileRefused, match="operator_ack_requires_root"):
        clear_lease(store, audit, pid, operator="shugo", euid=1000)
    # Ack file that does not name this plan, is group-writable, or untrusted owner.
    with pytest.raises(ReconcileRefused):
        clear_lease(store, audit, pid, ack_file=_ack(tmp_path, str(uuid4())), trusted_uids=me)
    with pytest.raises(ReconcileRefused):
        clear_lease(store, audit, pid, ack_file=_ack(tmp_path, pid, mode=0o664), trusted_uids=me)
    assert not ack_file_allows(_ack(tmp_path, pid), pid, trusted_uids=(os.getuid() + 1,))
    link = tmp_path / "link.ack"
    link.symlink_to(_ack(tmp_path, pid))
    assert not ack_file_allows(link, pid, trusted_uids=me)
    # Malformed plan id.
    with pytest.raises(ReconcileRefused, match="invalid_plan_id"):
        clear_lease(store, audit, "not-a-uuid", operator="shugo", euid=0)
    # A live lease is refused even with a valid acknowledgement.
    with pytest.raises(ReconcileRefused, match="lease is live"):
        clear_lease(store, audit, str(live_plan.plan_id), operator="shugo", euid=0)
    assert len(store.leases()) == 3
    denials = [
        json.loads(x) for x in audit.path.read_text().splitlines() if "reconcile.denied" in x
    ]
    assert len(denials) == 6
    assert verify_audit_chain(audit.path) >= 6


def test_reconcile_clear_with_ack_file_or_root_operator(latched, bundle, tmp_path):  # noqa: F811
    store, audit, unknown_plan, expired_plan, _live = latched
    pid = str(unknown_plan.plan_id)
    result = clear_lease(
        store, audit, pid, ack_file=_ack(tmp_path, pid), trusted_uids=(os.getuid(),), euid=1000
    )
    assert result["status"] == "cleared" and result["via"] == "ack_file"
    assert result["lease"]["state"] == "unknown"
    assert claim_status(store.path, unknown_plan) == "reconciled"
    # Second clear of the same plan: nothing to clear.
    with pytest.raises(ReconcileRefused, match="no lease"):
        clear_lease(store, audit, pid, ack_file=_ack(tmp_path, pid), trusted_uids=(os.getuid(),))
    # The expired lease, by a root operator acknowledgement.
    other = clear_lease(store, audit, str(expired_plan.plan_id), operator="aramoto", euid=0)
    assert other["via"] == "operator"
    events = [json.loads(x)["event"] for x in audit.path.read_text().splitlines()]
    assert events.count("reconcile.intent") == 3
    assert events.count("reconcile.cleared") == 2
    verify_audit_chain(audit.path)
    # The resource is free again: a new plan takes a fresh, higher fence.
    grant = store.claim(fresh(unknown_plan), lease_ttl_seconds=60)
    assert grant.fence > max(
        lease.fence for lease in store.leases() if lease.plan_id != grant.plan_id
    )


def test_reconcile_refuses_when_intent_cannot_be_audited(latched, monkeypatch):
    store, audit, unknown_plan, _expired, _live = latched
    from hardshell.executor.daemon import AuditUnavailable

    def broken(*_a, **_k):
        raise AuditUnavailable("disk full")

    monkeypatch.setattr(audit, "append", broken)
    with pytest.raises(ReconcileRefused, match="audit_unavailable"):
        clear_lease(store, audit, str(unknown_plan.plan_id), operator="shugo", euid=0)
    assert len(store.leases()) == 3


def test_cli_reconcile_list_and_refusal(latched, tmp_path):
    store, audit, unknown_plan, _expired, _live = latched
    runner = CliRunner()
    base = ["executor", "reconcile", "--ledger", str(store.path), "--audit-log", str(audit.path)]
    listed = runner.invoke(app, base)
    assert listed.exit_code == 0, listed.output
    # The CLI uses the real wall clock, so only the UNKNOWN lease is certainly listed.
    assert str(unknown_plan.plan_id) in listed.output
    # Not root and the ack file is not root-owned: refused, exit 8, nothing cleared.
    pid = str(unknown_plan.plan_id)
    refused = runner.invoke(app, [*base, "--plan-id", pid, "--ack-file", str(_ack(tmp_path, pid))])
    assert refused.exit_code == 8
    assert json.loads(refused.output)["result"] == "refused"
    if os.geteuid() != 0:
        operator = runner.invoke(app, [*base, "--plan-id", pid, "--operator", "shugo"])
        assert operator.exit_code == 8
        assert "operator_ack_requires_root" in operator.output
    assert str(unknown_plan.plan_id) in {lease.plan_id for lease in store.leases()}
    assert runner.invoke(app, [*base, "--operator", "shugo"]).exit_code == 8
    verify_audit_chain(audit.path)


# ------------------------------------------------------------------ daemon


async def test_daemon_denies_resource_locked_and_audits_lease(state_dir, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    config = make_config(state_dir, apply_enabled=True)
    store = PersistentReplayStore(config.ledger_path)
    executor = make_executor(store, policy, plan.evidence_digest)
    daemon = ExecutorDaemon(config, executor, audit=AuditLog(config.audit_log_path))
    assert executor.lease_ttl_seconds == lease_ttl_seconds(config) == 30 + 120 + 30
    # Another executor process holds the lease on this resource.
    holder = fresh(plan)
    grant = PersistentReplayStore(config.ledger_path).claim(holder, lease_ttl_seconds=600)
    for mode in ("dry_run", "apply"):
        response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path), mode), ME)
        assert response["decision"] == DENIED
        assert response["reason"] == "resource_locked"
    assert claim_status(config.ledger_path, plan) is None
    assert not config.unknown_latch_path.exists()
    # Once the holder releases, the apply goes through and the audit records the lease.
    assert store.release(grant) is True
    response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path), "apply"), ME)
    assert response["decision"] == ACCEPTED
    record = json.loads(config.audit_log_path.read_text().splitlines()[-1])
    assert record["lease"]["state"] == "released"
    assert record["readback"]["verdict"] == "match"


async def test_daemon_readback_mismatch_is_unknown_and_latches(state_dir, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    config = make_config(state_dir, apply_enabled=True)

    async def wrong(_p, _ids):
        return {"deployment_status": "failed", "status_phase": "running"}

    executor = make_executor(
        PersistentReplayStore(config.ledger_path), policy, plan.evidence_digest, readback=wrong
    )
    daemon = ExecutorDaemon(config, executor, audit=AuditLog(config.audit_log_path))
    response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path), "apply"), ME)
    assert response["decision"] == UNKNOWN
    assert response["receipt"]["error_code"] == "readback_mismatch"
    assert config.unknown_latch_path.exists()
    record = json.loads(config.audit_log_path.read_text().splitlines()[-1])
    assert record["lease"]["state"] == "unknown"


def test_audit_chain_survives_two_writers(audit_dir):
    path = audit_dir / "audit.jsonl"
    daemon_log = AuditLog(path)
    reconcile_log = AuditLog(path)
    daemon_log.append("daemon.start")
    reconcile_log.append("reconcile.list", count=0)
    daemon_log.append("request.decision", decision="denied")
    assert verify_audit_chain(path) == 3


@pytest.fixture()
def state_dir(tmp_path: Path) -> Path:
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    (root / "ledger").mkdir(mode=0o700)
    (root / "log").mkdir(mode=0o750)
    (root / "etc").mkdir(mode=0o755)
    return root
