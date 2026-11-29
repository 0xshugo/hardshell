"""HCAP G2 executor daemon: transport, limits, kill switch and fail-closed tests.

No real Coolify calls: providers are in-process fakes or httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from hardshell.executor import (
    BoundedExecutor,
    CoolifyWriteHandler,
    ExecutorDenied,
    ExecutorVerifier,
    PersistentReplayStore,
)
from hardshell.executor.daemon import (
    ACCEPTED,
    DENIED,
    DRY_RUN_OK,
    IPC_SCHEMA,
    UNKNOWN,
    AuditLog,
    AuditUnavailable,
    ExecutorDaemon,
    ExecutorDaemonConfig,
    KillSwitch,
    PeerCredentials,
    adopt_listen_socket,
    build_daemon,
    inherited_listen_fds,
    read_trusted_file,
    resolve_peer_users,
    submit,
    verify_audit_chain,
)
from tests.test_executor_security import bundle, keys, signed_request  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "operations" / "systemd" / "hardshell-executor.service"
SOCKET_UNIT = ROOT / "operations" / "systemd" / "hardshell-executor.socket"
SYSUSERS = ROOT / "operations" / "systemd" / "hardshell-executor.sysusers"
TMPFILES = ROOT / "operations" / "systemd" / "hardshell-executor.tmpfiles"
EXAMPLE = ROOT / "operations" / "systemd" / "hardshell-executor.example.json"
INSTALL = ROOT / "operations" / "install-hardshell-executor.sh"

ME = PeerCredentials(pid=os.getpid(), uid=os.getuid(), gid=os.getgid())
STRANGER = PeerCredentials(pid=1, uid=os.getuid() + 4242, gid=os.getgid() + 4242)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def state(tmp_path: Path) -> Path:
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    (root / "ledger").mkdir(mode=0o700)
    (root / "log").mkdir(mode=0o750)
    (root / "etc").mkdir(mode=0o755)
    return root


def make_config(state: Path, **overrides) -> ExecutorDaemonConfig:
    values = {
        "socket_path": state / "executor.sock",
        "ledger_path": state / "ledger" / "replay.sqlite3",
        "audit_log_path": state / "log" / "audit.jsonl",
        "unknown_latch_path": state / "UNKNOWN.latch",
        "stop_files": (state / "etc" / "hardshell-ops.STOP", state / "etc" / "STOP"),
        "allowed_peer_uids": frozenset({os.getuid()}),
        # Hermetic: do not depend on whether the test host has a hardshell-broker user.
        "allowed_peer_users": (),
    }
    values.update(overrides)
    return ExecutorDaemonConfig(**values)


class Harness:
    def __init__(self, state: Path, policy, evidence: str, **overrides) -> None:
        self.calls: list[str] = []
        self.observed = 0
        self.evidence = evidence
        self.clock = FakeClock()
        self.config = make_config(state, **overrides)
        self.replay = PersistentReplayStore(self.config.ledger_path)

        async def observe(_plan):
            self.observed += 1
            return self.evidence

        async def deploy(_plan, lease=None):
            self.calls.append("deploy")
            self.fences.append(lease.fence if lease else None)
            return ["deployment-1"]

        # Post-effect readback (#26): matches the default coolify.deploy expectation.
        self.post_state = {"deployment_status": "finished", "status_phase": "running"}

        async def readback(_plan, _change_ids):
            self.readbacks += 1
            return dict(self.post_state)

        self.fences: list[int | None] = []
        self.readbacks = 0
        self.executor = BoundedExecutor(
            ExecutorVerifier(policy),
            self.replay,
            observe,
            {"coolify.deploy": deploy},
            readback,
        )
        self.pushed: list[str] = []

        async def push(text: str, _url: str) -> bool:
            self.pushed.append(text)
            return True

        self.daemon = ExecutorDaemon(
            self.config,
            self.executor,
            audit=AuditLog(self.config.audit_log_path),
            clock=self.clock,
            push=push,
        )

    def set_handler(self, fn) -> None:
        # Re-wrap through a fresh daemon so the timeout wrapper stays in place.
        self.executor.handlers = {"coolify.deploy": fn}
        self.daemon = ExecutorDaemon(
            self.config,
            self.executor,
            audit=AuditLog(self.config.audit_log_path),
            clock=self.clock,
        )

    def set_observer(self, fn) -> None:
        self.executor.observe_digest = fn
        self.daemon = ExecutorDaemon(
            self.config,
            self.executor,
            audit=AuditLog(self.config.audit_log_path),
            clock=self.clock,
        )

    def status_of(self, plan) -> str | None:
        with sqlite3.connect(self.config.ledger_path) as db:
            row = db.execute(
                "SELECT status FROM claims WHERE plan_id=?", (str(plan.plan_id),)
            ).fetchone()
        return row[0] if row else None


def envelope(signed, mode: str = "dry_run", **extra) -> bytes:
    data = {"schema_version": IPC_SCHEMA, "mode": mode, "request": signed.model_dump(mode="json")}
    data.update(extra)
    return json.dumps(data).encode()


def fresh(plan):
    return plan.model_copy(update={"plan_id": uuid4(), "nonce": uuid4()})


@pytest.fixture()
def harness(state, bundle):  # noqa: F811
    _, plan, policy = bundle
    return Harness(state, policy, plan.evidence_digest)


@pytest.fixture()
def apply_harness(state, bundle):  # noqa: F811
    _, plan, policy = bundle
    return Harness(state, policy, plan.evidence_digest, apply_enabled=True)


# ------------------------------------------------------------------ defaults


def test_config_defaults_are_safe():
    config = ExecutorDaemonConfig()
    assert config.apply_enabled is False
    assert config.allowed_peer_uids == frozenset()
    assert config.allowed_peer_gids == frozenset()
    assert config.allowed_peer_users == ("hardshell-broker",)
    assert Path("/etc/aoifuture/hardshell-ops.STOP") in config.stop_files
    assert Path("/etc/hardshell-executor/STOP") in config.stop_files
    example = ExecutorDaemonConfig.model_validate_json(EXAMPLE.read_text())
    assert example.apply_enabled is False
    assert example.allowed_peer_uids == frozenset()
    assert example.allowed_peer_users == ("hardshell-broker",)


def test_config_rejects_unknown_fields_and_empty_stop_files(state):
    with pytest.raises(ValueError):
        ExecutorDaemonConfig(apply_everything=True)
    with pytest.raises(ValueError):
        ExecutorDaemonConfig(stop_files=())
    with pytest.raises(ValueError):
        ExecutorDaemonConfig(stop_files=(Path("relative/STOP"),))


async def test_dry_run_verifies_without_side_effects(harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    response = await harness.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DRY_RUN_OK
    assert response["apply_enabled"] is False
    assert harness.calls == []
    assert harness.status_of(plan) is None  # dry run never claims


async def test_apply_is_denied_when_flag_is_off(harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    response = await harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == DENIED
    assert response["reason"] == "apply_disabled"
    assert harness.calls == []
    assert harness.observed == 0
    assert harness.status_of(plan) is None


async def test_apply_accepted_when_enabled(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == ACCEPTED
    assert response["receipt"]["status"] == "accepted"
    assert response["receipt"]["external_change_ids"] == ["deployment-1"]
    assert apply_harness.calls == ["deploy"]
    assert apply_harness.status_of(plan) == "accepted"


# ---------------------------------------------------------- peer credentials


async def test_unauthorized_peer_is_rejected_before_parsing(harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    response = await harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path)), STRANGER
    )
    assert response["decision"] == DENIED
    assert response["reason"] == "peer_not_authorized"
    assert harness.observed == 0


async def test_gid_allowlist_admits_group_member(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(
        state,
        policy,
        plan.evidence_digest,
        allowed_peer_uids=frozenset(),
        allowed_peer_gids=frozenset({os.getgid()}),
    )
    response = await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DRY_RUN_OK


async def test_empty_allowlist_denies_everyone(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, allowed_peer_uids=frozenset())
    response = await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["reason"] == "peer_not_authorized"


def _daemon_with_users(h: Harness, users: dict[str, int], **overrides) -> ExecutorDaemon:
    def lookup(name: str) -> int:
        return users[name]  # KeyError for an unknown user, like pwd.getpwnam

    config = make_config(h.config.socket_path.parent, allowed_peer_uids=frozenset(), **overrides)
    return ExecutorDaemon(
        config, h.executor, audit=AuditLog(config.audit_log_path), user_lookup=lookup
    )


async def test_broker_user_is_resolved_by_name_at_start(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest)
    daemon = _daemon_with_users(
        h, {"hardshell-broker": os.getuid()}, allowed_peer_users=("hardshell-broker",)
    )
    assert daemon.allowed_peer_uids == frozenset({os.getuid()})
    response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DRY_RUN_OK
    # The operator's login account is not the broker and is not admitted.
    shugo = PeerCredentials(pid=1, uid=os.getuid() + 1000, gid=os.getgid() + 1000)
    denied = await daemon.handle(envelope(signed_request(keys_, fresh(plan), tmp_path)), shugo)
    assert denied["reason"] == "peer_not_authorized"


async def test_missing_broker_user_fails_closed(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest)
    # Default config: allowed_peer_users=("hardshell-broker",), but no such user exists.
    daemon = _daemon_with_users(h, {}, allowed_peer_users=("hardshell-broker",))
    assert daemon.allowed_peer_uids == frozenset()
    response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["reason"] == "peer_not_authorized"


def test_resolve_peer_users_skips_root_and_unknown():
    users = {"hardshell-broker": 991, "root": 0}
    assert resolve_peer_users(["hardshell-broker", "root", "nobody-here"], users.__getitem__) == {
        991
    }
    assert resolve_peer_users([], users.__getitem__) == frozenset()


def test_default_lookup_uses_system_database():
    # A user that cannot exist resolves to nothing via the real pwd lookup.
    assert resolve_peer_users(["hardshell-no-such-user-xyz"]) == frozenset()
    with pytest.raises(ValueError):
        ExecutorDaemonConfig(allowed_peer_users=("Bad Name",))
    with pytest.raises(ValueError):
        ExecutorDaemonConfig(allowed_peer_users=("-rf",))


@pytest.fixture()
def short_dir():
    # AF_UNIX paths are limited to ~108 bytes; pytest tmp paths can be longer.
    path = Path(tempfile.mkdtemp(prefix="hx-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="SO_PEERCRED is Linux-only")
async def test_socket_peer_credentials_enforced(state, bundle, tmp_path, short_dir):  # noqa: F811
    keys_, plan, policy = bundle
    payload = envelope(signed_request(keys_, plan, tmp_path))

    allowed = Harness(state, policy, plan.evidence_digest, socket_path=short_dir / "ok.sock")
    server = await allowed.daemon.start()
    try:
        assert oct((short_dir / "ok.sock").stat().st_mode & 0o777) == "0o660"
        response = await asyncio.to_thread(submit, short_dir / "ok.sock", payload, timeout=10)
        assert response["decision"] == DRY_RUN_OK
    finally:
        server.close()
        await server.wait_closed()

    denied = Harness(
        state,
        policy,
        plan.evidence_digest,
        socket_path=short_dir / "no.sock",
        allowed_peer_uids=frozenset({os.getuid() + 4242}),
    )
    server = await denied.daemon.start()
    try:
        response = await asyncio.to_thread(submit, short_dir / "no.sock", payload, timeout=10)
        assert response["decision"] == DENIED
        assert response["reason"] == "peer_not_authorized"
        assert denied.observed == 0
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_socket_rejects_oversized_payload(state, bundle, short_dir):  # noqa: F811
    _, plan, policy = bundle
    h = Harness(
        state,
        policy,
        plan.evidence_digest,
        socket_path=short_dir / "x.sock",
        max_request_bytes=1024,
    )
    server = await h.daemon.start()
    try:
        response = await asyncio.to_thread(
            submit, short_dir / "x.sock", b"{" + b" " * 4096 + b"}", timeout=10
        )
        assert response["reason"] == "request_too_large"
    finally:
        server.close()
        await server.wait_closed()


async def test_start_refuses_to_replace_non_socket(state, bundle):  # noqa: F811
    _, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest)
    h.config.socket_path.write_text("not a socket")
    with pytest.raises(ExecutorDenied, match="non-socket"):
        await h.daemon.start()


# --------------------------------------------------------- socket activation


def _listening(path: Path, mode: int = 0o660):
    import socket as socket_mod

    sock = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    sock.bind(str(path))
    os.chmod(path, mode)
    sock.listen(8)
    return sock


def _other_group() -> str | None:
    """A group the test process is not running as (for wrong-group cases)."""
    import grp

    for entry in grp.getgrall():
        if entry.gr_gid != os.getegid():
            return entry.gr_name
    return None


def test_listen_fds_parsing():
    assert inherited_listen_fds({}) == []
    env = {"LISTEN_PID": "123", "LISTEN_FDS": "1", "LISTEN_FDNAMES": "executor.sock"}
    assert inherited_listen_fds(env, pid=123) == [3]
    assert env == {}  # consumed, never inherited further
    with pytest.raises(ExecutorDenied, match="LISTEN_PID"):
        inherited_listen_fds({"LISTEN_PID": "999", "LISTEN_FDS": "1"}, pid=123)
    for bad in ({"LISTEN_FDS": "1"}, {"LISTEN_PID": "123"}, {"LISTEN_PID": "x", "LISTEN_FDS": "1"}):
        with pytest.raises(ExecutorDenied, match="malformed"):
            inherited_listen_fds(dict(bad), pid=123)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_inherited_socket_is_served(state, bundle, tmp_path, short_dir):  # noqa: F811
    keys_, plan, policy = bundle
    path = short_dir / "act.sock"
    listener = _listening(path)
    h = Harness(state, policy, plan.evidence_digest, socket_path=path)
    server = await h.daemon.start(listen_fds=[os.dup(listener.fileno())])
    try:
        payload = envelope(signed_request(keys_, plan, tmp_path))
        response = await asyncio.to_thread(submit, path, payload, timeout=10)
        assert response["decision"] == DRY_RUN_OK
        start = json.loads(h.config.audit_log_path.read_text().splitlines()[0])
        assert start["socket_origin"] == "systemd"
    finally:
        server.close()
        await server.wait_closed()
        listener.close()
    # The daemon never removes systemd's socket path (RemoveOnStop is systemd's job).
    assert path.exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_inherited_socket_with_wrong_group_is_refused(state, bundle, short_dir):  # noqa: F811
    group = _other_group()
    if group is None:
        pytest.skip("no second group on this host")
    _, plan, policy = bundle
    path = short_dir / "grp.sock"
    listener = _listening(path)
    h = Harness(state, policy, plan.evidence_digest, socket_path=path, socket_group=group)
    try:
        with pytest.raises(ExecutorDenied, match="group gid"):
            await h.daemon.start(listen_fds=[os.dup(listener.fileno())])
    finally:
        listener.close()
    assert not h.config.audit_log_path.exists()  # never reached daemon.start


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_inherited_socket_with_wrong_mode_is_refused(state, bundle, short_dir):  # noqa: F811
    _, plan, policy = bundle
    path = short_dir / "mode.sock"
    listener = _listening(path, mode=0o666)
    h = Harness(state, policy, plan.evidence_digest, socket_path=path)
    try:
        with pytest.raises(ExecutorDenied, match="mode 0666"):
            await h.daemon.start(listen_fds=[os.dup(listener.fileno())])
    finally:
        listener.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
def test_adopt_rejects_wrong_fds(short_dir, tmp_path):
    import socket as socket_mod

    path = short_dir / "a.sock"
    listener = _listening(path)
    try:
        with pytest.raises(ExecutorDenied, match="exactly one"):
            adopt_listen_socket([], path)
        with pytest.raises(ExecutorDenied, match="exactly one"):
            adopt_listen_socket([listener.fileno(), listener.fileno()], path)
        with pytest.raises(ExecutorDenied, match="bound to"):
            adopt_listen_socket([os.dup(listener.fileno())], short_dir / "other.sock")
        regular = tmp_path / "file"
        regular.write_text("x")
        fd = os.open(regular, os.O_RDONLY)
        try:
            with pytest.raises(ExecutorDenied, match="not a socket"):
                adopt_listen_socket([fd], path)
        finally:
            os.close(fd)
        idle = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
        idle.bind(str(short_dir / "idle.sock"))
        with pytest.raises(ExecutorDenied, match="not listening"):
            adopt_listen_socket([os.dup(idle.fileno())], short_dir / "idle.sock")
        idle.close()
    finally:
        listener.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_self_created_socket_refuses_when_chown_is_denied(
    state,
    bundle,  # noqa: F811
    short_dir,
    monkeypatch,
):
    # What the shipped unit's seccomp filter (~@privileged => @chown) does to chown.
    group = _other_group()
    if group is None:
        pytest.skip("no second group on this host")
    _, plan, policy = bundle
    path = short_dir / "self.sock"
    h = Harness(state, policy, plan.evidence_digest, socket_path=path, socket_group=group)

    def denied(*_args, **_kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "chown", denied)
    with pytest.raises(ExecutorDenied, match="cannot set socket ownership"):
        await h.daemon.start()
    assert not path.exists()  # no stale socket left for the next start to reuse


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
async def test_self_created_socket_has_no_silent_fallback(state, bundle, short_dir, monkeypatch):  # noqa: F811
    # Even if chown "succeeds" without effect, the post-check refuses to serve.
    group = _other_group()
    if group is None:
        pytest.skip("no second group on this host")
    _, plan, policy = bundle
    path = short_dir / "noop.sock"
    h = Harness(state, policy, plan.evidence_digest, socket_path=path, socket_group=group)
    monkeypatch.setattr(os, "chown", lambda *_a, **_k: None)
    with pytest.raises(ExecutorDenied, match="group gid"):
        await h.daemon.start()
    assert not path.exists()


async def test_unknown_socket_group_is_refused(state, bundle):  # noqa: F811
    _, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, socket_group="no-such-group-hx")
    with pytest.raises(ExecutorDenied, match="does not exist"):
        await h.daemon.start()


# ------------------------------------------------- signature / replay checks


async def test_tampered_signature_is_denied(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    signed = signed_request(keys_, plan, tmp_path)
    tampered = signed.model_copy(
        update={"plan": plan.model_copy(update={"approval_id": "forged-approval"})}
    )
    for mode in ("dry_run", "apply"):
        response = await apply_harness.daemon.handle(envelope(tampered, mode), ME)
        assert response["decision"] == DENIED
        assert "signature" in response["reason"]
    assert apply_harness.calls == []
    assert apply_harness.status_of(plan) is None


async def test_replay_is_denied_in_both_modes(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    signed = signed_request(keys_, plan, tmp_path)
    first = await apply_harness.daemon.handle(envelope(signed, "apply"), ME)
    assert first["decision"] == ACCEPTED
    again = await apply_harness.daemon.handle(envelope(signed, "apply"), ME)
    assert again["decision"] == DENIED and "duplicate" in again["reason"]
    dry = await apply_harness.daemon.handle(envelope(signed, "dry_run"), ME)
    assert dry["decision"] == DENIED and "duplicate" in dry["reason"]
    same_nonce = signed_request(keys_, plan.model_copy(update={"plan_id": uuid4()}), tmp_path)
    reused = await apply_harness.daemon.handle(envelope(same_nonce, "apply"), ME)
    assert reused["decision"] == DENIED and "duplicate" in reused["reason"]
    assert apply_harness.calls == ["deploy"]


async def test_stale_evidence_is_denied(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    apply_harness.evidence = "c" * 64
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == DENIED
    assert "state changed" in response["reason"]
    assert apply_harness.calls == []


# ----------------------------------------------------------------- kill switch


@pytest.mark.parametrize("name", ["hardshell-ops.STOP", "STOP"])
async def test_kill_switch_denies_everything(apply_harness, bundle, tmp_path, name):  # noqa: F811
    keys_, plan, _ = bundle
    (apply_harness.config.stop_files[0].parent / name).touch()
    signed = signed_request(keys_, plan, tmp_path)
    for mode in ("dry_run", "apply"):
        response = await apply_harness.daemon.handle(envelope(signed, mode), ME)
        assert response["decision"] == DENIED
        assert response["reason"] == "kill_switch_engaged"
    assert apply_harness.observed == 0
    assert apply_harness.calls == []
    assert apply_harness.status_of(plan) is None


def test_kill_switch_fails_closed_when_uninspectable(tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("")
    switch = KillSwitch([blocker / "STOP"])  # lstat raises NotADirectoryError
    assert switch.engaged() is not None
    assert KillSwitch([tmp_path / "absent"]).engaged() is None
    dangling = tmp_path / "STOP"
    dangling.symlink_to(tmp_path / "missing-target")
    assert KillSwitch([dangling]).engaged() == str(dangling)


async def test_kill_switch_engaged_while_waiting_for_lock(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    signed = signed_request(keys_, plan, tmp_path)
    async with apply_harness.daemon._lock:
        task = asyncio.create_task(apply_harness.daemon.handle(envelope(signed, "apply"), ME))
        await asyncio.sleep(0.05)
        apply_harness.config.stop_files[1].touch()
    response = await task
    assert response["reason"] == "kill_switch_engaged"
    assert apply_harness.calls == []


# --------------------------------------------------------- rate / size limits


async def test_request_rate_limit_and_recovery(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, requests_per_minute=2)
    payload = envelope(signed_request(keys_, plan, tmp_path))
    assert (await h.daemon.handle(payload, ME))["decision"] == DRY_RUN_OK
    assert (await h.daemon.handle(payload, ME))["decision"] == DRY_RUN_OK
    limited = await h.daemon.handle(payload, ME)
    assert limited["reason"] == "rate_limited"
    observed = h.observed
    h.clock.now += 61
    assert (await h.daemon.handle(payload, ME))["decision"] == DRY_RUN_OK
    assert h.observed == observed + 1


async def test_durable_apply_quota(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, apply_enabled=True, applies_per_hour=1)
    first = await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path), "apply"), ME)
    assert first["decision"] == ACCEPTED
    second_plan = fresh(plan)
    second = await h.daemon.handle(
        envelope(signed_request(keys_, second_plan, tmp_path), "apply"), ME
    )
    assert second["reason"] == "apply_rate_limited"
    # The quota is counted from the ledger, so a restarted daemon still enforces it.
    restarted = Harness(state, policy, plan.evidence_digest, apply_enabled=True, applies_per_hour=1)
    third = await restarted.daemon.handle(
        envelope(signed_request(keys_, second_plan, tmp_path), "apply"), ME
    )
    assert third["reason"] == "apply_rate_limited"
    assert h.calls == ["deploy"] and restarted.calls == []


async def test_size_limit_and_malformed_requests(harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    big = b"x" * (harness.config.max_request_bytes + 1)
    assert (await harness.daemon.handle(big, ME))["reason"] == "request_too_large"
    assert (await harness.daemon.handle(b"{not json", ME))["reason"] == "malformed_request"
    extra = envelope(signed_request(keys_, plan, tmp_path), shell="/bin/sh")
    assert (await harness.daemon.handle(extra, ME))["reason"] == "malformed_request"
    wrong_schema = json.loads(envelope(signed_request(keys_, plan, tmp_path)))
    wrong_schema["schema_version"] = "hardshell.executor-ipc/v0"
    response = await harness.daemon.handle(json.dumps(wrong_schema).encode(), ME)
    assert response["reason"] == "malformed_request"
    assert harness.observed == 0


# ------------------------------------------------------------------ fail closed


async def test_audit_unavailable_blocks_apply(apply_harness, bundle, tmp_path, monkeypatch):  # noqa: F811
    keys_, plan, _ = bundle

    def broken(*_args, **_kwargs):
        raise AuditUnavailable("disk full")

    monkeypatch.setattr(apply_harness.daemon.audit, "append", broken)
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == DENIED
    assert response["reason"] == "audit_unavailable"
    assert apply_harness.calls == []
    assert apply_harness.status_of(plan) is None


async def test_audit_failure_downgrades_dry_run(harness, bundle, tmp_path, monkeypatch):  # noqa: F811
    keys_, plan, _ = bundle

    def broken(*_args, **_kwargs):
        raise AuditUnavailable("disk full")

    monkeypatch.setattr(harness.daemon.audit, "append", broken)
    response = await harness.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DENIED
    assert response["reason"] == "audit_unavailable"


async def test_unexpected_observer_error_is_denied(harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle

    async def crash(_plan, *_args):
        raise RuntimeError("bug with secret-ish detail")

    harness.set_observer(crash)
    response = await harness.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DENIED
    assert response["reason"] == "internal_error"
    assert "secret" not in json.dumps(response)


async def test_ledger_unavailable_denies_apply(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    apply_harness.config.ledger_path.unlink()
    apply_harness.config.ledger_path.mkdir()  # sqlite cannot open a directory
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == DENIED
    assert apply_harness.calls == []


async def test_handler_error_is_unknown_and_latches(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle

    async def explode(_plan, *_args):
        raise RuntimeError("provider returned garbage")

    apply_harness.set_handler(explode)
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == UNKNOWN
    assert apply_harness.status_of(plan) == "unknown"
    assert apply_harness.config.unknown_latch_path.exists()
    # Latched: no further applies until an operator reconciles and removes the latch.
    nxt = fresh(plan)
    blocked = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, nxt, tmp_path), "apply"), ME
    )
    assert blocked["reason"] == "unknown_outcome_latched"
    # Dry runs are still evaluated, and report that the resource lease is latched (#26).
    dry = await apply_harness.daemon.handle(envelope(signed_request(keys_, nxt, tmp_path)), ME)
    assert dry["decision"] == DENIED
    assert dry["reason"] == "resource_locked"


async def test_ledger_failure_after_effect_is_unknown(apply_harness, bundle, tmp_path, monkeypatch):  # noqa: F811
    keys_, plan, _ = bundle

    def broken(*_args, **_kwargs):
        raise ExecutorDenied("receipt ledger unavailable")

    monkeypatch.setattr(apply_harness.replay, "record_outcome", broken)
    response = await apply_harness.daemon.handle(
        envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
    )
    assert response["decision"] == UNKNOWN
    assert response["receipt"]["error_code"] == "ledger_record_failed"
    assert apply_harness.calls == ["deploy"]
    # The plan is latched UNKNOWN together with its resource lease (#26).
    assert apply_harness.status_of(plan) == "unknown"


# --------------------------------------------------------- network partition


async def test_partition_during_observe_denies_without_claim(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(
        state, policy, plan.evidence_digest, apply_enabled=True, observe_timeout_seconds=0.05
    )

    async def hang(_plan, *_args):
        await asyncio.sleep(5)
        return plan.evidence_digest

    h.set_observer(hang)
    for mode in ("dry_run", "apply"):
        response = await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path), mode), ME)
        assert response["decision"] == DENIED
        assert response["reason"] == "evidence_unavailable"
    assert h.calls == []
    assert h.status_of(plan) is None
    assert not h.config.unknown_latch_path.exists()


async def test_partition_during_write_is_unknown_never_success(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(
        state, policy, plan.evidence_digest, apply_enabled=True, handler_timeout_seconds=0.05
    )

    async def hang(_plan, *_args):
        await asyncio.sleep(5)
        return ["never"]

    h.set_handler(hang)
    response = await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path), "apply"), ME)
    assert response["decision"] == UNKNOWN
    assert response["receipt"]["status"] == "unknown"
    assert response["receipt"]["external_change_ids"] == []
    assert h.status_of(plan) == "unknown"
    assert h.config.unknown_latch_path.exists()


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadTimeout("read timed out"),
        httpx.RemoteProtocolError("peer closed connection"),
    ],
)
async def test_coolify_partition_is_unknown(state, bundle, tmp_path, failure):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, apply_enabled=True)

    def transport(_request):
        raise failure

    client = httpx.AsyncClient(transport=httpx.MockTransport(transport))
    handler = CoolifyWriteHandler("https://coolify.example/api/v1", "test-token", client=client)
    h.set_handler(handler)
    try:
        response = await h.daemon.handle(
            envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
        )
    finally:
        await client.aclose()
    assert response["decision"] == UNKNOWN
    assert h.status_of(plan) == "unknown"
    assert "test-token" not in h.config.audit_log_path.read_text()


async def test_coolify_5xx_is_unknown_not_failed(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, apply_enabled=True)
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _r: httpx.Response(502)))
    h.set_handler(CoolifyWriteHandler("https://coolify.example/api/v1", "tok", client=client))
    try:
        response = await h.daemon.handle(
            envelope(signed_request(keys_, plan, tmp_path), "apply"), ME
        )
    finally:
        await client.aclose()
    assert response["decision"] == UNKNOWN


# ---------------------------------------------------------- audit and metrics


async def test_audit_chain_and_tamper_detection(apply_harness, bundle, tmp_path):  # noqa: F811
    keys_, plan, _ = bundle
    signed = signed_request(keys_, plan, tmp_path)
    await apply_harness.daemon.handle(envelope(signed, "dry_run"), ME)
    await apply_harness.daemon.handle(envelope(signed, "apply"), ME)
    await apply_harness.daemon.handle(b"junk", STRANGER)
    path = apply_harness.config.audit_log_path
    assert verify_audit_chain(path) == 4  # dry run, intent, apply decision, stranger
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert records[-1]["reason"] == "peer_not_authorized"
    assert records[-1]["peer"]["uid"] == STRANGER.uid
    # A restarted daemon continues the same chain.
    AuditLog(path).append("daemon.start")
    assert verify_audit_chain(path) == 5

    lines = path.read_text().splitlines()
    assert '"mode": "apply"' in lines[2]
    lines[2] = lines[2].replace('"mode": "apply"', '"mode": "dry_run"', 1)
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError, match="line 3"):
        verify_audit_chain(path)


def test_corrupt_audit_tail_refuses_start(state):
    path = state / "log" / "audit.jsonl"
    path.write_text('{"truncated": ')
    with pytest.raises(AuditUnavailable):
        AuditLog(path)


async def test_metrics_pushed_when_configured(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    h = Harness(state, policy, plan.evidence_digest, pushgateway_url="http://127.0.0.1:9091")
    await h.daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    (h.config.stop_files[0]).touch()
    await h.daemon.handle(b"{}", ME)
    await asyncio.sleep(0.01)
    assert len(h.pushed) == 2
    text = h.pushed[-1]
    assert 'hardshell_executor_requests_total{decision="dry_run_ok"} 1' in text
    assert 'hardshell_executor_requests_total{decision="denied"} 1' in text
    assert "hardshell_executor_kill_switch_engaged 1" in text
    assert "hardshell_executor_apply_enabled 0" in text


# ----------------------------------------------------------------- bootstrap


def _write_policy(path: Path, policy) -> bytes:
    data = policy.model_dump_json().encode()
    path.write_bytes(data)
    path.chmod(0o644)
    return data


def test_build_daemon_dry_run_never_reads_write_token(state, bundle):  # noqa: F811
    _, _, policy = bundle
    policy_path = state / "etc" / "policy.json"
    data = _write_policy(policy_path, policy)
    creds = state / "creds"
    creds.mkdir(mode=0o700)
    write_token = creds / "coolify-write-token"
    write_token.write_text("write-secret")
    write_token.chmod(0o000)  # any read attempt would fail loudly
    config = make_config(
        state, policy_path=policy_path, policy_sha256=hashlib.sha256(data).hexdigest()
    )
    daemon = build_daemon(config, credentials_dir=creds, trusted_uids=(os.getuid(),))
    assert daemon.executor.handlers == {}
    assert daemon.config.apply_enabled is False


def test_build_daemon_refuses_policy_pin_mismatch(state, bundle):  # noqa: F811
    _, _, policy = bundle
    policy_path = state / "etc" / "policy.json"
    _write_policy(policy_path, policy)
    config = make_config(state, policy_path=policy_path, policy_sha256="0" * 64)
    with pytest.raises(ExecutorDenied, match="pinned digest"):
        build_daemon(config, credentials_dir=None, trusted_uids=(os.getuid(),))


def test_build_daemon_apply_requires_write_credential(state, bundle):  # noqa: F811
    _, _, policy = bundle
    policy_path = state / "etc" / "policy.json"
    _write_policy(policy_path, policy)
    config = make_config(
        state,
        policy_path=policy_path,
        apply_enabled=True,
        coolify_base_url="https://coolify.example/api/v1",
    )
    with pytest.raises(ExecutorDenied, match="write credential"):
        build_daemon(config, credentials_dir=None, trusted_uids=(os.getuid(),))


async def test_no_evidence_source_denies(state, bundle, tmp_path):  # noqa: F811
    keys_, plan, policy = bundle
    policy_path = state / "etc" / "policy.json"
    _write_policy(policy_path, policy)
    config = make_config(state, policy_path=policy_path)
    daemon = build_daemon(config, credentials_dir=None, trusted_uids=(os.getuid(),))
    response = await daemon.handle(envelope(signed_request(keys_, plan, tmp_path)), ME)
    assert response["decision"] == DENIED
    assert response["reason"] == "no provider evidence source configured"


def test_trusted_file_checks(tmp_path):
    good = tmp_path / "policy.json"
    good.write_text("{}")
    good.chmod(0o644)
    assert read_trusted_file(good, trusted_uids=(os.getuid(),)) == b"{}"
    with pytest.raises(ExecutorDenied, match="owner"):
        read_trusted_file(good, trusted_uids=(os.getuid() + 4242,))
    good.chmod(0o664)
    with pytest.raises(ExecutorDenied, match="writable"):
        read_trusted_file(good, trusted_uids=(os.getuid(),))
    link = tmp_path / "link.json"
    link.symlink_to(good)
    with pytest.raises(ExecutorDenied):
        read_trusted_file(link, trusted_uids=(os.getuid(),))


# ------------------------------------------------------ operations artifacts


def _directives(text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "[")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        found.setdefault(key, []).append(value)
    return found


def test_unit_is_sandboxed():
    d = _directives(UNIT.read_text())
    assert d["User"] == ["hardshell-exec"]
    assert d["NoNewPrivileges"] == ["yes"]
    assert d["ProtectSystem"] == ["strict"]
    assert d["ProtectHome"] == ["yes"]
    assert d["PrivateTmp"] == ["yes"]
    assert d["CapabilityBoundingSet"] == [""]
    assert d["AmbientCapabilities"] == [""]
    assert d["RestrictAddressFamilies"] == ["AF_UNIX AF_INET AF_INET6"]
    assert "@system-service" in d["SystemCallFilter"]
    assert any(v.startswith("~@privileged") for v in d["SystemCallFilter"])
    assert d["IPAddressDeny"] == ["any"]
    assert "/var/run/docker.sock" in d["InaccessiblePaths"][0]
    assert d["RestartPreventExitStatus"] == ["78"]
    assert "Environment" not in d and "EnvironmentFile" not in d
    assert "/home/" not in d["ExecStart"][0]
    # Secrets only via LoadCredential in a drop-in, never active in the base unit.
    assert "LoadCredential" not in d
    # Socket activation: the daemon is chown-less (~@privileged includes @chown), so
    # the .socket unit owns the socket and its directory; no group membership needed.
    assert d["Requires"] == ["hardshell-executor.socket"]
    assert "hardshell-executor.socket" in d["After"]
    assert "--require-socket-activation" in d["ExecStart"][0]
    assert "SupplementaryGroups" not in d
    assert "RuntimeDirectory" not in d
    assert d["StartLimitBurst"] == ["3"]


def test_socket_unit_sets_owner_group_mode():
    d = _directives(SOCKET_UNIT.read_text())
    assert d["ListenStream"] == ["/run/hardshell-executor/executor.sock"]
    assert d["SocketUser"] == ["hardshell-exec"]
    assert d["SocketGroup"] == ["hardshell-exec-clients"]
    assert d["SocketMode"] == ["0660"]
    assert d["DirectoryMode"] == ["0755"]
    assert d["RemoveOnStop"] == ["yes"]
    assert d["Accept"] == ["no"]
    assert d["Service"] == ["hardshell-executor.service"]
    assert d["WantedBy"] == ["sockets.target"]


def test_sysusers_and_tmpfiles():
    sysusers = SYSUSERS.read_text()
    assert "u hardshell-exec -" in sysusers and "/usr/sbin/nologin" in sysusers
    assert "g hardshell-exec-clients" in sysusers
    assert 'u hardshell-broker - "' in sysusers
    # The dedicated broker is the only group grant; no login user (shugo) ever is.
    grants = [ln.split() for ln in sysusers.splitlines() if ln.startswith("m ")]
    assert grants == [["m", "hardshell-broker", "hardshell-exec-clients"]]
    assert all(" shugo" not in ln for ln in sysusers.splitlines() if not ln.startswith("#"))
    tmpfiles = TMPFILES.read_text()
    assert "d /var/lib/hardshell-executor/ledger  0700 hardshell-exec" in tmpfiles
    assert "d /etc/hardshell-executor/credentials 0700 root root" in tmpfiles


def test_install_dry_run_changes_nothing_and_never_starts():
    res = subprocess.run(
        ["bash", str(INSTALL), "--dry-run"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "[dry-run] install -d -m 0755 -o root -g root /etc/sysusers.d" in out
    assert "[dry-run] install -d -m 0755 -o root -g root /etc/tmpfiles.d" in out
    assert "[dry-run] systemd-sysusers /etc/sysusers.d/hardshell-executor.conf" in out
    assert "[dry-run] chattr +a /var/log/hardshell-executor/audit.jsonl" in out
    assert "[dry-run] systemctl daemon-reload" in out
    socket_line = (
        f"[dry-run] install -m 0644 -o root -g root {SOCKET_UNIT} "
        "/etc/systemd/system/hardshell-executor.socket"
    )
    service_line = (
        f"[dry-run] install -m 0644 -o root -g root {UNIT} "
        "/etc/systemd/system/hardshell-executor.service"
    )
    assert socket_line in out and service_line in out
    assert out.index(socket_line) < out.index(service_line)
    for n in range(7):
        assert f"==> {n}." in out  # every step is announced
    assert "==> 3. venv: skipped" in out
    assert "dry-run: nothing changed" in out
    assert "Rollback:" in out
    body = INSTALL.read_text().split("set -euo pipefail", 1)[1]
    for forbidden in ("systemctl enable", "systemctl start", "usermod", "docker", "apply_enabled"):
        executable = [
            line
            for line in body.splitlines()
            if forbidden in line and line.strip().startswith("run ")
        ]
        assert executable == [], forbidden


def test_install_dry_run_reinstalls_the_pinned_wheel(tmp_path):
    # pip skips a wheel whose version is unchanged unless it is forced, so the
    # install step must force the reinstall and skip dependency resolution.
    wheel = tmp_path / "hardshell-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    digest = hashlib.sha256(b"wheel").hexdigest()
    res = subprocess.run(
        ["bash", str(INSTALL), "--dry-run", "--wheel", str(wheel), "--wheel-sha256", digest],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    pip_line = (
        "[dry-run] /opt/hardshell-executor/venv/bin/pip install --no-cache-dir "
        f"--no-deps --force-reinstall {wheel}"
    )
    assert pip_line in res.stdout
    assert "--upgrade" not in res.stdout


def test_install_rejects_wheel_without_digest(tmp_path):
    wheel = tmp_path / "hardshell-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    res = subprocess.run(
        ["bash", str(INSTALL), "--dry-run", "--wheel", str(wheel)],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 64
    bad = subprocess.run(
        ["bash", str(INSTALL), "--dry-run", "--wheel", str(wheel), "--wheel-sha256", "0" * 64],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert bad.returncode == 1 and "mismatch" in bad.stderr
    good_digest = hashlib.sha256(b"wheel").hexdigest()
    ok = subprocess.run(
        ["bash", str(INSTALL), "--dry-run", "--wheel", str(wheel), "--wheel-sha256", good_digest],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert ok.returncode == 0, ok.stderr
    assert "/opt/hardshell-executor/venv/bin/pip install" in ok.stdout


# ------------------------------------------------------------------------ CLI


def test_cli_audit_verify_and_unreachable_submit(state, tmp_path):
    from typer.testing import CliRunner

    from hardshell.cli import app

    log = state / "log" / "audit.jsonl"
    AuditLog(log).append("daemon.start")
    runner = CliRunner()
    ok = runner.invoke(app, ["executor", "audit-verify", str(log)])
    assert ok.exit_code == 0 and "1 records" in ok.output
    log.write_text(log.read_text().replace("daemon.start", "daemon.stop"))
    bad = runner.invoke(app, ["executor", "audit-verify", str(log)])
    assert bad.exit_code == 5

    plan_file = tmp_path / "plan.json"
    plan_file.write_text("{}")
    missing = runner.invoke(
        app, ["executor", "submit", str(plan_file), "--socket", str(tmp_path / "none.sock")]
    )
    assert missing.exit_code == 3


def test_cli_serve_refuses_untrusted_config(tmp_path):
    from typer.testing import CliRunner

    from hardshell.cli import app

    config = tmp_path / "executor.json"
    config.write_text("{}")  # owned by the test user, not root
    result = CliRunner().invoke(app, ["executor", "serve", "--config", str(config)])
    assert result.exit_code == 78


def test_cli_serve_requires_socket_activation(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    from hardshell.cli import app

    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(
        app,
        ["executor", "serve", "--require-socket-activation", "--config", str(tmp_path / "x")],
    )
    assert result.exit_code == 78
    assert "socket activation required" in result.output

    monkeypatch.setenv("LISTEN_PID", "1")
    monkeypatch.setenv("LISTEN_FDS", "1")
    foreign = CliRunner().invoke(app, ["executor", "serve", "--config", str(tmp_path / "x")])
    assert foreign.exit_code == 78
    assert "LISTEN_PID" in foreign.output


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="unix sockets")
def test_cli_serve_wrong_socket_group_exits_78(state, bundle, short_dir, monkeypatch):  # noqa: F811
    # Regression for the 2026-11-29 host run: a socket with the wrong group must be a
    # 78 (RestartPreventExitStatus) and never a crash that Restart=on-failure retries.
    from typer.testing import CliRunner

    import hardshell.executor.daemon as daemon_mod
    from hardshell.cli import app

    group = _other_group()
    if group is None:
        pytest.skip("no second group on this host")
    _, plan, policy = bundle
    path = short_dir / "cli.sock"
    listener = _listening(path)
    h = Harness(state, policy, plan.evidence_digest, socket_path=path, socket_group=group)
    fd = os.dup(listener.fileno())
    monkeypatch.setattr(daemon_mod, "inherited_listen_fds", lambda: [fd])
    monkeypatch.setattr(daemon_mod, "load_config", lambda _path: h.config)
    monkeypatch.setattr(daemon_mod, "build_daemon", lambda _cfg, **_kw: h.daemon)
    try:
        result = CliRunner().invoke(
            app,
            ["executor", "serve", "--require-socket-activation", "--config", str(path)],
        )
    finally:
        listener.close()
    assert result.exit_code == 78, result.output
    assert "group gid" in result.output
    assert not isinstance(result.exception, ExecutorDenied)
