"""HCAP broker: inbox checks, forwarding, kill switch and record-never-retry tests.

No real executor: a fake unix-socket server answers in a background thread.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from hardshell.broker.drop import DropHost
from hardshell.broker.hardening import build_receipt
from hardshell.broker.inbox import (
    DEFERRED,
    QUARANTINED,
    REJECTED,
    SUBDIRS,
    BrokerConfig,
    BrokerRefused,
    InboxBroker,
    broker_status,
    check_spool_layout,
    load_broker_config,
    render_metrics,
    resolve_owner_uids,
    watch,
)
from hardshell.executor.daemon import IPC_SCHEMA, verify_audit_chain
from hardshell.executor.hardening import Identity

ROOT = Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "operations" / "systemd"
UNIT = SYSTEMD / "hardshell-broker.service"
PATH_UNIT = SYSTEMD / "hardshell-broker.path"
TIMER = SYSTEMD / "hardshell-broker.timer"
SYSUSERS = SYSTEMD / "hardshell-broker.sysusers"
TMPFILES = SYSTEMD / "hardshell-broker.tmpfiles"
EXAMPLE = SYSTEMD / "hardshell-broker.example.json"
INSTALL = ROOT / "operations" / "install-hardshell-broker.sh"

UID = os.getuid()
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)

pytestmark = pytest.mark.skipif(UID == 0, reason="ownership policy tests need a non-root uid")


# ------------------------------------------------------------- fake executor
class FakeExecutor:
    """One request line in, one response line out, like the executor daemon."""

    def __init__(self, path: Path, respond: Callable[[dict], dict | bytes | None]) -> None:
        self.path = path
        self.respond = respond
        self.requests: list[dict] = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(8)
        self.server.settimeout(0.2)
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.server.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                conn.settimeout(5)
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                request = json.loads(data)
                self.requests.append(request)
                answer = self.respond(request)
                if answer is None:
                    continue  # drop the connection without an answer
                if isinstance(answer, dict):
                    answer = json.dumps(answer).encode() + b"\n"
                conn.sendall(answer)

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=5)
        self.server.close()


def decision(name: str, reason: str = "ok") -> Callable[[dict], dict]:
    return lambda _req: {
        "schema_version": IPC_SCHEMA,
        "request_id": str(uuid4()),
        "decision": name,
        "reason": reason,
        "receipt": None,
    }


# ---------------------------------------------------------------- fixtures
@pytest.fixture()
def env():
    # Short path: AF_UNIX socket paths are limited to ~108 bytes.
    root = Path(tempfile.mkdtemp(prefix="hb-"))
    spool = root / "spool"
    # Explicit chmod: mkdir(mode=) is filtered by the caller's umask.
    for path, mode in [(spool, 0o710), (root / "log", 0o750), (root / "etc", 0o755)]:
        path.mkdir()
        path.chmod(mode)
    for name in SUBDIRS:
        (spool / name).mkdir()
        (spool / name).chmod(0o1730 if name == "inbox" else 0o700)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def make_config(root: Path, **overrides) -> BrokerConfig:
    values = {
        "spool_dir": root / "spool",
        "log_path": root / "log" / "broker.jsonl",
        "executor_socket": root / "exec.sock",
        "stop_files": (root / "etc" / "hardshell-ops.STOP", root / "etc" / "STOP"),
        "allowed_owner_users": (),
        "allowed_owner_uids": frozenset({UID}),
        "owner_uid_max": max(UID, 1),
        "min_forward_interval_seconds": 0,
        "executor_timeout_seconds": 5,
        "pushgateway_url": "http://127.0.0.1:9091",
    }
    values.update(overrides)
    return BrokerConfig(**values)


class Pushes(list):
    def __call__(self, text: str, url: str) -> bool:
        self.append((text, url))
        return True


def make_broker(root: Path, **overrides) -> tuple[InboxBroker, Pushes]:
    pushes = Pushes()
    broker = InboxBroker(make_config(root, **overrides), clock=lambda: NOW, push=pushes)
    return broker, pushes


@pytest.fixture()
def executor(env):
    servers: list[FakeExecutor] = []

    def start(respond=None) -> FakeExecutor:
        server = FakeExecutor(env / "exec.sock", respond or decision("dry_run_ok"))
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def fake_signature() -> str:
    return base64.urlsafe_b64encode(os.urandom(64)).rstrip(b"=").decode()


def signed_plan(**changes) -> dict:
    plan = {
        "schema_version": "hcap.executor/v0.2",
        "tenant_id": "tenant-a",
        "environment": "prod",
        "executor_id": "coolify-node-1",
        "plan_id": str(uuid4()),
        "nonce": str(uuid4()),
        "adapter_id": "coolify",
        "resource_kind": "application",
        "resource_id": "postiz-only",
        "operation": "coolify.deploy",
        "parameters": {"resource_type": "application"},
        "policy_digest": "b" * 64,
        "evidence_digest": "a" * 64,
        "approval_id": "approval-123",
        "issued_at": (NOW - timedelta(seconds=5)).isoformat(),
        "expires_at": (NOW + timedelta(seconds=100)).isoformat(),
    }
    plan.update(changes.pop("plan", {}))
    bundle = {
        "plan": plan,
        "plan_signature": {"key_id": "plan-key", "algorithm": "Ed25519", "value": fake_signature()},
        "approval_signature": {
            "key_id": "approval-key",
            "algorithm": "Ed25519",
            "value": fake_signature(),
        },
    }
    bundle.update(changes)
    return bundle


def drop(root: Path, name: str, content: bytes | dict) -> Path:
    path = root / "spool" / "inbox" / name
    if isinstance(content, dict):
        content = json.dumps(content).encode()
    path.write_bytes(content)
    return path


def listing(root: Path, name: str) -> list[str]:
    return sorted(os.listdir(root / "spool" / name))


def sidecar(root: Path, directory: str) -> dict:
    [name] = [n for n in listing(root, directory) if n.endswith(".result.json")]
    return json.loads((root / "spool" / directory / name).read_text())


def log_records(root: Path) -> list[dict]:
    path = root / "log" / "broker.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ----------------------------------------------------------- happy path
def test_valid_file_is_forwarded_and_lands_in_done(env, executor):
    server = executor(decision("dry_run_ok", "dry_run_ok"))
    bundle = signed_plan()
    drop(env, "plan-1.json", bundle)
    broker, pushes = make_broker(env)

    summary = broker.run_once()

    assert summary.exit_code == 0
    assert summary.counts["dry_run_ok"] == 1
    assert listing(env, "inbox") == [] and listing(env, "work") == []
    done = listing(env, "done")
    assert len(done) == 2 and done[0].endswith("_plan-1.json")
    # The executor got exactly the signed bundle, in the mode the config chose.
    [request] = server.requests
    assert request == {"schema_version": IPC_SCHEMA, "mode": "dry_run", "request": bundle}
    result = sidecar(env, "done")
    assert result["outcome"] == "dry_run_ok"
    assert result["plan_id"] == bundle["plan"]["plan_id"]
    assert result["executor_response"]["decision"] == "dry_run_ok"
    events = [r["event"] for r in log_records(env)]
    assert events == ["broker.forward", "broker.result"]
    assert verify_audit_chain(env / "log" / "broker.jsonl") == 2
    # Cumulative counters and a Pushgateway metric by outcome.
    [(text, url)] = pushes
    assert url == "http://127.0.0.1:9091"
    assert 'hardshell_broker_files_total{outcome="dry_run_ok"} 1' in text
    assert "hardshell_broker_kill_switch_engaged 0" in text
    assert json.loads((env / "spool" / "counters.json").read_text())["dry_run_ok"] == 1


def test_mode_comes_from_config_not_from_the_file(env, executor):
    server = executor(decision("denied", "apply_disabled"))
    drop(env, "a.json", signed_plan())
    drop(env, "b.json", signed_plan(mode="apply"))  # a sender cannot pick the mode
    broker, _ = make_broker(env, mode="apply")
    summary = broker.run_once()
    assert [r["mode"] for r in server.requests] == ["apply"]
    assert summary.counts["denied"] == 1 and summary.counts[REJECTED] == 1


# ---------------------------------------------------- rejected / quarantined
def _expired() -> dict:
    return signed_plan(
        plan={
            "issued_at": (NOW - timedelta(seconds=200)).isoformat(),
            "expires_at": (NOW - timedelta(seconds=1)).isoformat(),
        }
    )


def _same_key() -> dict:
    bundle = signed_plan()
    bundle["approval_signature"]["key_id"] = "plan-key"
    return bundle


def _bad_signature() -> dict:
    bundle = signed_plan()
    bundle["approval_signature"]["value"] = "A" * 10
    return bundle


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"{not json", "invalid_json"),
        (b"\xff\xfe", "invalid_json"),
        (b'{"plan": NaN}', "invalid_json"),
        (b"[1, 2]", "schema_invalid"),
        ({k: v for k, v in signed_plan().items() if k != "approval_signature"}, "unsigned"),
        (signed_plan(plan_signature=None), "unsigned"),
        (signed_plan()["plan"], "unsigned"),  # a bare AuthorizedPlan, no signatures
        (_same_key(), "signatures_not_independent"),
        (_bad_signature(), "signature_malformed"),
        (_expired(), "expired"),
        (signed_plan(plan={"operation": "Bad Op"}), "schema_invalid:plan.operation"),
        (b"x" * 20_000, "too_large"),
    ],
)
def test_bad_content_is_rejected_and_never_forwarded(env, executor, content, reason):
    server = executor()
    drop(env, "bad.json", content)
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert summary.counts[REJECTED] == 1
    assert server.requests == []
    assert len(listing(env, "rejected")) == 2
    assert sidecar(env, "rejected")["reason"] == reason


def test_oversize_against_configured_cap(env, executor):
    server = executor()
    bundle = signed_plan(plan={"parameters": {"resource_type": "x" * 1200}})
    drop(env, "big.json", bundle)
    broker, _ = make_broker(env, max_file_bytes=1024)
    broker.run_once()
    assert server.requests == []
    assert sidecar(env, "rejected")["reason"] == "too_large"


def test_symlink_is_quarantined_without_following(env, executor):
    server = executor()
    target = env / "etc" / "secret.json"
    target.write_text(json.dumps(signed_plan()))
    (env / "spool" / "inbox" / "link.json").symlink_to(target)
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert summary.counts[QUARANTINED] == 1
    assert server.requests == []
    assert sidecar(env, "quarantine")["reason"] == "symlink"
    moved = [n for n in listing(env, "quarantine") if n.endswith("_link.json")]
    assert (env / "spool" / "quarantine" / moved[0]).is_symlink()
    assert target.exists()  # the link moved, its target was not touched


@pytest.mark.parametrize("kind", ["fifo", "hardlink", "bad_name", "directory"])
def test_odd_entries_are_quarantined(env, executor, kind):
    server = executor()
    inbox = env / "spool" / "inbox"
    if kind == "fifo":
        os.mkfifo(inbox / "pipe.json")
        reason = "not_a_regular_file"
    elif kind == "hardlink":
        drop(env, "one.json", signed_plan())
        os.link(inbox / "one.json", env / "etc" / "other-link")
        reason = "hard_linked"
    elif kind == "bad_name":
        drop(env, "plan;rm -rf.txt", signed_plan())
        reason = "bad_name"
    else:
        (inbox / "dir.json").mkdir()
        reason = "not_a_regular_file"
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert server.requests == []
    assert summary.counts[QUARANTINED] == 1
    assert sidecar(env, "quarantine")["reason"] == reason
    assert listing(env, "inbox") == []


def test_in_progress_dot_files_are_ignored(env, executor):
    server = executor()
    drop(env, ".plan.json.part", b'{"half": ')
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert server.requests == []
    assert listing(env, "inbox") == [".plan.json.part"]
    assert summary.pending == 0
    assert broker_status(broker.config)["inbox_in_progress"] == 1


# ------------------------------------------------------------ ownership policy
def test_file_owned_by_a_login_user_is_quarantined(env, executor):
    """Policy: only allow-listed system accounts (uid 1..999) may own inbox files.

    shugo (a login user, uid >= 1000) is never accepted, even when listed. Here the
    test uid stands in for the login user by sitting just above owner_uid_max.
    """
    server = executor()
    drop(env, "from-login-user.json", signed_plan())
    broker, _ = make_broker(env, allowed_owner_uids=frozenset({UID}), owner_uid_max=UID - 1)
    summary = broker.run_once()
    assert broker.owner_uids == frozenset()
    assert summary.counts[QUARANTINED] == 1
    assert server.requests == []
    result = sidecar(env, "quarantine")
    assert result["reason"] == "owner_not_allowed" and result["owner_uid"] == UID


def test_owner_not_on_allowlist_is_quarantined(env, executor):
    server = executor()
    drop(env, "stranger.json", signed_plan())
    broker, _ = make_broker(env, allowed_owner_uids=frozenset({UID + 1}), owner_uid_max=UID + 1)
    broker.run_once()
    assert server.requests == []
    assert sidecar(env, "quarantine")["reason"] == "owner_not_allowed"


def test_owner_resolution_skips_root_login_users_and_unknown_names():
    ids = {"hardshell-drop": 990, "shugo": 1000, "toor": 0}

    def lookup(name: str) -> int:
        return ids[name]

    cfg = BrokerConfig(allowed_owner_users=("hardshell-drop", "shugo", "toor", "nobody-here"))
    assert resolve_owner_uids(cfg, lookup) == frozenset({990})
    cfg = BrokerConfig(allowed_owner_users=(), allowed_owner_uids=frozenset({990, 1000}))
    assert resolve_owner_uids(cfg, lookup) == frozenset({990})
    with pytest.raises(ValueError, match="root"):
        BrokerConfig(allowed_owner_users=("root",))
    with pytest.raises(ValueError, match="root"):
        BrokerConfig(allowed_owner_uids=frozenset({0}))
    # Default: only the (not yet created) hardshell-drop account.
    assert BrokerConfig().allowed_owner_users == ("hardshell-drop",)
    assert resolve_owner_uids(BrokerConfig(), lambda _n: (_ for _ in ()).throw(KeyError)) == (
        frozenset()
    )


# ------------------------------------------------------------------ kill switch
@pytest.mark.parametrize("stop_name", ["hardshell-ops.STOP", "STOP"])
def test_stop_file_halts_processing(env, executor, stop_name):
    server = executor()
    drop(env, "a.json", signed_plan())
    (env / "etc" / stop_name).touch()
    broker, pushes = make_broker(env)
    summary = broker.run_once()
    assert summary.halted_by == str(env / "etc" / stop_name)
    assert summary.exit_code == 0
    assert server.requests == []
    assert listing(env, "inbox") == ["a.json"]
    assert [r["event"] for r in log_records(env)] == ["broker.halted"]
    assert "hardshell_broker_kill_switch_engaged 1" in pushes[0][0]
    assert "hardshell_broker_inbox_pending 1" in pushes[0][0]


def test_stop_file_engaged_mid_run_halts_before_the_next_file(env, executor):
    stop = env / "etc" / "STOP"

    def respond(request):
        stop.touch()
        return decision("dry_run_ok")(request)

    server = executor(respond)
    drop(env, "a.json", signed_plan())
    drop(env, "b.json", signed_plan())
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert len(server.requests) == 1
    assert summary.halted_by == str(stop)
    assert listing(env, "inbox") == ["b.json"]


def test_dangling_stop_symlink_counts_as_engaged(env, executor):
    server = executor()
    drop(env, "a.json", signed_plan())
    (env / "etc" / "STOP").symlink_to(env / "nowhere")
    broker, _ = make_broker(env)
    assert broker.run_once().halted_by is not None
    assert server.requests == []


# ------------------------------------------------ record, never retry blindly
@pytest.mark.parametrize(
    ("respond", "outcome", "reason"),
    [
        (decision("denied", "signature invalid"), "denied", "signature invalid"),
        (decision("unknown", "handler_timeout"), "unknown", "handler_timeout"),
        (lambda _r: None, "unknown", "executor_response_lost"),
        (lambda _r: b"not json\n", "unknown", "executor_response_lost"),
        (decision("succeeded"), "unknown", "executor_response_invalid"),
    ],
)
def test_executor_deny_or_unknown_is_recorded_and_not_retried(
    env, executor, respond, outcome, reason
):
    server = executor(respond)
    drop(env, "a.json", signed_plan())
    broker, pushes = make_broker(env)
    first = broker.run_once()
    assert first.counts[outcome] == 1
    assert sidecar(env, "done")["reason"] == reason
    result = [r for r in log_records(env) if r["event"] == "broker.result"]
    assert result[0]["outcome"] == outcome and result[0]["reason"] == reason
    # Nothing is re-sent: not on this run, not on the next.
    second = broker.run_once()
    assert len(server.requests) == 1
    assert sum(second.counts.values()) == 0
    assert f'hardshell_broker_files_total{{outcome="{outcome}"}} 1' in pushes[-1][0]


def test_unreachable_executor_defers_and_later_forwards_once(env, executor):
    drop(env, "a.json", signed_plan())
    drop(env, "b.json", signed_plan())
    broker, _ = make_broker(env)
    first = broker.run_once()  # no server listening: nothing was sent
    assert first.unreachable and first.exit_code == 3
    assert first.counts[DEFERRED] == 1
    assert len(listing(env, "deferred")) == 1
    assert listing(env, "inbox") == ["b.json"]  # the run stops at the first refusal

    server = executor()
    second = broker.run_once()
    assert second.exit_code == 0 and second.counts["dry_run_ok"] == 2
    assert len(server.requests) == 2
    assert listing(env, "deferred") == []
    assert broker.run_once().counts["dry_run_ok"] == 0
    assert len(server.requests) == 2


def test_interrupted_work_is_quarantined_not_resent(env, executor):
    server = executor()
    (env / "spool" / "work" / "20261130T000000Z_abcd1234_a.json").write_text(
        json.dumps(signed_plan())
    )
    broker, _ = make_broker(env)
    summary = broker.run_once()
    assert server.requests == []
    assert summary.counts[QUARANTINED] == 1
    assert sidecar(env, "quarantine")["reason"] == "interrupted_processing"


def test_log_failure_before_forward_sends_nothing(env, executor):
    server = executor()
    drop(env, "a.json", signed_plan())
    broker, _ = make_broker(env)

    def broken(*_a, **_k):
        from hardshell.executor.daemon import AuditUnavailable

        raise AuditUnavailable("disk full")

    broker.log.append = broken
    summary = broker.run_once()
    assert summary.log_failed and summary.exit_code == 7
    assert server.requests == []
    assert len(listing(env, "work")) == 1  # quarantined as interrupted on the next run


def test_run_is_bounded_and_throttled(env, executor):
    server = executor()
    for n in range(4):
        drop(env, f"p{n}.json", signed_plan())
    slept: list[float] = []
    config = make_config(env, max_files_per_run=3, min_forward_interval_seconds=5)
    broker = InboxBroker(config, clock=lambda: NOW, push=Pushes(), sleep=slept.append)
    summary = broker.run_once()
    assert len(server.requests) == 3 and summary.pending == 1
    assert len(slept) == 2 and all(0 < s <= 5 for s in slept)


def test_watch_loops_and_status_reports(env, executor):
    executor()
    broker, _ = make_broker(env)
    seen = []
    naps: list[float] = []
    drop(env, "a.json", signed_plan())
    last = watch(broker, interval=10, sleep=naps.append, iterations=2, on_run=seen.append)
    assert last is not None and len(seen) == 2 and naps == [10]
    assert seen[0].counts["dry_run_ok"] == 1
    status = broker_status(broker.config)
    assert status["queues"]["done"] == 1 and status["queues"]["inbox"] == 0
    assert status["counters"]["dry_run_ok"] == 1
    assert status["last_log_record"]["event"] == "broker.result"
    assert status["kill_switch"] is None


def test_metrics_render_every_outcome():
    text = render_metrics({"denied": 2}, kill_switch=False, pending=0, ok=True, ts=1.0)
    for outcome in ("dry_run_ok", "accepted", "denied", "unknown", "rejected", "quarantined"):
        assert f'hardshell_broker_files_total{{outcome="{outcome}"}}' in text
    assert 'hardshell_broker_files_total{outcome="denied"} 2' in text


# --------------------------------------------------------- config and layout
def test_spool_layout_is_enforced(env):
    config = make_config(env)
    check_spool_layout(config)
    (env / "spool" / "inbox").chmod(0o1737)
    with pytest.raises(BrokerRefused, match="accessible by others"):
        check_spool_layout(config)
    (env / "spool" / "inbox").chmod(0o1730)
    (env / "spool" / "done").chmod(0o750)
    with pytest.raises(BrokerRefused, match="private"):
        check_spool_layout(config)
    (env / "spool" / "done").chmod(0o700)
    shutil.rmtree(env / "spool" / "rejected")
    (env / "spool" / "rejected").symlink_to(env / "etc")
    with pytest.raises(BrokerRefused, match="symlink"):
        check_spool_layout(config)
    with pytest.raises(BrokerRefused, match="not owned"):
        check_spool_layout(make_config(env), euid=UID + 1)


def test_config_is_root_owned_and_safe_by_default(tmp_path):
    cfg = BrokerConfig()
    assert cfg.mode == "dry_run"
    assert cfg.stop_files == (
        Path("/etc/aoifuture/hardshell-ops.STOP"),
        Path("/etc/hardshell-broker/STOP"),
    )
    assert cfg.executor_socket == Path("/run/hardshell-executor/executor.sock")
    assert cfg.owner_uid_max == 999
    for bad in ("http://10.0.0.1:9091", "https://127.0.0.1:9091", "http://u@127.0.0.1:9091"):
        with pytest.raises(ValueError):
            BrokerConfig(pushgateway_url=bad)
    with pytest.raises(ValueError):
        BrokerConfig(stop_files=())
    with pytest.raises(ValueError):
        BrokerConfig(max_file_bytes=20_000)
    path = tmp_path / "broker.json"
    path.write_text(EXAMPLE.read_text())
    path.chmod(0o644)
    assert load_broker_config(path, trusted_uids=(UID,)) == BrokerConfig.model_validate_json(
        EXAMPLE.read_text()
    )
    with pytest.raises(BrokerRefused, match="untrusted owner"):
        load_broker_config(path)  # default trust: root only
    path.chmod(0o666)
    with pytest.raises(BrokerRefused, match="writable"):
        load_broker_config(path, trusted_uids=(UID,))
    path.chmod(0o644)
    path.write_text('{"mode": "yolo"}')
    with pytest.raises(BrokerRefused, match="invalid broker config"):
        load_broker_config(path, trusted_uids=(UID,))


def test_example_config_is_inert():
    cfg = BrokerConfig.model_validate_json(EXAMPLE.read_text())
    assert cfg.mode == "dry_run"
    assert cfg.allowed_owner_users == ("hardshell-drop",) and not cfg.allowed_owner_uids
    assert cfg.pushgateway_url == "http://127.0.0.1:9091"


# ------------------------------------------------------------------------ CLI
def test_cli_broker_group_does_not_collide_with_executor(monkeypatch, env, executor):
    from typer.testing import CliRunner

    import hardshell.broker.inbox as inbox
    from hardshell.cli import app

    runner = CliRunner()
    res = runner.invoke(app, ["broker", "--help"])
    assert res.exit_code == 0
    for command in ("run-once", "watch", "status", "hardening-receipt"):
        assert command in res.output
    assert "serve" not in res.output and "submit" not in res.output
    assert "submit" in runner.invoke(app, ["executor", "--help"]).output

    executor()
    # The CLI uses the real clock; never push to whatever listens on this host's :9091.
    real_now = datetime.now(UTC)
    window = {
        "issued_at": (real_now - timedelta(seconds=5)).isoformat(),
        "expires_at": (real_now + timedelta(hours=1)).isoformat(),
    }
    drop(env, "a.json", signed_plan(plan=window))
    config = make_config(env, pushgateway_url=None)
    monkeypatch.setattr(inbox, "load_broker_config", lambda _p: config)
    res = runner.invoke(app, ["broker", "run-once"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["counts"]["dry_run_ok"] == 1
    res = runner.invoke(app, ["broker", "status"])
    assert res.exit_code == 0 and json.loads(res.output)["queues"]["done"] == 1


def test_cli_refuses_bad_config_with_78(tmp_path):
    from typer.testing import CliRunner

    from hardshell.cli import app

    res = CliRunner().invoke(app, ["broker", "run-once", "--config", str(tmp_path / "x.json")])
    assert res.exit_code == 78


# --------------------------------------------------------- operations artifacts
def _directives(text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "[")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        found.setdefault(key, []).append(value)
    return found


def test_service_unit_is_sandboxed_like_the_executor():
    d = _directives(UNIT.read_text())
    assert d["User"] == ["hardshell-broker"] and d["Group"] == ["hardshell-broker"]
    assert d["Type"] == ["oneshot"]
    assert d["ExecStart"][0].startswith(
        "/opt/hardshell-executor/venv/bin/hardshell broker run-once"
    )
    assert "/home/" not in d["ExecStart"][0]
    assert d["NoNewPrivileges"] == ["yes"]
    assert d["ProtectSystem"] == ["strict"]
    assert d["ReadWritePaths"] == ["/var/spool/hardshell-broker /var/log/hardshell-broker"]
    assert d["ProtectHome"] == ["yes"]
    assert d["PrivateTmp"] == ["yes"] and d["PrivateDevices"] == ["yes"]
    assert d["CapabilityBoundingSet"] == [""] and d["AmbientCapabilities"] == [""]
    assert d["RestrictAddressFamilies"] == ["AF_UNIX AF_INET"]
    assert d["IPAddressDeny"] == ["any"] and d["IPAddressAllow"] == ["127.0.0.1"]
    assert "@system-service" in d["SystemCallFilter"]
    assert any(v.startswith("~@privileged") for v in d["SystemCallFilter"])
    assert d["NoExecPaths"] == ["/"]
    assert "/var/run/docker.sock" in d["InaccessiblePaths"][0]
    assert "/etc/hardshell-executor/credentials" in d["InaccessiblePaths"][0]
    assert "Environment" not in d and "EnvironmentFile" not in d
    assert "LoadCredential" not in d and "SupplementaryGroups" not in d
    # Triggered only by the .path/.timer units; it is never enabled on its own.
    assert "WantedBy" not in d


def test_path_and_timer_units():
    p = _directives(PATH_UNIT.read_text())
    assert p["PathChanged"] == ["/var/spool/hardshell-broker/inbox"]
    assert p["Unit"] == ["hardshell-broker.service"]
    assert p["WantedBy"] == ["paths.target"]
    t = _directives(TIMER.read_text())
    assert t["Unit"] == ["hardshell-broker.service"]
    assert t["WantedBy"] == ["timers.target"]


def test_sysusers_and_tmpfiles():
    lines = [ln for ln in SYSUSERS.read_text().splitlines() if ln and not ln.startswith("#")]
    # Only the drop group; no members (nobody, and never shugo, is added here).
    assert lines == ["g hardshell-broker-drop -"]
    entries = {
        ln.split()[1]: ln.split()[2:5]
        for ln in TMPFILES.read_text().splitlines()
        if ln.startswith("d ")
    }
    assert entries["/var/spool/hardshell-broker/inbox"] == [
        "1730",
        "hardshell-broker",
        "hardshell-broker-drop",
    ]
    assert entries["/var/spool/hardshell-broker"] == [
        "0710",
        "hardshell-broker",
        "hardshell-broker-drop",
    ]
    for name in ("work", "deferred", "done", "rejected", "quarantine"):
        assert entries[f"/var/spool/hardshell-broker/{name}"] == [
            "0700",
            "hardshell-broker",
            "hardshell-broker",
        ]
    assert entries["/etc/hardshell-broker"] == ["0755", "root", "root"]
    ages = {
        ln.split()[1]: ln.split()[5]
        for ln in TMPFILES.read_text().splitlines()
        if ln.startswith("d ")
    }
    for name in ("done", "rejected", "quarantine"):
        assert ages[f"/var/spool/hardshell-broker/{name}"] == "90d"
    for name in ("inbox", "work", "deferred"):
        assert ages[f"/var/spool/hardshell-broker/{name}"] == "-"
    assert entries["/var/log/hardshell-broker"][0] == "0750"


def _install(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(INSTALL), *args],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_install_dry_run_changes_nothing_and_never_starts():
    res = _install("--dry-run")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "[dry-run] systemd-sysusers /etc/sysusers.d/hardshell-broker.conf" in out
    assert "[dry-run] systemd-tmpfiles --create /etc/tmpfiles.d/hardshell-broker.conf" in out
    assert "[dry-run] chattr +a /var/log/hardshell-broker/broker.jsonl" in out
    for unit in ("service", "path", "timer"):
        assert f"/etc/systemd/system/hardshell-broker.{unit}" in out
    assert "[dry-run] systemctl daemon-reload" in out
    for n in range(6):
        assert f"==> {n}." in out
    assert "dry-run: nothing changed" in out and "Rollback:" in out
    body = INSTALL.read_text().split("set -euo pipefail", 1)[1]
    run_lines = [ln.strip() for ln in body.splitlines() if ln.strip().startswith("run ")]
    # Only the --enable-drop bind mount is ever enabled; never a broker unit.
    enabled = [ln for ln in run_lines if "systemctl enable" in ln]
    assert enabled == ['run systemctl enable --now "$MOUNT_NAME"']
    for forbidden in ("systemctl start", "usermod", "gpasswd", "shugo", "authorized_keys"):
        assert not [ln for ln in run_lines if forbidden in ln], forbidden
    assert '"apply"' not in body


def test_install_verify_dry_run_prints_the_checks():
    res = _install("--verify", "--dry-run", "--receipt", "/tmp/r.json")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "[dry-run] /opt/hardshell-executor/venv/bin/hardshell broker hardening-receipt" in out
    assert "--path-unit hardshell-broker.path" in out and "--receipt /tmp/r.json" in out
    assert _install("--verify", "--dry-run", "--threshold", "x").returncode == 64
    assert _install("--bogus").returncode == 64


# ---------------------------------------------------------- hardening receipt
ANALYZE = "→ Overall exposure level for hardshell-broker.service: 1.4 OK 🙂\n"


class FakeSystemd:
    def __init__(self, inbox: str) -> None:
        self.analyze = ANALYZE
        self.service = {
            "User": "hardshell-broker",
            "Type": "oneshot",
            "LoadState": "loaded",
            "InaccessiblePaths": "-/run/docker.sock",
        }
        self.path = {
            "LoadState": "loaded",
            "ActiveState": "active",
            "Unit": "hardshell-broker.service",
            "Paths": f"PathChanged {inbox}",
        }
        self.clean_timer = "active"

    def __call__(self, argv: Sequence[str]) -> tuple[int, str]:
        argv = list(argv)
        if argv[:2] == ["systemd-analyze", "security"]:
            return 0, self.analyze
        if argv[:4] == ["systemctl", "show", "--value", "-p"]:
            if argv[5] == "systemd-tmpfiles-clean.timer":
                return 0, self.clean_timer + "\n"
            table = self.path if argv[5] == "hardshell-broker.path" else self.service
            return 0, table[argv[4]] + "\n"
        raise AssertionError(argv)


def _identity(drop_members: list[str], uids: dict[str, int] | None = None) -> Identity:
    names = {"hardshell-broker": UID, "hardshell-drop": 990, **(uids or {})}
    groups = {
        "hardshell-broker": os.getgid(),
        "hardshell-broker-drop": os.getgid(),
        "hardshell-exec-clients": 4242,
    }
    members = {
        "hardshell-broker-drop": drop_members,
        "hardshell-exec-clients": ["hardshell-broker"],
    }
    return Identity(
        uid_of=names.__getitem__, gid_of=groups.__getitem__, group_members=members.__getitem__
    )


def _drop_host(env: Path) -> DropHost:
    """Inert drop account; the shipped tmpfiles rules pointed at the test spool."""
    tmpfiles = env / "etc" / "hardshell-broker.tmpfiles"
    tmpfiles.write_text(
        TMPFILES.read_text().replace("/var/spool/hardshell-broker", str(env / "spool"))
    )
    return DropHost(
        sshd_dropin=env / "etc" / "60-hardshell-drop.conf",
        sysusers=env / "etc" / "hardshell-drop.sysusers",
        mount_unit_path=env / "etc" / "drop.mount",
        tmpfiles=tmpfiles,
        account=lambda name: None,
    )


def _receipt(env: Path, systemd=None, identity=None, drop_host=None, **config) -> dict:
    values = {"allowed_owner_users": ("hardshell-drop",), "allowed_owner_uids": frozenset()}
    values.update(config)
    cfg = make_config(env, owner_uid_max=999, **values)
    cfg = cfg.model_copy(update={"stop_files": BrokerConfig().stop_files})
    path = env / "etc" / "broker.json"
    path.write_text(cfg.model_dump_json())
    path.chmod(0o644)
    return build_receipt(
        config_path=path,
        runner=systemd or FakeSystemd(str(env / "spool" / "inbox")),
        identity=identity or _identity(["hardshell-drop"]),
        trusted_uids=(UID,),
        now=NOW,
        drop_host=drop_host or _drop_host(env),
    )


def _statuses(receipt: dict) -> dict[str, str]:
    return {c["name"]: c["status"] for c in receipt["checks"]}


def test_receipt_passes_on_a_hardened_install(env):
    receipt = _receipt(env)
    assert receipt["schema_version"] == "hardshell.broker-hardening-receipt/v1"
    statuses = _statuses(receipt)
    assert statuses == {
        "systemd_analyze_security": "pass",
        # The fake maps the broker to the test uid, a system uid only on some hosts.
        "service_identity": "pass" if UID <= 999 else "fail",
        "path_unit": "pass",
        "spool_layout": "pass",
        "drop_identity": "pass",
        "forward_mode": "pass",
        "retention": "pass",
        # Not enabled: the receipt asserts the drop account is fully absent.
        "drop_account": "pass",
        # The real /etc/aoifuture and /etc/hardshell-broker depend on the test host.
        "stop_paths": statuses["stop_paths"],
    }, receipt["checks"]


def test_receipt_flags_problems(env):
    ids = {"shugo": 1000}
    login = _receipt(env, identity=_identity(["hardshell-drop", "shugo"], ids))
    drop_check = next(c for c in login["checks"] if c["name"] == "drop_identity")
    assert drop_check["status"] == "fail" and "shugo" in drop_check["detail"]
    assert login["result"] == "fail"
    assert _statuses(_receipt(env, mode="apply"))["forward_mode"] == "fail"
    systemd = FakeSystemd(str(env / "spool" / "inbox"))
    systemd.analyze = ANALYZE.replace("1.4 OK", "4.2 MEDIUM")
    systemd.path["ActiveState"] = "inactive"
    systemd.service["User"] = "shugo"
    statuses = _statuses(_receipt(env, systemd=systemd))
    assert statuses["systemd_analyze_security"] == "fail"
    assert statuses["path_unit"] == "fail"
    assert statuses["service_identity"] == "fail"
    (env / "spool" / "inbox").chmod(0o770)
    assert _statuses(_receipt(env))["spool_layout"] == "fail"


def test_receipt_retention_and_inert_drop(env):
    receipt = _receipt(env)
    assert receipt["drop_enabled"] is False
    systemd = FakeSystemd(str(env / "spool" / "inbox"))
    systemd.clean_timer = "inactive"
    assert _statuses(_receipt(env, systemd=systemd))["retention"] == "fail"
    half = _drop_host(env)
    half.sshd_dropin.write_text("Match User hardshell-drop\n")
    drop_check = next(
        c for c in _receipt(env, drop_host=half)["checks"] if c["name"] == "drop_account"
    )
    assert drop_check["status"] == "fail" and "partially enabled" in drop_check["detail"]


def test_upload_by_the_drop_account_is_accepted(env, executor):
    """sftp upload model: dot-name, umask 0033 (0644), rename into place, drop-owned."""
    from hardshell.broker.drop import SFTP_UMASK

    server = executor()
    part = env / "spool" / "inbox" / ".plan.json.part"
    part.write_text(json.dumps(signed_plan()))
    part.chmod(0o666 & ~int(SFTP_UMASK, 8))
    part.rename(part.with_name("plan.json"))
    # The test uid stands in for the hardshell-drop system account.
    config = make_config(
        env, allowed_owner_users=("hardshell-drop",), allowed_owner_uids=frozenset()
    )
    owners = resolve_owner_uids(config, lambda name: {"hardshell-drop": UID}[name])
    assert owners == frozenset({UID})
    broker = InboxBroker(config, owner_uids=owners, clock=lambda: NOW, push=Pushes())
    summary = broker.run_once()
    assert summary.counts["dry_run_ok"] == 1 and len(server.requests) == 1
    assert sidecar(env, "done")["owner_uid"] == UID
