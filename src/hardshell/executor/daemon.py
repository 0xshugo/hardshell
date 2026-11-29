"""HCAP G2 executor daemon: a local unix-socket front end for BoundedExecutor.

Slice 1 scope (see docs/hcap-executor-daemon.md):

- one request per connection over a unix socket, peer credentials checked
  (SO_PEERCRED) against an explicit uid/gid allowlist before anything is read;
- kill switch: any configured stop file (hardshell-ops.STOP plus the executor's
  own STOP) denies every request; a stop file that cannot be inspected counts as
  engaged;
- size limit, connection cap, in-memory request rate limit and a durable apply
  quota counted from the replay ledger;
- dry-run by default. ``apply`` requires ``apply_enabled`` in the root-owned
  config, which ships off;
- fail closed: every unexpected error is a denial before the replay claim and
  UNKNOWN after it. An UNKNOWN outcome latches the daemon against further
  applies until an operator reconciles and removes the latch file;
- hash-chained append-only audit log plus a best-effort Pushgateway metric.

The daemon never calls an LLM, never reads docker.sock and never runs a shell.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, MutableMapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from hardshell.adapters.base import ExecutionStatus
from hardshell.executor.contract import AuthorizedPlan, SignedExecutorPlan
from hardshell.executor.runtime import BoundedExecutor
from hardshell.executor.verify import ExecutorDenied

IPC_SCHEMA = "hardshell.executor-ipc/v1"
CONFIG_SCHEMA = "hardshell.executor-daemon/v1"
GENESIS_HASH = "0" * 64

DRY_RUN_OK = "dry_run_ok"
ACCEPTED = "accepted"
UNKNOWN = "unknown"
DENIED = "denied"
DECISIONS = (DRY_RUN_OK, ACCEPTED, UNKNOWN, DENIED)

DEFAULT_STOP_FILES = (
    Path("/etc/aoifuture/hardshell-ops.STOP"),
    Path("/etc/hardshell-executor/STOP"),
)

# The only identity allowed on the executor socket by default: a dedicated, non-login
# broker user (operations/systemd/hardshell-executor.sysusers). Human login users,
# including the operator account (shugo), are deliberately NOT allowed; they talk to
# the broker, never to the executor.
DEFAULT_BROKER_USER = "hardshell-broker"
_USER_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")


class ExecutorDaemonConfig(BaseModel):
    """Root-owned daemon configuration. Every default is the safe one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["hardshell.executor-daemon/v1"] = CONFIG_SCHEMA
    socket_path: Path = Path("/run/hardshell-executor/executor.sock")
    # Group that may connect (socket mode 0660). Under systemd the .socket unit sets it
    # (SocketGroup=) and the daemon only verifies it; the self-created dev path chgrps.
    socket_group: str | None = None
    policy_path: Path = Path("/etc/hardshell-executor/policy.json")
    # Optional pin of the policy file bytes; a mismatch refuses startup.
    policy_sha256: str | None = None
    ledger_path: Path = Path("/var/lib/hardshell-executor/ledger/replay.sqlite3")
    audit_log_path: Path = Path("/var/log/hardshell-executor/audit.jsonl")
    unknown_latch_path: Path = Path("/var/lib/hardshell-executor/UNKNOWN.latch")
    stop_files: tuple[Path, ...] = DEFAULT_STOP_FILES
    allowed_peer_uids: frozenset[int] = frozenset()
    allowed_peer_gids: frozenset[int] = frozenset()
    # Resolved to uids by name when the daemon starts and added to allowed_peer_uids.
    # A name that does not exist (or resolves to root) adds nothing: fail closed.
    allowed_peer_users: tuple[str, ...] = (DEFAULT_BROKER_USER,)
    apply_enabled: bool = False
    max_request_bytes: int = Field(default=16_384, ge=1_024, le=262_144)
    read_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    max_connections: int = Field(default=4, ge=1, le=64)
    requests_per_minute: int = Field(default=12, ge=1, le=600)
    applies_per_hour: int = Field(default=4, ge=0, le=60)
    applies_per_day: int = Field(default=12, ge=0, le=500)
    observe_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    handler_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    # Post-effect readback before the resource lease is released (#26).
    readback_timeout_seconds: float = Field(default=120.0, gt=0, le=900)
    readback_poll_seconds: float = Field(default=5.0, gt=0, le=60)
    # Lease TTL = handler timeout + readback timeout + this margin.
    lease_margin_seconds: float = Field(default=30.0, ge=5, le=600)
    pushgateway_url: str | None = None
    coolify_base_url: str | None = None
    coolify_allow_private_http: bool = False

    @field_validator("policy_sha256")
    @classmethod
    def validate_pin(cls, value: str | None) -> str | None:
        if value is not None and (len(value) != 64 or set(value) - set("0123456789abcdef")):
            raise ValueError("policy_sha256 must be 64 lowercase hex characters")
        return value

    @field_validator("stop_files")
    @classmethod
    def require_stop_files(cls, value: tuple[Path, ...]) -> tuple[Path, ...]:
        if not value:
            raise ValueError("at least one kill-switch stop file is required")
        if any(not path.is_absolute() for path in value):
            raise ValueError("stop files must be absolute paths")
        return value

    @field_validator("allowed_peer_uids", "allowed_peer_gids")
    @classmethod
    def no_negative_ids(cls, value: frozenset[int]) -> frozenset[int]:
        if any(item < 0 for item in value):
            raise ValueError("peer ids must be non-negative")
        return value

    @field_validator("allowed_peer_users")
    @classmethod
    def valid_user_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for name in value:
            if not name or len(name) > 32 or set(name) - _USER_NAME_CHARS or name[0] == "-":
                raise ValueError(f"invalid peer user name: {name!r}")
        return value


def _uid_by_name(name: str) -> int:
    import pwd

    return pwd.getpwnam(name).pw_uid


def resolve_peer_users(
    names: Iterable[str], lookup: Callable[[str], int] | None = None
) -> frozenset[int]:
    """Resolve allowlisted user names to uids; unknown names and root are skipped."""
    lookup = lookup or _uid_by_name
    uids: set[int] = set()
    for name in names:
        try:
            uid = lookup(name)
        except (KeyError, OSError):
            continue
        if uid > 0:
            uids.add(uid)
    return frozenset(uids)


# ------------------------------------------------------- socket activation
SD_LISTEN_FDS_START = 3
SOCKET_MODE = 0o660


def inherited_listen_fds(
    environ: MutableMapping[str, str] | None = None, *, pid: int | None = None
) -> list[int]:
    """``sd_listen_fds(3)`` without libsystemd: fds passed by systemd socket activation.

    Returns ``[]`` only when no ``LISTEN_PID``/``LISTEN_FDS`` is set at all. Malformed
    or foreign values are refused instead of ignored, so a broken activation never
    silently falls back to a self-created socket. The variables are removed from the
    environment either way.
    """
    env = os.environ if environ is None else environ
    raw_pid = env.pop("LISTEN_PID", None)
    raw_fds = env.pop("LISTEN_FDS", None)
    env.pop("LISTEN_FDNAMES", None)
    if raw_pid is None and raw_fds is None:
        return []
    if not (raw_pid and raw_pid.isdigit() and raw_fds and raw_fds.isdigit()):
        raise ExecutorDenied("malformed LISTEN_PID/LISTEN_FDS from socket activation")
    if int(raw_pid) != (os.getpid() if pid is None else pid):
        raise ExecutorDenied("LISTEN_PID does not name this process")
    return list(range(SD_LISTEN_FDS_START, SD_LISTEN_FDS_START + int(raw_fds)))


def adopt_listen_socket(fds: Sequence[int], path: Path) -> socket.socket:
    """Wrap the single inherited fd after checking it is our listening unix socket."""
    if len(fds) != 1:
        raise ExecutorDenied(f"expected exactly one inherited socket, got {len(fds)}")
    fd = fds[0]
    try:
        info = os.fstat(fd)
    except OSError as exc:
        raise ExecutorDenied("inherited socket fd is not open") from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise ExecutorDenied("inherited fd is not a socket")
    sock = socket.socket(fileno=fd)
    try:
        os.set_inheritable(fd, False)
        if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
            raise ExecutorDenied("inherited socket is not a unix stream socket")
        accept_option = getattr(socket, "SO_ACCEPTCONN", None)
        if accept_option is not None and not sock.getsockopt(socket.SOL_SOCKET, accept_option):
            raise ExecutorDenied("inherited socket is not listening")
        bound = sock.getsockname()
        if bound != str(path):
            raise ExecutorDenied(f"inherited socket is bound to {bound!r}, not {str(path)!r}")
    except BaseException:
        sock.close()
        raise
    return sock


# asyncio >= 3.13 unlinks a unix socket path on close; the path belongs to systemd
# (RemoveOnStop=yes) or to the next start, never to a closing server.
_NO_SOCKET_CLEANUP: dict[str, Any] = (
    {"cleanup_socket": False} if sys.version_info >= (3, 13) else {}
)


class ExecutorRequest(BaseModel):
    """IPC envelope. The mode is a request; the config decides whether it is allowed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["hardshell.executor-ipc/v1"]
    mode: Literal["dry_run", "apply"] = "dry_run"
    request: SignedExecutorPlan


@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


def peer_credentials(sock: socket.socket) -> PeerCredentials:
    """Kernel-reported credentials of the connecting process (Linux SO_PEERCRED)."""
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        raise OSError("SO_PEERCRED unsupported on this platform")
    raw = sock.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return PeerCredentials(pid=pid, uid=uid, gid=gid)


class KillSwitch:
    """Any existing stop file engages the switch; an uninspectable one does too."""

    def __init__(self, paths: Iterable[Path]) -> None:
        self.paths = tuple(Path(p) for p in paths)
        if not self.paths:
            raise ValueError("kill switch needs at least one stop file")

    def engaged(self) -> str | None:
        for path in self.paths:
            try:
                os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError:
                return f"{path} (uninspectable)"
            return str(path)
        return None


class SlidingWindowLimiter:
    """In-memory admission limit; protects signature verification from floods."""

    def __init__(
        self, limit: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.limit = limit
        self.window = window_seconds
        self.clock = clock
        self._events: deque[float] = deque()

    def admit(self) -> bool:
        now = self.clock()
        while self._events and self._events[0] <= now - self.window:
            self._events.popleft()
        if len(self._events) >= self.limit:
            return False
        self._events.append(now)
        return True


class AuditUnavailable(RuntimeError):  # noqa: N818 - mirrors ExecutorDenied naming
    """The audit trail cannot be written; mutation must not proceed."""


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


class AuditLog:
    """Hash-chained JSON lines, opened O_APPEND for every record and fsynced.

    In production the file additionally carries the append-only inode flag
    (``chattr +a``, set by root at install) so the daemon cannot rewrite history.
    The chain makes truncation or edits detectable by ``verify_audit_chain``.
    """

    def __init__(self, path: Path, clock: Callable[[], datetime] | None = None) -> None:
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(UTC))
        parent = self.path.parent
        if not parent.is_dir() or parent.is_symlink():
            raise AuditUnavailable("audit directory must already exist")
        if parent.stat().st_mode & 0o002:
            raise AuditUnavailable("audit directory is world-writable")
        self._prev = self._load_tail()

    def _load_tail(self) -> str:
        if self.path.is_symlink():
            raise AuditUnavailable("audit log symlinks are prohibited")
        if not self.path.exists():
            return GENESIS_HASH
        try:
            with open(self.path, "rb") as handle:
                return self._tail_hash(handle.fileno())
        except OSError as exc:
            raise AuditUnavailable("audit log unreadable") from exc

    @staticmethod
    def _tail_hash(fd: int) -> str:
        size = os.fstat(fd).st_size
        start = max(0, size - 65_536)
        data = os.pread(fd, size - start, start)
        lines = [line for line in data.splitlines() if line.strip()]
        if not lines:
            return GENESIS_HASH
        try:
            last = json.loads(lines[-1])
            value = last["hash"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AuditUnavailable("audit log tail is corrupt; operator must inspect") from exc
        if not isinstance(value, str) or len(value) != 64:
            raise AuditUnavailable("audit log tail is corrupt; operator must inspect")
        return value

    def append(self, event: str, **fields: Any) -> str:
        """Append one record under an exclusive flock, chained to the CURRENT tail.

        The daemon and `hardshell executor reconcile` may both write; re-reading the
        tail under the lock keeps the chain intact with more than one writer.
        """
        import fcntl

        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags, 0o640)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                prev = self._tail_hash(fd)
                record = {"at": self.clock().isoformat(), "event": event, **fields, "prev": prev}
                digest = hashlib.sha256(_canonical(record)).hexdigest()
                line = (
                    json.dumps({**record, "hash": digest}, ensure_ascii=False, sort_keys=True)
                    + "\n"
                )
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)  # also drops the flock
        except (OSError, ValueError) as exc:
            raise AuditUnavailable("audit log write failed") from exc
        self._prev = digest
        return digest


def verify_audit_chain(path: Path) -> int:
    """Return the number of valid records; raise ValueError at the first break."""
    prev = GENESIS_HASH
    count = 0
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"audit record is not an object at line {number}")
            claimed = record.pop("hash", None)
            if record.get("prev") != prev:
                raise ValueError(f"audit chain broken at line {number}")
            if hashlib.sha256(_canonical(record)).hexdigest() != claimed:
                raise ValueError(f"audit record altered at line {number}")
            prev = claimed
            count += 1
    return count


@dataclass
class ExecutorMetrics:
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(DECISIONS, 0))
    kill_switch_engaged: bool = False
    unknown_latched: bool = False
    apply_enabled: bool = False
    last_request_ts: float = 0.0

    def observe(self, decision: str) -> None:
        self.counts[decision] = self.counts.get(decision, 0) + 1
        self.last_request_ts = time.time()

    def render(self) -> str:
        lines = [
            "# HELP hardshell_executor_requests_total Executor decisions since daemon start",
            "# TYPE hardshell_executor_requests_total counter",
        ]
        for decision in DECISIONS:
            lines.append(
                f'hardshell_executor_requests_total{{decision="{decision}"}} '
                f"{self.counts.get(decision, 0)}"
            )
        lines.extend(
            [
                "# HELP hardshell_executor_kill_switch_engaged 1 if a stop file was present",
                "# TYPE hardshell_executor_kill_switch_engaged gauge",
                f"hardshell_executor_kill_switch_engaged {int(self.kill_switch_engaged)}",
                "# HELP hardshell_executor_unknown_latched 1 if an UNKNOWN outcome awaits "
                "operator reconciliation",
                "# TYPE hardshell_executor_unknown_latched gauge",
                f"hardshell_executor_unknown_latched {int(self.unknown_latched)}",
                "# HELP hardshell_executor_apply_enabled 1 if apply mode is configured on",
                "# TYPE hardshell_executor_apply_enabled gauge",
                f"hardshell_executor_apply_enabled {int(self.apply_enabled)}",
                "# HELP hardshell_executor_last_request_timestamp Unix time of last request",
                "# TYPE hardshell_executor_last_request_timestamp gauge",
                f"hardshell_executor_last_request_timestamp {self.last_request_ts:.0f}",
            ]
        )
        return "\n".join(lines) + "\n"


async def push_executor_metrics(text: str, pushgateway_url: str, *, timeout: float = 2.0) -> bool:
    """Best-effort Pushgateway delivery. Observability only, never a gate."""
    parsed = urlparse(pushgateway_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    endpoint = f"{pushgateway_url.strip().rstrip('/')}/metrics/job/hardshell_executor"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.put(
                endpoint,
                content=text.encode("utf-8"),
                headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
            )
            return 200 <= response.status_code < 300
    except Exception:
        return False


def _with_timeout(
    fn: Callable[..., Awaitable[Any]], seconds: float
) -> Callable[..., Awaitable[Any]]:
    async def bounded(*args: Any) -> Any:
        return await asyncio.wait_for(fn(*args), timeout=seconds)

    return bounded


def lease_ttl_seconds(config: ExecutorDaemonConfig) -> float:
    """The longest a plan may legitimately hold its resource lease."""
    return (
        config.handler_timeout_seconds
        + config.readback_timeout_seconds
        + config.lease_margin_seconds
    )


class ExecutorDaemon:
    """Owns a BoundedExecutor and adds transport, limits, kill switch and audit.

    The daemon wraps the executor's observer and handlers with timeouts at
    construction; callers must not swap handlers afterwards.
    """

    def __init__(
        self,
        config: ExecutorDaemonConfig,
        executor: BoundedExecutor,
        *,
        audit: AuditLog,
        kill_switch: KillSwitch | None = None,
        clock: Callable[[], float] = time.monotonic,
        push: Callable[[str, str], Awaitable[bool]] | None = None,
        user_lookup: Callable[[str], int] | None = None,
    ) -> None:
        self.config = config
        # Resolved once at start; a user created later needs a daemon restart.
        self.allowed_peer_uids = config.allowed_peer_uids | resolve_peer_users(
            config.allowed_peer_users, user_lookup
        )
        self.executor = executor
        self.audit = audit
        self.kill_switch = kill_switch or KillSwitch(config.stop_files)
        self.limiter = SlidingWindowLimiter(config.requests_per_minute, 60.0, clock)
        self.metrics = ExecutorMetrics(apply_enabled=config.apply_enabled)
        self._push = push or push_executor_metrics
        self._push_tasks: set[asyncio.Task[bool]] = set()
        self._lock = asyncio.Lock()
        self._active = 0
        self._latched_in_memory = False
        self._server: asyncio.Server | None = None
        executor.observe_digest = _with_timeout(
            executor.observe_digest, config.observe_timeout_seconds
        )
        executor.handlers = {
            name: _with_timeout(handler, config.handler_timeout_seconds)
            for name, handler in executor.handlers.items()
        }
        executor.readback_timeout_seconds = config.readback_timeout_seconds
        executor.lease_ttl_seconds = lease_ttl_seconds(config)

    # ----------------------------------------------------------------- state
    def peer_allowed(self, peer: PeerCredentials) -> bool:
        return peer.uid in self.allowed_peer_uids or (peer.gid in self.config.allowed_peer_gids)

    def latched(self) -> bool:
        if self._latched_in_memory:
            return True
        try:
            os.lstat(self.config.unknown_latch_path)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def _latch(self, plan_id: str, reason: str) -> None:
        self._latched_in_memory = True
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.config.unknown_latch_path, flags, 0o600)
            try:
                os.write(fd, (json.dumps({"plan_id": plan_id, "reason": reason}) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass  # the in-memory latch still holds until restart

    # ------------------------------------------------------------- decisions
    def _respond(
        self,
        request_id: str,
        peer: PeerCredentials,
        decision: str,
        reason: str,
        *,
        mode: str | None = None,
        request: SignedExecutorPlan | None = None,
        receipt: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        audit_fields: dict[str, Any] = {
            "request_id": request_id,
            "peer": {"pid": peer.pid, "uid": peer.uid, "gid": peer.gid},
            "decision": decision,
            "reason": reason,
            "mode": mode,
        }
        if request is not None:
            plan = request.plan
            audit_fields["plan"] = {
                "plan_id": str(plan.plan_id),
                "nonce": str(plan.nonce),
                "adapter_id": plan.adapter_id,
                "operation": plan.operation,
                "resource_id": plan.resource_id,
                "approval_id": plan.approval_id,
                "plan_key_id": request.plan_signature.key_id,
                "approval_key_id": request.approval_signature.key_id,
            }
        if receipt is not None:
            audit_fields["receipt"] = {
                "status": receipt.get("status"),
                "external_change_ids": receipt.get("external_change_ids"),
                "error_code": receipt.get("error_code"),
            }
            for item in receipt.get("evidence") or ():
                source = item.get("source") if isinstance(item, dict) else None
                if source == "hardshell.executor.lease":
                    audit_fields["lease"] = item.get("facts")
                elif source == "hardshell.executor.readback":
                    audit_fields["readback"] = item.get("facts")
        try:
            self.audit.append("request.decision", **audit_fields)
        except AuditUnavailable:
            if decision in {ACCEPTED, UNKNOWN}:
                # The effect may have happened; report it truthfully, flag the gap.
                reason = f"{reason};audit_degraded"
            else:
                decision, reason = DENIED, "audit_unavailable"
        self.metrics.observe(decision)
        self.metrics.kill_switch_engaged = self.kill_switch.engaged() is not None
        self.metrics.unknown_latched = self.latched()
        self._schedule_push()
        response: dict[str, Any] = {
            "schema_version": IPC_SCHEMA,
            "request_id": request_id,
            "decision": decision,
            "reason": reason,
            "receipt": receipt,
        }
        if extra:
            response.update(extra)
        return response

    def _schedule_push(self) -> None:
        url = self.config.pushgateway_url
        if not url:
            return
        try:
            task = asyncio.get_running_loop().create_task(self._push(self.metrics.render(), url))
        except RuntimeError:
            return
        self._push_tasks.add(task)
        task.add_done_callback(self._push_tasks.discard)

    async def handle(self, raw: bytes, peer: PeerCredentials) -> dict[str, Any]:
        """Evaluate one request. Never raises; every failure is a decision."""
        request_id = str(uuid4())
        try:
            return await self._handle(request_id, raw, peer)
        except Exception:
            # Unreachable by design; still fail closed and never leak details.
            return self._respond(request_id, peer, DENIED, "internal_error")

    async def _handle(self, request_id: str, raw: bytes, peer: PeerCredentials) -> dict[str, Any]:
        if not self.peer_allowed(peer):
            return self._respond(request_id, peer, DENIED, "peer_not_authorized")
        stop = self.kill_switch.engaged()
        if stop is not None:
            return self._respond(request_id, peer, DENIED, "kill_switch_engaged")
        if len(raw) > self.config.max_request_bytes:
            return self._respond(request_id, peer, DENIED, "request_too_large")
        if not self.limiter.admit():
            return self._respond(request_id, peer, DENIED, "rate_limited")
        try:
            envelope = ExecutorRequest.model_validate_json(raw)
        except (ValidationError, ValueError):
            return self._respond(request_id, peer, DENIED, "malformed_request")
        mode = envelope.mode
        signed = envelope.request
        if mode == "apply" and not self.config.apply_enabled:
            return self._respond(
                request_id, peer, DENIED, "apply_disabled", mode=mode, request=signed
            )

        async with self._lock:
            if mode == "dry_run":
                return await self._dry_run(request_id, peer, signed)
            return await self._apply(request_id, peer, signed)

    async def _dry_run(
        self, request_id: str, peer: PeerCredentials, signed: SignedExecutorPlan
    ) -> dict[str, Any]:
        mode = "dry_run"
        try:
            plan = await self.executor.preflight(signed)
        except ExecutorDenied as exc:
            return self._respond(request_id, peer, DENIED, str(exc), mode=mode, request=signed)
        except (TimeoutError, OSError, httpx.HTTPError):
            return self._respond(
                request_id, peer, DENIED, "evidence_unavailable", mode=mode, request=signed
            )
        if self.executor.replay.is_consumed(plan):
            return self._respond(
                request_id, peer, DENIED, "duplicate plan or nonce", mode=mode, request=signed
            )
        try:
            self.executor.check_resource_free(plan)
        except ExecutorDenied as exc:
            return self._respond(request_id, peer, DENIED, str(exc), mode=mode, request=signed)
        return self._respond(
            request_id,
            peer,
            DRY_RUN_OK,
            "verified; no side effects performed",
            mode=mode,
            request=signed,
            extra={
                "apply_enabled": self.config.apply_enabled,
                "handler_installed": plan.operation in self.executor.handlers,
            },
        )

    async def _apply(
        self, request_id: str, peer: PeerCredentials, signed: SignedExecutorPlan
    ) -> dict[str, Any]:
        mode = "apply"

        def deny(reason: str) -> dict[str, Any]:
            return self._respond(request_id, peer, DENIED, reason, mode=mode, request=signed)

        # Re-check under the lock: the switch may have been engaged while waiting.
        if self.kill_switch.engaged() is not None:
            return deny("kill_switch_engaged")
        if self.latched():
            return deny("unknown_outcome_latched")
        try:
            if self.executor.replay.claims_since(3600) >= self.config.applies_per_hour:
                return deny("apply_rate_limited")
            if self.executor.replay.claims_since(86_400) >= self.config.applies_per_day:
                return deny("apply_rate_limited")
        except ExecutorDenied as exc:
            return deny(str(exc))
        try:
            self.audit.append(
                "apply.intent",
                request_id=request_id,
                plan_id=str(signed.plan.plan_id),
                operation=signed.plan.operation,
                resource_id=signed.plan.resource_id,
            )
        except AuditUnavailable:
            return deny("audit_unavailable")

        if self.executor.replay.is_consumed(signed.plan):
            return deny("duplicate plan or nonce")
        try:
            # A different plan may hold the lease on this resource (#26).
            self.executor.check_resource_free(signed.plan)
        except ExecutorDenied as exc:
            return deny(str(exc))
        try:
            receipt = await self.executor.execute(signed)
        except ExecutorDenied as exc:
            # BoundedExecutor raises ExecutorDenied only before its replay claim.
            return deny(str(exc))
        except Exception as exc:
            # Decide from the ledger, not from the exception type: if this attempt
            # claimed the plan (or the ledger cannot tell), the effect is UNKNOWN.
            if not self.executor.replay.is_consumed(signed.plan):
                if isinstance(exc, (TimeoutError, OSError, httpx.HTTPError)):
                    return deny("evidence_unavailable")
                return deny("internal_error")
            self._latch(str(signed.plan.plan_id), "executor_error")
            return self._respond(
                request_id,
                peer,
                UNKNOWN,
                "executor_error_after_possible_claim",
                mode=mode,
                request=signed,
            )

        receipt_data = receipt.model_dump(mode="json")
        if receipt.status == ExecutionStatus.ACCEPTED:
            return self._respond(
                request_id,
                peer,
                ACCEPTED,
                "provider accepted; independent readback required",
                mode=mode,
                request=signed,
                receipt=receipt_data,
            )
        self._latch(str(signed.plan.plan_id), receipt.error_code or "unknown_outcome")
        return self._respond(
            request_id,
            peer,
            UNKNOWN,
            "outcome unknown; reconcile before any retry",
            mode=mode,
            request=signed,
            receipt=receipt_data,
        )

    # ------------------------------------------------------------- transport
    async def _read_request(self, reader: asyncio.StreamReader) -> bytes:
        limit = self.config.max_request_bytes + 1
        data = bytearray()
        while len(data) < limit:
            chunk = await reader.read(min(4096, limit - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                break
        return bytes(data).split(b"\n", 1)[0] if b"\n" in data else bytes(data)

    async def _discard_rest(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Half-close, then drop (never parse) leftover input so close() does not RST
        the client before it reads the response. Bounded in bytes and time."""
        with contextlib.suppress(OSError, RuntimeError):
            if writer.can_write_eof():
                writer.write_eof()
        budget = self.config.max_request_bytes * 4

        async def drain_input() -> None:
            nonlocal budget
            while budget > 0:
                chunk = await reader.read(min(65_536, budget))
                if not chunk:
                    return
                budget -= len(chunk)

        with contextlib.suppress(TimeoutError, OSError):
            await asyncio.wait_for(drain_input(), timeout=1.0)

    async def _on_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        unknown_peer = PeerCredentials(pid=0, uid=-1, gid=-1)
        try:
            if self._active >= self.config.max_connections:
                response = self._respond(str(uuid4()), unknown_peer, DENIED, "busy")
                writer.write(json.dumps(response).encode() + b"\n")
                await writer.drain()
                return
            self._active += 1
            try:
                try:
                    peer = peer_credentials(writer.get_extra_info("socket"))
                except (OSError, struct.error, AttributeError):
                    response = self._respond(
                        str(uuid4()), unknown_peer, DENIED, "peer_credentials_unavailable"
                    )
                else:
                    if not self.peer_allowed(peer):
                        # Do not read a single byte from an unauthorized peer.
                        response = await self.handle(b"", peer)
                    else:
                        try:
                            raw = await asyncio.wait_for(
                                self._read_request(reader), self.config.read_timeout_seconds
                            )
                        except TimeoutError:
                            response = self._respond(str(uuid4()), peer, DENIED, "read_timeout")
                        else:
                            response = await self.handle(raw, peer)
                writer.write(json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n")
                await writer.drain()
                await self._discard_rest(reader, writer)
            finally:
                self._active -= 1
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    def _socket_gid(self) -> int:
        if not self.config.socket_group:
            return os.getegid()
        import grp

        try:
            return grp.getgrnam(self.config.socket_group).gr_gid
        except KeyError as exc:
            raise ExecutorDenied(
                f"socket_group {self.config.socket_group!r} does not exist"
            ) from exc

    def verify_socket_file(self, path: Path) -> None:
        """Refuse to serve unless the socket path is ours: owner, client group, 0660.

        Runs for both the systemd-provided and the self-created socket, so a chown
        that silently did not happen can never leave the daemon serving.
        """
        want_gid = self._socket_gid()
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise ExecutorDenied(f"socket path {path} is not inspectable") from exc
        problems = []
        if not stat.S_ISSOCK(info.st_mode):
            problems.append("not a socket")
        if info.st_uid != os.geteuid():
            problems.append(f"owner uid {info.st_uid} != {os.geteuid()}")
        if info.st_gid != want_gid:
            problems.append(f"group gid {info.st_gid} != {want_gid}")
        if stat.S_IMODE(info.st_mode) != SOCKET_MODE:
            problems.append(f"mode {stat.S_IMODE(info.st_mode):04o} != {SOCKET_MODE:04o}")
        if problems:
            raise ExecutorDenied(f"socket {path} refused: " + "; ".join(problems))

    async def start(self, listen_fds: Sequence[int] = ()) -> asyncio.Server:
        """Listen on the systemd-provided socket (``listen_fds``) or, for dev, create one.

        Raises ExecutorDenied (CLI exit 78) on any doubt; never serves a socket whose
        owner, group or mode is not the configured one.
        """
        path = self.config.socket_path
        parent = path.parent
        if not parent.is_dir() or parent.is_symlink():
            raise ExecutorDenied("socket directory must already exist")
        if parent.stat().st_mode & 0o002:
            raise ExecutorDenied("socket directory is world-writable")
        if listen_fds:
            server = await self._start_inherited(listen_fds, path)
            origin = "systemd"
        else:
            server = await self._start_self_created(path)
            origin = "self"
        try:
            self.audit.append(
                "daemon.start",
                apply_enabled=self.config.apply_enabled,
                socket=str(path),
                socket_origin=origin,
                stop_files=[str(p) for p in self.config.stop_files],
                allowed_peer_users=list(self.config.allowed_peer_users),
                allowed_peer_uids=sorted(self.allowed_peer_uids),
                allowed_peer_gids=sorted(self.config.allowed_peer_gids),
            )
        except BaseException:
            server.close()
            raise
        self._server = server
        return server

    async def _start_inherited(self, listen_fds: Sequence[int], path: Path) -> asyncio.Server:
        sock = adopt_listen_socket(listen_fds, path)
        try:
            self.verify_socket_file(path)
            return await asyncio.start_unix_server(
                self._on_connection, sock=sock, **_NO_SOCKET_CLEANUP
            )
        except BaseException:
            sock.close()
            raise

    async def _start_self_created(self, path: Path) -> asyncio.Server:
        """Non-systemd/dev path. Under the shipped unit chown is denied by seccomp."""
        want_gid = self._socket_gid()
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(info.st_mode):
                raise ExecutorDenied("refusing to replace a non-socket at the socket path")
            path.unlink()
        old_umask = os.umask(0o117)
        try:
            server = await asyncio.start_unix_server(self._on_connection, path=str(path))
        finally:
            os.umask(old_umask)
        try:
            try:
                if want_gid != os.lstat(path).st_gid:
                    os.chown(path, -1, want_gid)
                os.chmod(path, SOCKET_MODE)
            except OSError as exc:
                raise ExecutorDenied(f"cannot set socket ownership: {exc.strerror}") from exc
            self.verify_socket_file(path)
        except BaseException:
            server.close()
            with contextlib.suppress(OSError):
                path.unlink()
            raise
        return server

    async def serve_forever(self, listen_fds: Sequence[int] = ()) -> None:
        server = await self.start(listen_fds)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, stop.set)
        async with server:
            await stop.wait()
            server.close()
            # Let an in-flight apply finish (bounded by handler timeout) before exit;
            # an interrupted one stays CLAIMED in the ledger and reconciles as UNKNOWN.
            async with self._lock:
                with contextlib.suppress(AuditUnavailable):
                    self.audit.append("daemon.stop")


# --------------------------------------------------------------- bootstrapping
def read_trusted_file(
    path: Path, *, trusted_uids: Iterable[int] = (0,), max_bytes: int = 1_048_576
) -> bytes:
    """Read a root-provisioned file: regular, no symlink, trusted owner, not g/o-writable."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ExecutorDenied(f"trusted file unavailable: {path}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutorDenied(f"trusted file is not a regular file: {path}")
        if info.st_uid not in set(trusted_uids):
            raise ExecutorDenied(f"trusted file has an untrusted owner: {path}")
        if info.st_mode & 0o022:
            raise ExecutorDenied(f"trusted file is group/other writable: {path}")
        if info.st_size > max_bytes:
            raise ExecutorDenied(f"trusted file too large: {path}")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(max_bytes + 1)
    finally:
        os.close(fd)


def read_credential(name: str, credentials_dir: Path | None) -> str | None:
    """Read a systemd LoadCredential= secret; never from the environment or argv."""
    if credentials_dir is None:
        return None
    path = credentials_dir / name
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ExecutorDenied(f"credential unreadable: {name}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o007:
            raise ExecutorDenied(f"credential must be a private regular file: {name}")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            value = handle.read(8192).decode("utf-8").strip()
    finally:
        os.close(fd)
    return value or None


def load_config(path: Path, *, trusted_uids: Iterable[int] = (0,)) -> ExecutorDaemonConfig:
    return ExecutorDaemonConfig.model_validate_json(
        read_trusted_file(path, trusted_uids=trusted_uids)
    )


def build_daemon(
    config: ExecutorDaemonConfig,
    *,
    credentials_dir: Path | None,
    trusted_uids: Iterable[int] = (0,),
) -> ExecutorDaemon:
    """Wire policy, ledger, Coolify observer and (only if enabled) write handlers."""
    from hardshell.adapters.base import ResourceKind, ResourceRef
    from hardshell.adapters.coolify import CoolifyAdapter
    from hardshell.executor.contract import ExecutorLocalPolicy, evidence_digest
    from hardshell.executor.coolify import CoolifyReadback, CoolifyWriteHandler
    from hardshell.executor.replay import PersistentReplayStore
    from hardshell.executor.verify import ExecutorVerifier

    trusted = tuple(trusted_uids)
    policy_bytes = read_trusted_file(config.policy_path, trusted_uids=trusted)
    if config.policy_sha256 and hashlib.sha256(policy_bytes).hexdigest() != config.policy_sha256:
        raise ExecutorDenied("policy file does not match the pinned digest")
    policy = ExecutorLocalPolicy.model_validate_json(policy_bytes)
    replay = PersistentReplayStore(config.ledger_path)

    read_token = read_credential("coolify-read-token", credentials_dir)
    readback = None
    if config.coolify_base_url and read_token:
        readback = CoolifyReadback(
            config.coolify_base_url,
            read_token,
            poll_interval_seconds=config.readback_poll_seconds,
        )
        observer_adapter = CoolifyAdapter(config.coolify_base_url, read_token)

        async def observe(plan: AuthorizedPlan) -> str:
            resource = ResourceRef(
                provider="coolify",
                kind=ResourceKind(plan.resource_kind),
                external_id=plan.resource_id,
                environment=plan.environment,
                attributes={"coolify_resource_type": "application"},
            )
            records = await observer_adapter.observe(resource)
            if len(records) != 1:
                raise ExecutorDenied("ambiguous provider evidence")
            return evidence_digest(records[0].facts)

    else:

        async def observe(plan: AuthorizedPlan) -> str:
            raise ExecutorDenied("no provider evidence source configured")

    handlers: dict[str, Any] = {}
    if config.apply_enabled:
        write_token = read_credential("coolify-write-token", credentials_dir)
        if not (config.coolify_base_url and write_token):
            raise ExecutorDenied("apply_enabled requires coolify_base_url and a write credential")
        handler = CoolifyWriteHandler(
            config.coolify_base_url,
            write_token,
            allow_private_http=config.coolify_allow_private_http,
        )
        handlers = {"coolify.deploy": handler, "coolify.restart": handler}

    executor = BoundedExecutor(ExecutorVerifier(policy), replay, observe, handlers, readback)
    return ExecutorDaemon(config, executor, audit=AuditLog(config.audit_log_path))


def submit(socket_path: Path, payload: bytes, *, timeout: float = 60.0) -> dict[str, Any]:
    """Send one request and read one JSON response line."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(socket_path))
        client.sendall(payload.rstrip(b"\n") + b"\n")
        client.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = client.recv(65_536)
            if not chunk:
                break
            chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))
