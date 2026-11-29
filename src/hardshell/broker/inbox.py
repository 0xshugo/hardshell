"""HCAP broker: drain a local inbox of signed plans into the executor socket.

The broker is the only identity allowed on the executor socket
(``hardshell-broker``; see docs/hcap-executor-daemon.md). It holds no keys and
cannot sign: plan bundles are signed off-host (plan key: planner, approval key:
Solo Guardian approval authority) and delivered into the inbox. The broker only

1. claims each inbox entry by renaming it into a private ``work/`` directory, so
   the delivery agent cannot swap it afterwards and no entry is processed twice;
2. checks the file itself: regular file, not a symlink, one link, an allowed
   system-account owner, size cap (anything odd goes to ``quarantine/``);
3. pre-checks the content shape: JSON, a ``SignedExecutorPlan`` with both
   signatures present, well-formed and from distinct keys, not expired
   (failures go to ``rejected/``). The executor verifies everything again;
4. forwards it in the mode set by the root-owned broker config (never by the
   file) and records the executor's answer in a hash-chained, append-only log.
   Every answer is final: deny and UNKNOWN are recorded and the file goes to
   ``done/``. Nothing that reached the executor is ever re-sent;
5. defers a file only when the executor socket refused the connection, i.e.
   when no byte was sent.

Kill switch: any configured stop file halts processing before the next claim.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import socket
import stat
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from hardshell.executor.contract import SignedExecutorPlan
from hardshell.executor.daemon import (
    DECISIONS,
    IPC_SCHEMA,
    UNKNOWN,
    AuditLog,
    AuditUnavailable,
    KillSwitch,
    read_trusted_file,
)
from hardshell.executor.verify import ExecutorDenied

CONFIG_SCHEMA = "hardshell.broker/v1"
DEFAULT_CONFIG_PATH = Path("/etc/hardshell-broker/broker.json")
DEFAULT_SPOOL = Path("/var/spool/hardshell-broker")
DEFAULT_LOG = Path("/var/log/hardshell-broker/broker.jsonl")
DEFAULT_EXECUTOR_SOCKET = Path("/run/hardshell-executor/executor.sock")
DEFAULT_STOP_FILES = (
    Path("/etc/aoifuture/hardshell-ops.STOP"),
    Path("/etc/hardshell-broker/STOP"),
)
# Dedicated delivery identity (created by the operator once the delivery channel is
# decided). Until it exists, nothing in the inbox is accepted: fail closed.
DEFAULT_DROP_USER = "hardshell-drop"
DROP_GROUP = "hardshell-broker-drop"
BROKER_USER = "hardshell-broker"
# Highest uid accepted as an inbox file owner. sysusers allocates system accounts
# below 1000; login accounts (shugo and any other human) start at 1000 and are
# never accepted, even if listed.
SYSTEM_UID_MAX = 999
# The executor's default max_request_bytes; the envelope must fit into it.
EXECUTOR_MAX_REQUEST = 16_384

QUARANTINED = "quarantined"
REJECTED = "rejected"
DEFERRED = "deferred"
OUTCOMES = (*DECISIONS, REJECTED, QUARANTINED, DEFERRED)

SUBDIRS = ("inbox", "work", "deferred", "done", "rejected", "quarantine")
PRIVATE_SUBDIRS = ("work", "deferred", "done", "rejected", "quarantine")
_TARGET_DIR = {QUARANTINED: "quarantine", REJECTED: "rejected", DEFERRED: "deferred"}

_INBOX_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,122}\.json$")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
_MAX_RESPONSE = 65_536


class BrokerRefused(RuntimeError):  # noqa: N818 - mirrors ExecutorDenied naming
    """The broker will not run with this configuration or spool layout (exit 78)."""


class BrokerConfig(BaseModel):
    """Root-owned broker configuration. Every default is the safe one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["hardshell.broker/v1"] = CONFIG_SCHEMA
    spool_dir: Path = DEFAULT_SPOOL
    log_path: Path = DEFAULT_LOG
    executor_socket: Path = DEFAULT_EXECUTOR_SOCKET
    stop_files: tuple[Path, ...] = DEFAULT_STOP_FILES
    # The executor still refuses apply unless its own apply_enabled is set.
    mode: Literal["dry_run", "apply"] = "dry_run"
    allowed_owner_users: tuple[str, ...] = (DEFAULT_DROP_USER,)
    allowed_owner_uids: frozenset[int] = frozenset()
    owner_uid_max: int = Field(default=SYSTEM_UID_MAX, ge=1, le=2**31 - 1)
    max_file_bytes: int = Field(default=12_288, ge=512, le=EXECUTOR_MAX_REQUEST)
    max_files_per_run: int = Field(default=10, ge=1, le=100)
    # The executor admits 12 requests/min; stay under it instead of burning denials.
    min_forward_interval_seconds: float = Field(default=5.0, ge=0, le=60)
    executor_timeout_seconds: float = Field(default=45.0, gt=0, le=120)
    pushgateway_url: str | None = None

    @field_validator("stop_files")
    @classmethod
    def require_stop_files(cls, value: tuple[Path, ...]) -> tuple[Path, ...]:
        if not value:
            raise ValueError("at least one kill-switch stop file is required")
        if any(not path.is_absolute() for path in value):
            raise ValueError("stop files must be absolute paths")
        return value

    @field_validator("allowed_owner_users")
    @classmethod
    def valid_user_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
        for name in value:
            if not name or len(name) > 32 or set(name) - allowed or name[0] == "-":
                raise ValueError(f"invalid owner user name: {name!r}")
            if name == "root":
                raise ValueError("root may not own inbox files")
        return value

    @field_validator("allowed_owner_uids")
    @classmethod
    def no_root_uid(cls, value: frozenset[int]) -> frozenset[int]:
        if any(item <= 0 for item in value):
            raise ValueError("owner uids must be positive (root is never accepted)")
        return value

    @field_validator("pushgateway_url")
    @classmethod
    def loopback_pushgateway(cls, value: str | None) -> str | None:
        # The unit only allows IP egress to 127.0.0.1; say so at config time.
        if value is None:
            return None
        parsed = urlparse(value.strip())
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username:
            raise ValueError("pushgateway_url must be http://127.0.0.1:<port>")
        return value.strip().rstrip("/")

    def dir(self, name: str) -> Path:
        return self.spool_dir / name

    @property
    def counters_path(self) -> Path:
        return self.spool_dir / "counters.json"


def load_broker_config(
    path: Path = DEFAULT_CONFIG_PATH, *, trusted_uids: Iterable[int] = (0,)
) -> BrokerConfig:
    """Read the config like the executor reads its trust roots (root-owned, no symlink)."""
    try:
        raw = read_trusted_file(path, trusted_uids=trusted_uids, max_bytes=65_536)
    except ExecutorDenied as exc:
        raise BrokerRefused(str(exc)) from exc
    try:
        return BrokerConfig.model_validate_json(raw)
    except ValidationError as exc:
        raise BrokerRefused(f"invalid broker config: {exc.error_count()} error(s)") from exc


def _uid_by_name(name: str) -> int:
    import pwd

    return pwd.getpwnam(name).pw_uid


def resolve_owner_uids(
    config: BrokerConfig, lookup: Callable[[str], int] | None = None
) -> frozenset[int]:
    """Allowed inbox owners. Unknown names, root and login uids add nothing."""
    lookup = lookup or _uid_by_name
    uids = {uid for uid in config.allowed_owner_uids if 0 < uid <= config.owner_uid_max}
    for name in config.allowed_owner_users:
        try:
            uid = lookup(name)
        except (KeyError, OSError):
            continue
        if 0 < uid <= config.owner_uid_max:
            uids.add(uid)
    return frozenset(uids)


def check_spool_layout(config: BrokerConfig, *, euid: int | None = None) -> None:
    """Refuse to run on a spool that is not ours or is too open."""
    euid = os.geteuid() if euid is None else euid
    for name in ("", *SUBDIRS):
        path = config.spool_dir / name if name else config.spool_dir
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise BrokerRefused(f"spool directory unavailable: {path}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise BrokerRefused(f"spool path is not a directory (or is a symlink): {path}")
        if info.st_uid != euid:
            raise BrokerRefused(f"spool directory is not owned by the broker: {path}")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o007:
            raise BrokerRefused(f"spool directory is accessible by others: {path}")
        if name in PRIVATE_SUBDIRS and mode & 0o077:
            raise BrokerRefused(f"spool directory must be private (0700): {path}")


# ----------------------------------------------------------- executor client
class ExecutorUnreachableError(OSError):
    """connect() failed: nothing was sent, so the file may be retried later."""


class ResponseLostError(OSError):
    """Something was sent but no usable answer came back: outcome is UNKNOWN."""


def executor_connect(path: Path, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(path))
    except OSError as exc:
        sock.close()
        raise ExecutorUnreachableError(type(exc).__name__) from exc
    return sock


def executor_exchange(sock: socket.socket, payload: bytes) -> dict[str, Any]:
    """One request line, one response line (the executor IPC framing)."""
    try:
        sock.sendall(payload.rstrip(b"\n") + b"\n")
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        size = 0
        while size <= _MAX_RESPONSE:
            chunk = sock.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError as exc:
        raise ResponseLostError(type(exc).__name__) from exc
    finally:
        sock.close()
    raw = b"".join(chunks)
    if not raw or size > _MAX_RESPONSE:
        raise ResponseLostError("empty or oversized response")
    try:
        data = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResponseLostError("response is not JSON") from exc
    if not isinstance(data, dict):
        raise ResponseLostError("response is not an object")
    return data


# ------------------------------------------------------------------ metrics
def render_metrics(
    counters: dict[str, int], *, kill_switch: bool, pending: int, ok: bool, ts: float
) -> str:
    lines = [
        "# HELP hardshell_broker_files_total Inbox files by outcome (cumulative)",
        "# TYPE hardshell_broker_files_total counter",
    ]
    for outcome in OUTCOMES:
        lines.append(
            f'hardshell_broker_files_total{{outcome="{outcome}"}} {counters.get(outcome, 0)}'
        )
    lines += [
        "# HELP hardshell_broker_kill_switch_engaged 1 if a stop file halted the last run",
        "# TYPE hardshell_broker_kill_switch_engaged gauge",
        f"hardshell_broker_kill_switch_engaged {int(kill_switch)}",
        "# HELP hardshell_broker_inbox_pending Files left in the inbox after the last run",
        "# TYPE hardshell_broker_inbox_pending gauge",
        f"hardshell_broker_inbox_pending {pending}",
        "# HELP hardshell_broker_last_run_ok 1 if the last run finished without a fault",
        "# TYPE hardshell_broker_last_run_ok gauge",
        f"hardshell_broker_last_run_ok {int(ok)}",
        "# HELP hardshell_broker_last_run_timestamp Unix time of the last run",
        "# TYPE hardshell_broker_last_run_timestamp gauge",
        f"hardshell_broker_last_run_timestamp {ts:.0f}",
    ]
    return "\n".join(lines) + "\n"


def push_broker_metrics(text: str, pushgateway_url: str, *, timeout: float = 2.0) -> bool:
    """Best-effort Pushgateway delivery. Observability only, never a gate."""
    endpoint = f"{pushgateway_url.rstrip('/')}/metrics/job/hardshell_broker"
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.put(
                endpoint,
                content=text.encode("utf-8"),
                headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
            )
            return 200 <= response.status_code < 300
    except Exception:
        return False


# ------------------------------------------------------------------- broker
@dataclass
class Verdict:
    outcome: str
    reason: str
    data: bytes | None = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunSummary:
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(OUTCOMES, 0))
    halted_by: str | None = None
    unreachable: bool = False
    log_failed: bool = False
    pending: int = 0
    unclaimable: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        if self.log_failed:
            return 7
        if self.unreachable:
            return 3
        return 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "counts": dict(self.counts),
            "halted_by": self.halted_by,
            "executor_unreachable": self.unreachable,
            "log_failed": self.log_failed,
            "inbox_pending": self.pending,
            "unclaimable": len(self.unclaimable),
            "exit_code": self.exit_code,
        }


class _LogFailedError(Exception):
    pass


class InboxBroker:
    def __init__(
        self,
        config: BrokerConfig,
        *,
        log: AuditLog | None = None,
        owner_uids: frozenset[int] | None = None,
        clock: Callable[[], datetime] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        push: Callable[[str, str], bool] = push_broker_metrics,
    ) -> None:
        check_spool_layout(config)
        self.config = config
        self.clock = clock or (lambda: datetime.now(UTC))
        try:
            self.log = log or AuditLog(config.log_path, clock=self.clock)
        except AuditUnavailable as exc:
            raise BrokerRefused(f"broker log unavailable: {exc}") from exc
        self.owner_uids = resolve_owner_uids(config) if owner_uids is None else owner_uids
        self.kill_switch = KillSwitch(config.stop_files)
        self.sleep = sleep
        self.push = push
        self._last_forward: float | None = None

    # -- helpers
    def _record(self, event: str, **fields: Any) -> None:
        try:
            self.log.append(event, **fields)
        except AuditUnavailable as exc:
            raise _LogFailedError(event) from exc

    def _stored_name(self, original: str) -> str:
        safe = _UNSAFE.sub("_", original)[:80] or "unnamed"
        stamp = self.clock().astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
        return f"{stamp}_{uuid4().hex[:8]}_{safe}"

    def _entries(self, directory: str) -> list[str]:
        try:
            names = os.listdir(self.config.dir(directory))
        except OSError:
            return []
        return sorted(n for n in names if not n.startswith(".") and not n.endswith(".result.json"))

    def pending(self) -> int:
        return len(self._entries("inbox"))

    def _settle(self, stored: str, verdict: Verdict, response: dict[str, Any] | None) -> str:
        """Move the work file to its final directory and write a reason sidecar."""
        target_dir = _TARGET_DIR.get(verdict.outcome, "done")
        target = self.config.dir(target_dir) / stored
        os.rename(self.config.dir("work") / stored, target)
        if verdict.outcome != DEFERRED:
            sidecar = {
                "outcome": verdict.outcome,
                "reason": verdict.reason,
                "at": self.clock().isoformat(),
                **verdict.meta,
            }
            if response is not None:
                sidecar["executor_response"] = response
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            with contextlib.suppress(OSError):
                fd = os.open(target.with_name(stored + ".result.json"), flags, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(sidecar, handle, indent=2, sort_keys=True, default=str)
                    handle.write("\n")
        return target_dir

    # -- inspection
    def inspect(self, path: Path, original: str) -> Verdict:
        """File-level checks, then content shape. Never follows a symlink."""
        try:
            info = os.lstat(path)
        except OSError:
            return Verdict(QUARANTINED, "vanished")
        meta: dict[str, Any] = {"owner_uid": info.st_uid, "size": info.st_size}
        if stat.S_ISLNK(info.st_mode):
            return Verdict(QUARANTINED, "symlink", meta=meta)
        if not stat.S_ISREG(info.st_mode):
            return Verdict(QUARANTINED, "not_a_regular_file", meta=meta)
        if not _INBOX_NAME.fullmatch(original):
            return Verdict(QUARANTINED, "bad_name", meta=meta)
        if info.st_nlink != 1:
            return Verdict(QUARANTINED, "hard_linked", meta=meta)
        if info.st_uid not in self.owner_uids:
            return Verdict(QUARANTINED, "owner_not_allowed", meta=meta)
        if info.st_size > self.config.max_file_bytes:
            return Verdict(REJECTED, "too_large", meta=meta)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(path, flags)
        except OSError:
            return Verdict(QUARANTINED, "unreadable", meta=meta)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                return Verdict(QUARANTINED, "replaced_during_check", meta=meta)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read(self.config.max_file_bytes + 1)
        finally:
            os.close(fd)
        if len(data) > self.config.max_file_bytes:
            return Verdict(REJECTED, "too_large", meta=meta)
        meta["sha256"] = hashlib.sha256(data).hexdigest()
        return self._check_content(data, meta)

    def _check_content(self, data: bytes, meta: dict[str, Any]) -> Verdict:
        def no_constants(token: str) -> Any:
            raise ValueError(f"non-standard JSON constant {token}")

        try:
            obj = json.loads(data.decode("utf-8"), parse_constant=no_constants)
        except (UnicodeDecodeError, ValueError):
            return Verdict(REJECTED, "invalid_json", meta=meta)
        if not isinstance(obj, dict):
            return Verdict(REJECTED, "schema_invalid", meta=meta)
        if not obj.get("plan_signature") or not obj.get("approval_signature"):
            return Verdict(REJECTED, "unsigned", meta=meta)
        try:
            signed = SignedExecutorPlan.model_validate(obj)
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first.get("loc", ()))[:120]
            return Verdict(REJECTED, f"schema_invalid:{where}", meta=meta)
        plan = signed.plan
        meta.update(
            plan_id=str(plan.plan_id),
            nonce=str(plan.nonce),
            approval_id=plan.approval_id,
            operation=plan.operation,
            resource_id=plan.resource_id,
            plan_key_id=signed.plan_signature.key_id,
            approval_key_id=signed.approval_signature.key_id,
        )
        try:
            signed.plan_signature.raw()
            signed.approval_signature.raw()
        except ValueError:
            return Verdict(REJECTED, "signature_malformed", meta=meta)
        if signed.plan_signature.key_id == signed.approval_signature.key_id:
            return Verdict(REJECTED, "signatures_not_independent", meta=meta)
        if plan.expires_at <= self.clock():
            return Verdict(REJECTED, "expired", meta=meta)
        envelope = {"schema_version": IPC_SCHEMA, "mode": self.config.mode, "request": obj}
        payload = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode()
        if len(payload) + 1 > EXECUTOR_MAX_REQUEST:
            return Verdict(REJECTED, "too_large", meta=meta)
        return Verdict("forward", "ok", data=payload, meta=meta)

    # -- forwarding
    def _throttle(self) -> None:
        interval = self.config.min_forward_interval_seconds
        if self._last_forward is not None and interval > 0:
            wait = self._last_forward + interval - time.monotonic()
            if wait > 0:
                self.sleep(wait)

    def _forward(self, stored: str, verdict: Verdict) -> tuple[Verdict, dict[str, Any] | None]:
        assert verdict.data is not None
        meta = verdict.meta
        self._throttle()
        # Intent before any byte leaves: if this record cannot be written, nothing is sent.
        self._record("broker.forward", file=stored, mode=self.config.mode, **meta)
        try:
            sock = executor_connect(
                self.config.executor_socket, self.config.executor_timeout_seconds
            )
        except ExecutorUnreachableError as exc:
            return Verdict(DEFERRED, f"executor_unreachable:{exc}", meta=meta), None
        self._last_forward = time.monotonic()
        try:
            response = executor_exchange(sock, verdict.data)
        except ResponseLostError:
            return Verdict(UNKNOWN, "executor_response_lost", meta=meta), None
        decision = response.get("decision")
        reason = response.get("reason")
        kept = {
            "decision": decision if isinstance(decision, str) else None,
            "reason": reason[:200] if isinstance(reason, str) else None,
            "request_id": response.get("request_id")
            if isinstance(response.get("request_id"), str)
            else None,
        }
        if decision not in DECISIONS:
            return Verdict(UNKNOWN, "executor_response_invalid", meta=meta), kept
        return Verdict(decision, kept["reason"] or "", meta=meta), kept

    # -- one entry
    def _claim(self, source_dir: str, name: str, summary: RunSummary) -> str | None:
        stored = name if source_dir == "deferred" else self._stored_name(name)
        try:
            os.rename(self.config.dir(source_dir) / name, self.config.dir("work") / stored)
        except FileNotFoundError:
            return None  # taken back by the deliverer before we got it
        except OSError as exc:
            # e.g. a directory created by the deliverer: we cannot move it (EACCES on
            # its ".."). Leave it, say so once per run, and keep it out of this run.
            summary.unclaimable.append(name)
            self._record(
                "broker.unclaimable",
                name=_UNSAFE.sub("_", name)[:80],
                source=source_dir,
                reason=type(exc).__name__,
            )
            return None
        return stored

    def process(self, source_dir: str, name: str, summary: RunSummary) -> str | None:
        stored = self._claim(source_dir, name, summary)
        if stored is None:
            return None
        original = stored.split("_", 2)[2] if source_dir == "deferred" else name
        verdict = self.inspect(self.config.dir("work") / stored, original)
        response = None
        if verdict.outcome == "forward":
            verdict, response = self._forward(stored, verdict)
        self._settle(stored, verdict, response)
        summary.counts[verdict.outcome] = summary.counts.get(verdict.outcome, 0) + 1
        self._record(
            f"broker.{verdict.outcome}" if verdict.outcome in _TARGET_DIR else "broker.result",
            file=stored,
            source=source_dir,
            outcome=verdict.outcome,
            reason=verdict.reason,
            response=response,
            **{k: v for k, v in verdict.meta.items() if k != "size"},
        )
        return verdict.outcome

    # -- run
    def _recover_orphans(self, summary: RunSummary) -> None:
        """A file left in work/ may or may not have been sent: never re-send it."""
        for stored in self._entries("work"):
            verdict = Verdict(QUARANTINED, "interrupted_processing")
            self._settle(stored, verdict, None)
            summary.counts[QUARANTINED] += 1
            self._record("broker.quarantined", file=stored, reason=verdict.reason)

    def run_once(self) -> RunSummary:
        summary = RunSummary()
        try:
            self._run(summary)
        except _LogFailedError:
            summary.log_failed = True
        summary.pending = self.pending()
        self._persist_and_push(summary)
        return summary

    def _run(self, summary: RunSummary) -> None:
        stop = self.kill_switch.engaged()
        if stop is not None:
            summary.halted_by = stop
            self._record("broker.halted", stop_file=stop)
            return
        self._recover_orphans(summary)
        claimed = 0
        deferred_queue = self._entries("deferred")
        while claimed < self.config.max_files_per_run:
            stop = self.kill_switch.engaged()
            if stop is not None:
                summary.halted_by = stop
                self._record("broker.halted", stop_file=stop)
                return
            if deferred_queue:
                source, name = "deferred", deferred_queue.pop(0)
            else:
                skip = set(summary.unclaimable)
                inbox = [n for n in self._entries("inbox") if n not in skip]
                if not inbox:
                    return
                source, name = "inbox", inbox[0]
            outcome = self.process(source, name, summary)
            if outcome is None:
                continue
            claimed += 1
            if outcome == DEFERRED:
                summary.unreachable = True
                return

    def _persist_and_push(self, summary: RunSummary) -> None:
        counters = load_counters(self.config)
        for outcome, count in summary.counts.items():
            counters[outcome] = counters.get(outcome, 0) + count
        with contextlib.suppress(OSError):
            tmp = self.config.counters_path.with_name(".counters.json.tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(tmp, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(counters, handle, sort_keys=True)
            os.replace(tmp, self.config.counters_path)
        if self.config.pushgateway_url:
            text = render_metrics(
                counters,
                kill_switch=summary.halted_by is not None,
                pending=summary.pending,
                ok=summary.exit_code == 0,
                ts=time.time(),
            )
            with contextlib.suppress(Exception):
                self.push(text, self.config.pushgateway_url)


def load_counters(config: BrokerConfig) -> dict[str, int]:
    try:
        with open(config.counters_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return dict.fromkeys(OUTCOMES, 0)
    if not isinstance(data, dict):
        return dict.fromkeys(OUTCOMES, 0)
    return {k: v for k, v in data.items() if k in OUTCOMES and isinstance(v, int) and v >= 0}


def watch(
    broker: InboxBroker,
    *,
    interval: float,
    sleep: Callable[[float], None] = time.sleep,
    iterations: int | None = None,
    on_run: Callable[[RunSummary], None] | None = None,
) -> RunSummary | None:
    """Foreground polling loop (dev / non-systemd). The .path unit is preferred."""
    last = None
    count = 0
    while iterations is None or count < iterations:
        last = broker.run_once()
        if on_run is not None:
            on_run(last)
        if last.log_failed:
            return last
        count += 1
        if iterations is None or count < iterations:
            sleep(interval)
    return last


def broker_status(config: BrokerConfig) -> dict[str, Any]:
    """Read-only snapshot: queue sizes, kill switch, counters and the last log record."""

    def count(name: str) -> int | None:
        try:
            entries = os.listdir(config.dir(name))
        except OSError:
            return None
        return sum(1 for n in entries if not n.startswith(".") and not n.endswith(".result.json"))

    def hidden(name: str) -> int | None:
        try:
            return sum(1 for n in os.listdir(config.dir(name)) if n.startswith("."))
        except OSError:
            return None

    last = None
    with contextlib.suppress(OSError, ValueError, IndexError):
        with open(config.log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - 16_384))
            lines = [ln for ln in handle.read().splitlines() if ln.strip()]
        record = json.loads(lines[-1])
        last = {k: record.get(k) for k in ("at", "event", "file", "outcome", "reason")}
    return {
        "schema_version": "hardshell.broker-status/v1",
        "mode": config.mode,
        "executor_socket": str(config.executor_socket),
        "kill_switch": KillSwitch(config.stop_files).engaged(),
        "queues": {name: count(name) for name in SUBDIRS},
        "inbox_in_progress": hidden("inbox"),
        "counters": load_counters(config),
        "last_log_record": last,
    }
