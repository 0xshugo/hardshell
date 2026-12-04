"""Root runner for the ops request queue (``hardshell-opsd``).

A oneshot, triggered by ``hardshell-opsd.path`` (and a backstop timer), that drains
``<spool>/requests`` and runs the matching fixed command for each request. It reuses
the HCAP broker's inbox discipline:

1. each file is claimed by renaming it into the private ``work/`` directory, so the
   requester cannot swap it afterwards and nothing is processed twice;
2. the file itself is checked: regular, not a symlink, one link, owned by an
   allow-listed account (never root), size cap. Anything odd goes to ``quarantine/``;
3. the content is parsed once (JSON, strict allowlist, see ``verbs``); what the file
   says after that read is irrelevant, the parsed copy is what runs;
4. intent is written to a hash-chained, append-only audit log *before* anything is
   executed; if the log cannot be written nothing is executed;
5. a persistent sliding-window rate limit and the Stop Switch files bound the damage
   of a compromised requester; one request runs at a time;
6. the outcome goes to ``results/<id>.json`` (group-readable by the requesters) and
   to the log. A request is never re-run: an interrupted one is quarantined.

The runner never takes a command, a path or a verb from a file or from its config.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from hardshell.executor.daemon import (
    AuditLog,
    AuditUnavailable,
    KillSwitch,
    read_trusted_file,
)
from hardshell.executor.verify import ExecutorDenied
from hardshell.opsq.verbs import (
    DEFAULT_MONITORING_SCRIPT,
    DEFAULT_SYSTEMCTL,
    DEFAULT_WRAPPER,
    MAX_REQUEST_BYTES,
    VERBS,
    CommandPaths,
    Request,
    RequestInvalid,
    build_argv,
    parse_request,
    request_id_from_name,
)

CONFIG_SCHEMA = "hardshell.opsd/v1"
RESULT_SCHEMA = "hardshell.ops-result/v1"
DEFAULT_CONFIG_PATH = Path("/etc/hardshell-opsd/opsd.json")
DEFAULT_SPOOL = Path("/var/spool/hardshell-ops")
DEFAULT_STATE = Path("/var/lib/hardshell-opsd")
DEFAULT_LOG = Path("/var/log/hardshell-opsd/opsd.jsonl")
DEFAULT_STOP_FILES = (
    Path("/etc/aoifuture/hardshell-ops.STOP"),
    Path("/etc/hardshell-opsd/STOP"),
)
REQUESTER_USER = "orca-control"
REQUESTER_GROUP = "hardshell-ops-req"
RATE_WINDOW_SECONDS = 3600.0

OK = "ok"
FAILED = "failed"
TIMEOUT = "timeout"
REJECTED = "rejected"
RATE_LIMITED = "rate_limited"
QUARANTINED = "quarantined"
UNKNOWN = "unknown"
OUTCOMES = (OK, FAILED, TIMEOUT, REJECTED, RATE_LIMITED, QUARANTINED, UNKNOWN)
# Metric label for requests whose verb never validated (keeps label cardinality fixed).
INVALID_VERB = "invalid"
METRIC_VERBS = (*VERBS, INVALID_VERB)

SUBDIRS = ("requests", "results", "work", "done", "rejected", "quarantine")
PRIVATE_SUBDIRS = ("work", "done", "rejected", "quarantine")
_TARGET_DIR = {
    OK: "done",
    FAILED: "done",
    TIMEOUT: "done",
    UNKNOWN: "quarantine",
    REJECTED: "rejected",
    RATE_LIMITED: "rejected",
    QUARANTINED: "quarantine",
}

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
_OUTPUT_TAIL_CHARS = 2000
_PIPE_KEEP_BYTES = 8192
_SECRET_KV = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|"
    r"cookie|credential)[A-Za-z0-9_.-]*)\s*[=:]\s*\S+"
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_KNOWN_TOKENS = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_URL_CREDENTIALS = re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@")


class OpsdRefused(RuntimeError):  # noqa: N818 - mirrors BrokerRefused naming
    """The runner will not run with this configuration or spool layout (exit 78)."""


class OpsdConfig(BaseModel):
    """Root-owned runner configuration. Every default is the safe one.

    It chooses *where* things are, never *what* may run: the verb table is code.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["hardshell.opsd/v1"] = CONFIG_SCHEMA
    spool_dir: Path = DEFAULT_SPOOL
    state_dir: Path = DEFAULT_STATE
    log_path: Path = DEFAULT_LOG
    stop_files: tuple[Path, ...] = DEFAULT_STOP_FILES
    allowed_owner_users: tuple[str, ...] = (REQUESTER_USER,)
    allowed_owner_uids: frozenset[int] = frozenset()
    # Accounts besides root that may own apply-monitoring.sh (the production tree owner).
    script_owner_users: tuple[str, ...] = ("shugo",)
    max_file_bytes: int = Field(default=MAX_REQUEST_BYTES, ge=512, le=MAX_REQUEST_BYTES)
    max_files_per_run: int = Field(default=10, ge=1, le=50)
    # A request older than this is refused instead of run (stale intent, e.g. after STOP).
    max_request_age_seconds: int = Field(default=3600, ge=60, le=86_400)
    rate_limit_per_hour: int = Field(default=10, ge=1, le=60)
    wrapper_path: str = DEFAULT_WRAPPER
    systemctl_path: str = DEFAULT_SYSTEMCTL
    monitoring_script: str = DEFAULT_MONITORING_SCRIPT
    pushgateway_url: str | None = None

    @field_validator("stop_files")
    @classmethod
    def require_stop_files(cls, value: tuple[Path, ...]) -> tuple[Path, ...]:
        if not value:
            raise ValueError("at least one stop file is required")
        if any(not path.is_absolute() for path in value):
            raise ValueError("stop files must be absolute paths")
        return value

    @field_validator("allowed_owner_users", "script_owner_users")
    @classmethod
    def valid_user_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
        for name in value:
            if not name or len(name) > 32 or set(name) - allowed or name[0] == "-":
                raise ValueError(f"invalid user name: {name!r}")
            if name == "root":
                raise ValueError("root may not own requests or scripts through this list")
        return value

    @field_validator("allowed_owner_uids")
    @classmethod
    def no_root_uid(cls, value: frozenset[int]) -> frozenset[int]:
        if any(item <= 0 for item in value):
            raise ValueError("owner uids must be positive (root is never accepted)")
        return value

    @field_validator("wrapper_path", "systemctl_path", "monitoring_script")
    @classmethod
    def absolute_path(cls, value: str) -> str:
        if not value.startswith("/") or any(ch in value for ch in " \t\n\0"):
            raise ValueError("executable paths must be absolute and free of whitespace")
        return value

    @field_validator("pushgateway_url")
    @classmethod
    def loopback_pushgateway(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlparse(value.strip())
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username:
            raise ValueError("pushgateway_url must be http://127.0.0.1:<port>")
        return value.strip().rstrip("/")

    def dir(self, name: str) -> Path:
        return self.spool_dir / name

    @property
    def paths(self) -> CommandPaths:
        return CommandPaths(
            wrapper=self.wrapper_path,
            systemctl=self.systemctl_path,
            monitoring_script=self.monitoring_script,
        )

    @property
    def counters_path(self) -> Path:
        return self.state_dir / "counters.json"

    @property
    def rate_path(self) -> Path:
        return self.state_dir / "rate.json"


def load_opsd_config(
    path: Path = DEFAULT_CONFIG_PATH, *, trusted_uids: Iterable[int] = (0,)
) -> OpsdConfig:
    """Read the config like the executor reads its trust roots (root-owned, no symlink)."""
    try:
        raw = read_trusted_file(path, trusted_uids=trusted_uids, max_bytes=65_536)
    except ExecutorDenied as exc:
        raise OpsdRefused(str(exc)) from exc
    try:
        return OpsdConfig.model_validate_json(raw)
    except ValidationError as exc:
        raise OpsdRefused(f"invalid opsd config: {exc.error_count()} error(s)") from exc


def _uid_by_name(name: str) -> int:
    import pwd

    return pwd.getpwnam(name).pw_uid


def resolve_uids(
    users: Iterable[str], uids: Iterable[int] = (), lookup: Callable[[str], int] | None = None
) -> frozenset[int]:
    """Names to uids. Unknown names and root add nothing."""
    lookup = lookup or _uid_by_name
    found = {uid for uid in uids if uid > 0}
    for name in users:
        try:
            uid = lookup(name)
        except (KeyError, OSError):
            continue
        if uid > 0:
            found.add(uid)
    return frozenset(found)


def check_spool_layout(config: OpsdConfig, *, euid: int | None = None) -> None:
    """Refuse to run on a spool that is not ours or is too open."""
    euid = os.geteuid() if euid is None else euid

    def inspect_dir(path: Path, what: str) -> int:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise OpsdRefused(f"{what} unavailable: {path}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise OpsdRefused(f"{what} is not a directory (or is a symlink): {path}")
        if info.st_uid != euid:
            raise OpsdRefused(f"{what} is not owned by the runner: {path}")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o007:
            raise OpsdRefused(f"{what} is accessible by others: {path}")
        return mode

    inspect_dir(config.spool_dir, "spool directory")
    for name in SUBDIRS:
        mode = inspect_dir(config.dir(name), "spool directory")
        if name in PRIVATE_SUBDIRS and mode & 0o077:
            raise OpsdRefused(f"spool directory must be private (0700): {config.dir(name)}")
        if name == "requests":
            if not mode & stat.S_ISVTX:
                raise OpsdRefused("requests directory must be sticky (1730)")
            if mode & 0o040:
                raise OpsdRefused("requests directory must not be group-readable (no listing)")
        if name == "results" and mode & 0o022:
            raise OpsdRefused("results directory must not be group/other writable")
    state_mode = inspect_dir(config.state_dir, "state directory")
    if state_mode & 0o077:
        raise OpsdRefused(f"state directory must be private (0700): {config.state_dir}")


# ------------------------------------------------------------------ execution
@dataclass
class ExecResult:
    exit_code: int | None
    timed_out: bool
    output: str
    duration_seconds: float


Executor = Callable[[Sequence[str], float], ExecResult]


class SubprocessExecutor:
    """Run one fixed argv: no shell, scrubbed environment, own process group, bounded output."""

    ENV = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/root",
    }

    def __call__(self, argv: Sequence[str], timeout: float) -> ExecResult:
        started = time.monotonic()
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv is built only from the verb table
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd="/",
                env=dict(self.ENV),
                shell=False,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            return ExecResult(None, False, f"cannot execute: {type(exc).__name__}", 0.0)
        tail = bytearray()

        def pump() -> None:
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            while True:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                tail.extend(chunk)
                if len(tail) > _PIPE_KEEP_BYTES:
                    del tail[: len(tail) - _PIPE_KEEP_BYTES]

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        # A daemonised grandchild may keep the pipe open; do not wait for it.
        reader.join(timeout=5)
        with contextlib.suppress(OSError):
            proc.stdout.close()  # type: ignore[union-attr]
        return ExecResult(
            proc.returncode,
            timed_out,
            bytes(tail).decode("utf-8", "replace"),
            time.monotonic() - started,
        )


def redact_output(text: str, limit: int = _OUTPUT_TAIL_CHARS) -> str:
    """Last ``limit`` characters with control characters and obvious secrets removed.

    Best effort: the result file is readable by the requesting account, so nothing the
    wrapper prints is trusted to be free of secrets, but the wrapper is also reviewed
    not to print any (docs/ops/ops-request-queue.md).
    """
    text = "".join(ch for ch in text if ch in "\n\t" or ch.isprintable())
    text = _URL_CREDENTIALS.sub(r"\1[redacted]@", text)
    text = _SECRET_KV.sub(lambda m: f"{m.group(1)}=[redacted]", text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} [redacted]", text)
    text = _KNOWN_TOKENS.sub("[redacted]", text)
    return text[-limit:]


# ------------------------------------------------------------ persistent state
def _write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


class RateLimiter:
    """Persistent sliding window (a oneshot runner has no memory between runs).

    Fails closed: unreadable or unwritable state means no request may run.
    """

    def __init__(self, path: Path, limit: int, window: float = RATE_WINDOW_SECONDS) -> None:
        self.path = path
        self.limit = limit
        self.window = window

    def _load(self) -> list[float] | None:
        try:
            with open(self.path, encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            return None
        if not isinstance(data, list) or not all(
            isinstance(t, (int, float)) and not isinstance(t, bool) for t in data
        ):
            return None
        return [float(t) for t in data]

    def used(self, now: float) -> int | None:
        stamps = self._load()
        if stamps is None:
            return None
        return sum(1 for t in stamps if now - self.window < t <= now + 60)

    def acquire(self, now: float) -> str | None:
        """Take one slot. Returns ``None`` on success, else the refusal reason."""
        stamps = self._load()
        if stamps is None:
            return "rate_state_unavailable"
        # Keep future stamps (clock moved back) so skew cannot reset the window.
        live = [t for t in stamps if now - self.window < t]
        if len(live) >= self.limit:
            return "rate_limit_exceeded"
        live.append(now)
        try:
            _write_json_atomic(self.path, sorted(live))
        except OSError:
            return "rate_state_unavailable"
        return None


def _counter_key(verb: str, outcome: str) -> str:
    return f"{verb}|{outcome}"


def load_counters(config: OpsdConfig) -> dict[str, int]:
    try:
        with open(config.counters_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    valid = {_counter_key(v, o) for v in METRIC_VERBS for o in OUTCOMES}
    return {k: n for k, n in data.items() if k in valid and isinstance(n, int) and n >= 0}


def render_metrics(
    counters: dict[str, int], *, kill_switch: bool, pending: int, ok: bool, ts: float
) -> str:
    lines = [
        "# HELP hardshell_opsd_requests_total Ops requests by verb and outcome (cumulative)",
        "# TYPE hardshell_opsd_requests_total counter",
    ]
    for verb in METRIC_VERBS:
        for outcome in OUTCOMES:
            value = counters.get(_counter_key(verb, outcome), 0)
            if value:
                lines.append(
                    f'hardshell_opsd_requests_total{{verb="{verb}",outcome="{outcome}"}} {value}'
                )
    lines += [
        "# HELP hardshell_opsd_kill_switch_engaged 1 if a stop file halted the last run",
        "# TYPE hardshell_opsd_kill_switch_engaged gauge",
        f"hardshell_opsd_kill_switch_engaged {int(kill_switch)}",
        "# HELP hardshell_opsd_requests_pending Requests left in the spool after the last run",
        "# TYPE hardshell_opsd_requests_pending gauge",
        f"hardshell_opsd_requests_pending {pending}",
        "# HELP hardshell_opsd_last_run_ok 1 if the last run finished without a fault",
        "# TYPE hardshell_opsd_last_run_ok gauge",
        f"hardshell_opsd_last_run_ok {int(ok)}",
        "# HELP hardshell_opsd_last_run_timestamp Unix time of the last run",
        "# TYPE hardshell_opsd_last_run_timestamp gauge",
        f"hardshell_opsd_last_run_timestamp {ts:.0f}",
    ]
    return "\n".join(lines) + "\n"


def push_opsd_metrics(text: str, pushgateway_url: str, *, timeout: float = 2.0) -> bool:
    """Best-effort Pushgateway delivery. Observability only, never a gate."""
    endpoint = f"{pushgateway_url.rstrip('/')}/metrics/job/hardshell_opsd"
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


# ------------------------------------------------------------------- runner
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
    log_failed: bool = False
    pending: int = 0
    unclaimable: list[str] = field(default_factory=list)
    # (verb, outcome) pairs, folded into the persistent counters.
    events: list[tuple[str, str]] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return 7 if self.log_failed else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "counts": dict(self.counts),
            "halted_by": self.halted_by,
            "log_failed": self.log_failed,
            "requests_pending": self.pending,
            "unclaimable": len(self.unclaimable),
            "exit_code": self.exit_code,
        }


class _LogFailedError(Exception):
    pass


class OpsDaemon:
    def __init__(
        self,
        config: OpsdConfig,
        *,
        executor: Executor | None = None,
        log: AuditLog | None = None,
        owner_uids: frozenset[int] | None = None,
        script_owner_uids: frozenset[int] | None = None,
        trusted_uids: frozenset[int] = frozenset({0}),
        clock: Callable[[], datetime] | None = None,
        push: Callable[[str, str], bool] = push_opsd_metrics,
    ) -> None:
        check_spool_layout(config)
        self.config = config
        self.clock = clock or (lambda: datetime.now(UTC))
        try:
            self.log = log or AuditLog(config.log_path, clock=self.clock)
        except AuditUnavailable as exc:
            raise OpsdRefused(f"opsd log unavailable: {exc}") from exc
        self.owner_uids = (
            resolve_uids(config.allowed_owner_users, config.allowed_owner_uids)
            if owner_uids is None
            else owner_uids
        )
        self.trusted_uids = trusted_uids
        self.script_uids = (
            trusted_uids | resolve_uids(config.script_owner_users)
            if script_owner_uids is None
            else script_owner_uids
        )
        self.kill_switch = KillSwitch(config.stop_files)
        self.executor = executor or SubprocessExecutor()
        self.push = push
        self.limiter = RateLimiter(config.rate_path, config.rate_limit_per_hour)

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
        return sorted(n for n in names if not n.startswith("."))

    def pending(self) -> int:
        return len(self._entries("requests"))

    def _move(self, stored: str, outcome: str) -> str:
        target_dir = _TARGET_DIR[outcome]
        os.rename(self.config.dir("work") / stored, self.config.dir(target_dir) / stored)
        return target_dir

    def _write_result(self, request_id: str | None, payload: dict[str, Any]) -> bool:
        """``results/<id>.json``, created exclusively: never overwrites an earlier result."""
        if request_id is None:
            return False
        results = self.config.dir("results")
        tmp = results / f".{request_id}.{uuid4().hex[:8]}.tmp"
        final = results / f"{request_id}.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(tmp, flags, 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o640)  # the unit's UMask would strip group read
                json.dump(
                    {"schema_version": RESULT_SCHEMA, "id": request_id, **payload},
                    handle,
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=False,
                )
                handle.write("\n")
            os.link(tmp, final)  # fails if a result with this id exists
        except OSError:
            return False
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        return True

    # -- inspection
    def inspect(self, path: Path, original: str) -> Verdict:
        """File-level checks, then the single content read. Never follows a symlink."""
        try:
            info = os.lstat(path)
        except OSError:
            return Verdict(QUARANTINED, "vanished")
        meta: dict[str, Any] = {"owner_uid": info.st_uid, "size": info.st_size}
        if stat.S_ISLNK(info.st_mode):
            return Verdict(QUARANTINED, "symlink", meta=meta)
        if not stat.S_ISREG(info.st_mode):
            return Verdict(QUARANTINED, "not_a_regular_file", meta=meta)
        if request_id_from_name(original) is None:
            return Verdict(QUARANTINED, "bad_name", meta=meta)
        if info.st_nlink != 1:
            return Verdict(QUARANTINED, "hard_linked", meta=meta)
        if info.st_uid not in self.owner_uids:
            return Verdict(QUARANTINED, "owner_not_allowed", meta=meta)
        if info.st_size > self.config.max_file_bytes:
            return Verdict(REJECTED, "too_large", meta=meta)
        # ctime cannot be set by the owner (utimes only moves mtime), so it bounds the age.
        meta["age_seconds"] = max(0.0, self.clock().timestamp() - info.st_ctime)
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
        return Verdict("parse", "ok", data=data, meta=meta)

    def _trusted_executable(self, path: str, owners: frozenset[int], *, strict: bool) -> bool:
        """Root-controlled, regular, not group/other writable (script: no symlinks at all)."""
        try:
            info = os.stat(path)
            if strict and os.path.realpath(path) != path:
                return False
        except OSError:
            return False
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid in owners
            and not info.st_mode & 0o022
            and bool(info.st_mode & 0o100)
        )

    # -- execution
    def _execute(self, request: Request) -> tuple[str, str, ExecResult | None]:
        spec = VERBS[request.verb]
        paths = self.config.paths
        argv = build_argv(request, paths)
        if spec.kind == "script":
            trusted = self._trusted_executable(argv[0], self.script_uids, strict=True)
        else:
            trusted = self._trusted_executable(argv[0], self.trusted_uids, strict=False)
        if not trusted:
            return FAILED, "executable_untrusted", None
        result = self.executor(argv, float(spec.timeout_seconds))
        if result.timed_out:
            return TIMEOUT, "timeout", result
        if result.exit_code == 0:
            return OK, "ok", result
        return FAILED, f"exit_{result.exit_code}", result

    # -- one request
    def _claim(self, name: str, summary: RunSummary) -> str | None:
        stored = self._stored_name(name)
        try:
            os.rename(self.config.dir("requests") / name, self.config.dir("work") / stored)
        except FileNotFoundError:
            return None  # taken back by the requester before we got it
        except OSError as exc:
            summary.unclaimable.append(name)
            self._record(
                "opsd.unclaimable",
                name=_UNSAFE.sub("_", name)[:80],
                reason=type(exc).__name__,
            )
            return None
        return stored

    def process(self, name: str, summary: RunSummary) -> str | None:
        stored = self._claim(name, summary)
        if stored is None:
            return None
        request_id = request_id_from_name(name)
        verdict = self.inspect(self.config.dir("work") / stored, name)
        request: Request | None = None
        exec_result: ExecResult | None = None
        started = self.clock()
        try:
            if verdict.outcome == "parse":
                assert verdict.data is not None
                try:
                    request = parse_request(verdict.data)
                except RequestInvalid as exc:
                    verdict = Verdict(REJECTED, exc.code, meta=verdict.meta)
                else:
                    verdict = self._admit(request, request_id, verdict.meta, stored)
            if verdict.outcome == "run":
                assert request is not None
                started = self.clock()
                verdict, exec_result = self._run_request(request, request_id, stored, verdict)
        finally:
            self._finish(stored, request_id, request, verdict, exec_result, started, summary)
        return verdict.outcome

    def _admit(
        self, request: Request, request_id: str | None, meta: dict[str, Any], stored: str
    ) -> Verdict:
        """Policy checks after the file parsed. Order: age, duplicate, stop, rate."""
        if meta.get("age_seconds", 0.0) > self.config.max_request_age_seconds:
            return Verdict(REJECTED, "expired", meta=meta)
        if request_id is not None and os.path.lexists(
            self.config.dir("results") / f"{request_id}.json"
        ):
            return Verdict(REJECTED, "duplicate_id", meta=meta)
        if self.kill_switch.engaged() is not None:
            return Verdict(REJECTED, "stop_switch", meta=meta)
        refusal = self.limiter.acquire(self.clock().timestamp())
        if refusal is not None:
            return Verdict(RATE_LIMITED, refusal, meta=meta)
        return Verdict("run", "ok", meta=meta)

    def _run_request(
        self, request: Request, request_id: str | None, stored: str, verdict: Verdict
    ) -> tuple[Verdict, ExecResult | None]:
        # Intent before any command starts: if this cannot be written, nothing runs.
        try:
            self._record(
                "opsd.exec",
                id=request_id,
                file=stored,
                argv=build_argv(request, self.config.paths),
                **request.as_dict(),
                **{k: v for k, v in verdict.meta.items() if k in ("owner_uid", "sha256")},
            )
        except _LogFailedError:
            self._abort_unlogged(stored, request_id, request, verdict.meta)
            raise
        outcome, reason, result = self._execute(request)
        return Verdict(outcome, reason, meta=verdict.meta), result

    def _abort_unlogged(
        self, stored: str, request_id: str | None, request: Request, meta: dict[str, Any]
    ) -> None:
        verdict = Verdict(REJECTED, "audit_unavailable", meta=meta)
        self._settle(stored, request_id, request, verdict, None, self.clock())

    def _settle(
        self,
        stored: str,
        request_id: str | None,
        request: Request | None,
        verdict: Verdict,
        result: ExecResult | None,
        started: datetime,
    ) -> None:
        payload: dict[str, Any] = {
            "outcome": verdict.outcome,
            "reason": verdict.reason,
            "verb": request.verb if request else None,
            "args": list(request.args) if request else None,
            "requested_by": request.requested_by if request else None,
            "ref": request.ref if request else None,
            "owner_uid": verdict.meta.get("owner_uid"),
            "sha256": verdict.meta.get("sha256"),
            "started_at": started.isoformat(),
            "finished_at": self.clock().isoformat(),
            "exit_code": result.exit_code if result else None,
            "duration_seconds": round(result.duration_seconds, 3) if result else None,
            "output_tail": redact_output(result.output) if result else None,
        }
        with contextlib.suppress(OSError):
            self._move(stored, verdict.outcome)
        # Never answer a file written by an account that is not on the allowlist; an
        # allowed requester always gets an answer, even for a quarantined file.
        owner = verdict.meta.get("owner_uid")
        if owner is None or owner in self.owner_uids:
            self._write_result(request_id, payload)

    def _finish(
        self,
        stored: str,
        request_id: str | None,
        request: Request | None,
        verdict: Verdict,
        result: ExecResult | None,
        started: datetime,
        summary: RunSummary,
    ) -> None:
        if verdict.outcome in ("parse", "run"):  # an unexpected exception mid-processing
            verdict = Verdict(UNKNOWN, "interrupted_processing", meta=verdict.meta)
        if not os.path.lexists(self.config.dir("work") / stored):
            return  # already settled (log failed before exec)
        self._settle(stored, request_id, request, verdict, result, started)
        verb = request.verb if request else INVALID_VERB
        summary.counts[verdict.outcome] = summary.counts.get(verdict.outcome, 0) + 1
        summary.events.append((verb, verdict.outcome))
        self._record(
            "opsd.result" if result is not None else f"opsd.{verdict.outcome}",
            id=request_id,
            file=stored,
            outcome=verdict.outcome,
            reason=verdict.reason,
            verb=verb if request else None,
            exit_code=result.exit_code if result else None,
            duration_seconds=round(result.duration_seconds, 3) if result else None,
            **{k: v for k, v in verdict.meta.items() if k in ("owner_uid", "sha256", "size")},
        )

    # -- run
    def _recover_orphans(self, summary: RunSummary) -> None:
        """A file left in work/ may or may not have run: never run it again."""
        for stored in self._entries("work"):
            original = stored.split("_", 2)[2] if stored.count("_") >= 2 else stored
            verdict = Verdict(UNKNOWN, "interrupted_processing")
            self._settle(stored, request_id_from_name(original), None, verdict, None, self.clock())
            summary.counts[UNKNOWN] += 1
            summary.events.append((INVALID_VERB, UNKNOWN))
            self._record("opsd.unknown", file=stored, reason=verdict.reason)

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
            self._record("opsd.halted", stop_file=stop)
            return
        self._recover_orphans(summary)
        claimed = 0
        while claimed < self.config.max_files_per_run:
            stop = self.kill_switch.engaged()
            if stop is not None:
                summary.halted_by = stop
                self._record("opsd.halted", stop_file=stop)
                return
            skip = set(summary.unclaimable)
            queue = [n for n in self._entries("requests") if n not in skip]
            if not queue:
                return
            if self.process(queue[0], summary) is not None:
                claimed += 1

    def _persist_and_push(self, summary: RunSummary) -> None:
        counters = load_counters(self.config)
        for verb, outcome in summary.events:
            key = _counter_key(verb, outcome)
            counters[key] = counters.get(key, 0) + 1
        with contextlib.suppress(OSError):
            _write_json_atomic(self.config.counters_path, counters)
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


def opsd_status(config: OpsdConfig) -> dict[str, Any]:
    """Read-only snapshot: queue sizes, kill switch, rate window, counters, last record."""

    def count(name: str) -> int | None:
        try:
            return sum(1 for n in os.listdir(config.dir(name)) if not n.startswith("."))
        except OSError:
            return None

    last = None
    with contextlib.suppress(OSError, ValueError, IndexError):
        with open(config.log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - 16_384))
            lines = [ln for ln in handle.read().splitlines() if ln.strip()]
        record = json.loads(lines[-1])
        last = {k: record.get(k) for k in ("at", "event", "id", "verb", "outcome", "reason")}
    limiter = RateLimiter(config.rate_path, config.rate_limit_per_hour)
    return {
        "schema_version": "hardshell.opsd-status/v1",
        "kill_switch": KillSwitch(config.stop_files).engaged(),
        "queues": {name: count(name) for name in SUBDIRS},
        "rate_limit": {
            "per_hour": config.rate_limit_per_hour,
            "used_last_hour": limiter.used(time.time()),
        },
        "counters": load_counters(config),
        "last_log_record": last,
    }
