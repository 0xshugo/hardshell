"""Read-only post-install hardening checks for hardshell-executor.service.

Used by ``operations/install-hardshell-executor.sh --verify`` through
``hardshell executor hardening-receipt``. Every check only reads state (files,
``systemd-analyze security``, ``systemctl show``); the one write is the JSON
receipt. Any check that cannot be completed is a failure, never a pass.
"""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hardshell.executor.daemon import (
    DEFAULT_BROKER_USER,
    DEFAULT_STOP_FILES,
    ExecutorDaemonConfig,
    KillSwitch,
    load_config,
)
from hardshell.executor.verify import ExecutorDenied

RECEIPT_SCHEMA = "hardshell.executor-hardening-receipt/v1"
DEFAULT_UNIT = "hardshell-executor.service"
DEFAULT_SOCKET_UNIT = "hardshell-executor.socket"
DEFAULT_RECEIPT = Path("/var/lib/hardshell-executor/hardening-receipt.json")
DEFAULT_CONFIG = Path("/etc/hardshell-executor/executor.json")
DEFAULT_THRESHOLD = 2.0
EXEC_USER = "hardshell-exec"
CLIENT_GROUP = "hardshell-exec-clients"
ACCEPTED_LABELS = frozenset({"SAFE", "OK"})

_EXPOSURE = re.compile(
    r"Overall exposure level for \S+:\s*(?P<score>\d+(?:\.\d+)?)\s+(?P<label>[A-Z]+)"
)

Runner = Callable[[Sequence[str]], tuple[int, str]]


def run_command(argv: Sequence[str]) -> tuple[int, str]:
    """Run a read-only inspection command; never raises."""
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, f"{type(exc).__name__}: {exc}"
    return proc.returncode, proc.stdout + proc.stderr


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    observed: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = "pass" if data.pop("ok") else "fail"
        return data


@dataclass
class Identity:
    """Name lookups, injectable for tests."""

    uid_of: Callable[[str], int]
    gid_of: Callable[[str], int]
    group_members: Callable[[str], list[str]]

    @classmethod
    def system(cls) -> Identity:
        import grp
        import pwd

        return cls(
            uid_of=lambda name: pwd.getpwnam(name).pw_uid,
            gid_of=lambda name: grp.getgrnam(name).gr_gid,
            group_members=lambda name: list(grp.getgrnam(name).gr_mem),
        )


def parse_exposure(output: str) -> tuple[float, str] | None:
    match = None
    for match in _EXPOSURE.finditer(output):
        pass
    if match is None:
        return None
    return float(match.group("score")), match.group("label")


def check_systemd_analyze(unit: str, threshold: float, runner: Runner) -> Check:
    rc, out = runner(["systemd-analyze", "security", "--no-pager", unit])
    parsed = parse_exposure(out)
    if parsed is None:
        return Check(
            "systemd_analyze_security",
            False,
            f"could not parse exposure level (exit {rc})",
            {"exit_code": rc, "threshold": threshold},
        )
    score, label = parsed
    ok = score <= threshold and label in ACCEPTED_LABELS
    return Check(
        "systemd_analyze_security",
        ok,
        f"exposure {score} {label} (threshold {threshold}, label must be SAFE or OK)",
        {"score": score, "label": label, "threshold": threshold, "exit_code": rc},
    )


def check_socket(config: ExecutorDaemonConfig, ident: Identity) -> Check:
    path = config.socket_path
    observed: dict[str, Any] = {"path": str(path)}
    try:
        info = os.lstat(path)
        want_uid = ident.uid_of(EXEC_USER)
        want_gid = ident.gid_of(CLIENT_GROUP)
    except (OSError, KeyError) as exc:
        return Check("socket", False, f"cannot inspect: {type(exc).__name__}", observed)
    mode = stat.S_IMODE(info.st_mode)
    observed.update(
        is_socket=stat.S_ISSOCK(info.st_mode), uid=info.st_uid, gid=info.st_gid, mode=f"{mode:04o}"
    )
    problems = []
    if not stat.S_ISSOCK(info.st_mode):
        problems.append("not a socket")
    if info.st_uid != want_uid:
        problems.append(f"owner uid {info.st_uid} != {EXEC_USER} ({want_uid})")
    if info.st_gid != want_gid:
        problems.append(f"group gid {info.st_gid} != {CLIENT_GROUP} ({want_gid})")
    if mode != 0o660:
        problems.append(f"mode {mode:04o} != 0660")
    if config.socket_group != CLIENT_GROUP:
        problems.append(f"config socket_group is {config.socket_group!r}")
    return Check(
        "socket",
        not problems,
        "; ".join(problems) or f"{EXEC_USER}:{CLIENT_GROUP} 0660",
        observed,
    )


def check_socket_unit(config: ExecutorDaemonConfig, socket_unit: str, runner: Runner) -> Check:
    """The listening socket must come from systemd with the final owner/group/mode.

    The daemon's seccomp filter denies chown, so a self-created socket can never carry
    the client group; only the .socket unit can.
    """
    props = {
        prop: _show(socket_unit, prop, runner)
        for prop in (
            "LoadState",
            "ActiveState",
            "Listen",
            "SocketUser",
            "SocketGroup",
            "SocketMode",
            "RemoveOnStop",
            "Triggers",
        )
    }
    problems = []
    unavailable = sorted(k for k, v in props.items() if v is None)
    if unavailable:
        problems.append(f"systemctl show failed for {', '.join(unavailable)}")
    expected = {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SocketUser": EXEC_USER,
        "SocketGroup": CLIENT_GROUP,
        "SocketMode": "0660",
        "RemoveOnStop": "yes",
    }
    for prop, want in expected.items():
        got = props[prop]
        if got is not None and got != want:
            problems.append(f"{prop}={got!r} != {want!r}")
    listen = props["Listen"]
    if listen is not None and listen.split() != [str(config.socket_path), "(Stream)"]:
        problems.append(f"Listen={listen!r} != '{config.socket_path} (Stream)'")
    triggers = props["Triggers"]
    if triggers is not None and DEFAULT_UNIT not in triggers.split():
        problems.append(f"Triggers={triggers!r} does not include {DEFAULT_UNIT}")
    return Check(
        "socket_unit",
        not problems,
        "; ".join(problems)
        or f"{socket_unit} active: {EXEC_USER}:{CLIENT_GROUP} 0660, RemoveOnStop",
        {"unit": socket_unit, **props},
    )


def check_apply_off(config: ExecutorDaemonConfig) -> Check:
    return Check(
        "apply_disabled",
        not config.apply_enabled,
        "apply_enabled is false" if not config.apply_enabled else "apply_enabled is TRUE",
        {"apply_enabled": config.apply_enabled},
    )


def check_stop_paths(config: ExecutorDaemonConfig, unit: str, runner: Runner) -> Check:
    stop_files = [Path(p) for p in config.stop_files]
    problems = [f"missing {p}" for p in DEFAULT_STOP_FILES if p not in stop_files]
    parents: dict[str, Any] = {}
    for parent in sorted({p.parent for p in stop_files}):
        try:
            info = os.stat(parent)
        except FileNotFoundError:
            parents[str(parent)] = "absent"
            continue
        except OSError as exc:
            problems.append(f"{parent} uninspectable ({type(exc).__name__})")
            continue
        parents[str(parent)] = f"uid={info.st_uid} mode={stat.S_IMODE(info.st_mode):04o}"
        if info.st_uid != 0 or info.st_mode & 0o022:
            problems.append(f"{parent} is not root-only writable")
    rc, out = runner(["systemctl", "show", "--value", "-p", "InaccessiblePaths", unit])
    if rc != 0:
        problems.append(f"systemctl show InaccessiblePaths failed (exit {rc})")
    hidden = [tok.lstrip("-") for tok in out.split()] if rc == 0 else []
    for stop in stop_files:
        for h in hidden:
            if h and (stop == Path(h) or Path(h) in stop.parents):
                problems.append(f"{stop} is hidden from the service by InaccessiblePaths={h}")
    engaged = KillSwitch(stop_files).engaged()
    return Check(
        "stop_paths",
        not problems,
        "; ".join(problems) or "both stop paths configured, root-controlled and visible",
        {"stop_files": [str(p) for p in stop_files], "parents": parents, "engaged": engaged},
    )


def _show(unit: str, prop: str, runner: Runner) -> str | None:
    rc, out = runner(["systemctl", "show", "--value", "-p", prop, unit])
    return out.strip() if rc == 0 else None


SERVICE_USER_RETRY_SECONDS = 10.0
SERVICE_USER_RETRY_INTERVAL = 0.5


def _service_user_once(
    unit: str, ident: Identity, runner: Runner, proc: Path
) -> tuple[Check, bool]:
    """One look at the unit and its MainPID. The flag says whether a retry may help."""
    user = _show(unit, "User", runner)
    pid_text = _show(unit, "MainPID", runner)
    observed: dict[str, Any] = {"User": user, "MainPID": pid_text}
    problems = []
    if user != EXEC_USER:
        problems.append(f"unit User={user!r}")
    try:
        want_uid = ident.uid_of(EXEC_USER)
    except KeyError:
        return Check("service_user", False, f"user {EXEC_USER} does not exist", observed), False
    # Only process-level problems can clear on their own: right after a restart a
    # Type=simple service briefly runs as root before systemd drops to User=.
    transient = False
    pid = int(pid_text) if pid_text and pid_text.isdigit() else 0
    if pid <= 0:
        problems.append("service is not running")
        transient = True
    else:
        try:
            status = (proc / str(pid) / "status").read_text()
        except OSError as exc:
            problems.append(f"cannot read process status ({type(exc).__name__})")
            transient = True
        else:
            uids = next((ln.split()[1:] for ln in status.splitlines() if ln.startswith("Uid:")), [])
            observed["uids"] = uids
            if not uids or any(int(u) != want_uid for u in uids):
                problems.append(f"process uids {uids} != {want_uid}")
                transient = True
    if user != EXEC_USER:
        transient = False
    check = Check(
        "service_user", not problems, "; ".join(problems) or f"runs as {EXEC_USER}", observed
    )
    return check, transient


def check_service_user(
    unit: str,
    ident: Identity,
    runner: Runner,
    proc: Path,
    *,
    retry_seconds: float = SERVICE_USER_RETRY_SECONDS,
    interval: float = SERVICE_USER_RETRY_INTERVAL,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Check:
    """Check MainPID's uids, retrying process-level failures for up to ``retry_seconds``.

    A unit restarted just before ``--verify`` can still be between fork and setuid.
    The number of retries is recorded in ``observed["retries"]``.
    """
    deadline = clock() + retry_seconds
    retries = 0
    while True:
        check, transient = _service_user_once(unit, ident, runner, proc)
        if check.ok or not transient or clock() + interval > deadline:
            break
        sleep(interval)
        retries += 1
    check.observed["retries"] = retries
    return check


def check_client_group(config: ExecutorDaemonConfig, ident: Identity) -> Check:
    try:
        members = sorted(ident.group_members(CLIENT_GROUP))
        broker_uid = ident.uid_of(DEFAULT_BROKER_USER)
    except KeyError as exc:
        return Check("client_identity", False, f"missing identity: {exc}", {})
    problems = []
    extra = [m for m in members if m != DEFAULT_BROKER_USER]
    if extra:
        problems.append(f"unexpected {CLIENT_GROUP} members: {extra}")
    if DEFAULT_BROKER_USER not in members:
        problems.append(f"{DEFAULT_BROKER_USER} is not in {CLIENT_GROUP}")
    if DEFAULT_BROKER_USER not in config.allowed_peer_users:
        problems.append(f"{DEFAULT_BROKER_USER} is not in allowed_peer_users")
    others = [u for u in config.allowed_peer_users if u != DEFAULT_BROKER_USER]
    if others or config.allowed_peer_uids or config.allowed_peer_gids:
        problems.append("allowlist has entries besides the broker")
    return Check(
        "client_identity",
        not problems,
        "; ".join(problems) or f"only {DEFAULT_BROKER_USER} may connect",
        {
            "group_members": members,
            "broker_uid": broker_uid,
            "allowed_peer_users": list(config.allowed_peer_users),
            "allowed_peer_uids": sorted(config.allowed_peer_uids),
            "allowed_peer_gids": sorted(config.allowed_peer_gids),
        },
    )


def build_receipt(
    *,
    config_path: Path = DEFAULT_CONFIG,
    unit: str = DEFAULT_UNIT,
    socket_unit: str = DEFAULT_SOCKET_UNIT,
    threshold: float = DEFAULT_THRESHOLD,
    runner: Runner = run_command,
    identity: Identity | None = None,
    trusted_uids: Sequence[int] = (0,),
    proc: Path = Path("/proc"),
    now: datetime | None = None,
    retry_seconds: float = SERVICE_USER_RETRY_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    ident = identity or Identity.system()
    checks = [check_systemd_analyze(unit, threshold, runner)]
    try:
        config = load_config(config_path, trusted_uids=trusted_uids)
    except (ExecutorDenied, ValueError) as exc:
        checks.append(Check("config", False, f"cannot load {config_path}: {exc}", {}))
        config = None
    if config is not None:
        checks += [
            check_socket_unit(config, socket_unit, runner),
            check_socket(config, ident),
            check_apply_off(config),
            check_stop_paths(config, unit, runner),
            check_client_group(config, ident),
        ]
    checks.append(
        check_service_user(
            unit, ident, runner, proc, retry_seconds=retry_seconds, sleep=sleep, clock=clock
        )
    )
    ok = all(c.ok for c in checks)
    return {
        "schema_version": RECEIPT_SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "host": socket.gethostname(),
        "unit": unit,
        "socket_unit": socket_unit,
        "config_path": str(config_path),
        "result": "pass" if ok else "fail",
        "checks": [c.as_dict() for c in checks],
    }


def write_receipt(receipt: dict[str, Any], path: Path) -> None:
    """Atomically write the receipt (0640) next to its final path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    data = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    try:
        os.fchmod(fd, 0o640)  # independent of the caller's umask
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
