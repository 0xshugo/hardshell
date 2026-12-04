"""Read-only post-install hardening checks for hardshell-opsd.service.

Used by ``operations/install-hardshell-opsd.sh --verify`` through
``hardshell opsd hardening-receipt``. Same rules as the executor and broker
receipts: checks only read state, the one write is the JSON receipt, and a check
that cannot be completed is a failure.

The queue ships disabled. Without ``enabled`` the receipt asserts it is *inert*
(path and timer units not enabled and not active); with ``enabled`` it asserts the
path unit is live on the requests directory.
"""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hardshell.executor.hardening import (
    DEFAULT_THRESHOLD,
    Check,
    Identity,
    Runner,
    _show,
    check_systemd_analyze,
    run_command,
)
from hardshell.opsq.runner import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_STOP_FILES,
    PRIVATE_SUBDIRS,
    REQUESTER_GROUP,
    OpsdConfig,
    OpsdRefused,
    load_opsd_config,
    resolve_uids,
    unsafe_script_chain,
)
from hardshell.opsq.verbs import self_check

RECEIPT_SCHEMA = "hardshell.opsd-hardening-receipt/v1"
DEFAULT_UNIT = "hardshell-opsd.service"
DEFAULT_PATH_UNIT = "hardshell-opsd.path"
DEFAULT_TIMER_UNIT = "hardshell-opsd.timer"
DEFAULT_RECEIPT = Path("/var/lib/hardshell-opsd/hardening-receipt.json")
# setgid keeps new result files in hardshell-ops-req (tests patch it where setgid is blocked).
RESULTS_MODE = 0o2750


def _dir_state(path: Path) -> tuple[int, int, int] | str:
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"cannot inspect ({type(exc).__name__})"
    if not stat.S_ISDIR(info.st_mode):
        return "not a directory (or a symlink)"
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)


def check_spool(config: OpsdConfig, ident: Identity, *, root_uid: int = 0) -> Check:
    try:
        req_gid = ident.gid_of(REQUESTER_GROUP)
    except KeyError as exc:
        return Check("spool_layout", False, f"missing identity: {exc}", {})
    root_gid = 0 if root_uid == 0 else os.getgid()
    expected: dict[Path, tuple[int, int, int]] = {
        config.spool_dir: (root_uid, req_gid, 0o710),
        config.dir("requests"): (root_uid, req_gid, 0o1730),
        config.dir("results"): (root_uid, req_gid, RESULTS_MODE),
        config.state_dir: (root_uid, root_gid, 0o700),
        config.log_path.parent: (root_uid, root_gid, 0o750),
    }
    for name in PRIVATE_SUBDIRS:
        expected[config.dir(name)] = (root_uid, root_gid, 0o700)
    observed: dict[str, Any] = {}
    problems = []
    for path, (uid, gid, mode) in expected.items():
        state = _dir_state(path)
        if isinstance(state, str):
            observed[str(path)] = state
            problems.append(f"{path}: {state}")
            continue
        got_uid, got_gid, got_mode = state
        observed[str(path)] = f"uid={got_uid} gid={got_gid} mode={got_mode:04o}"
        if (got_uid, got_gid, got_mode) != (uid, gid, mode):
            problems.append(f"{path}: want uid={uid} gid={gid} mode={mode:04o}")
    return Check(
        "spool_layout",
        not problems,
        "; ".join(problems)
        or "requests 1730 root:req (write-only), results 2750, private dirs 0700, log 0750",
        observed,
    )


def check_requester_group(config: OpsdConfig, ident: Identity) -> Check:
    """Only the allow-listed requester accounts may be in the group; never root."""
    try:
        members = sorted(ident.group_members(REQUESTER_GROUP))
    except KeyError:
        return Check("requester_group", False, f"group {REQUESTER_GROUP} does not exist", {})
    problems = []
    allowed_uids = resolve_uids(config.allowed_owner_users, config.allowed_owner_uids, ident.uid_of)
    for name in members:
        try:
            uid = ident.uid_of(name)
        except KeyError:
            problems.append(f"{REQUESTER_GROUP} member {name} does not resolve")
            continue
        if uid == 0:
            problems.append(f"{REQUESTER_GROUP} member {name} is root")
        elif uid not in allowed_uids:
            problems.append(f"{REQUESTER_GROUP} member {name} (uid {uid}) is not an allowed owner")
    return Check(
        "requester_group",
        not problems,
        "; ".join(problems) or f"{REQUESTER_GROUP}: allow-listed requesters only",
        {
            "group_members": members,
            "allowed_owner_users": list(config.allowed_owner_users),
            "allowed_owner_uids": sorted(config.allowed_owner_uids),
        },
    )


def check_service_identity(unit: str, runner: Runner) -> Check:
    props = {p: _show(unit, p, runner) for p in ("User", "Type", "LoadState")}
    problems = []
    if props["User"] not in ("", "root", None):
        problems.append(f"unit User={props['User']!r} (the runner is root by design)")
    if props["Type"] != "oneshot":
        problems.append(f"unit Type={props['Type']!r} != 'oneshot'")
    if props["LoadState"] != "loaded":
        problems.append(f"unit LoadState={props['LoadState']!r}")
    return Check(
        "service_identity",
        not problems,
        "; ".join(problems) or "oneshot, loaded, root with a bounded capability set",
        props,
    )


def check_trigger_units(
    config: OpsdConfig,
    path_unit: str,
    timer_unit: str,
    unit: str,
    runner: Runner,
    *,
    enabled: bool,
) -> Check:
    props: dict[str, Any] = {}
    problems = []
    requests = str(config.dir("requests"))
    for name in (path_unit, timer_unit):
        got = {p: _show(name, p, runner) for p in ("LoadState", "ActiveState", "UnitFileState")}
        props[name] = got
        if got["LoadState"] != "loaded":
            problems.append(f"{name} LoadState={got['LoadState']!r}")
        if enabled:
            if got["ActiveState"] != "active":
                problems.append(f"{name} ActiveState={got['ActiveState']!r} != 'active'")
            if got["UnitFileState"] != "enabled":
                problems.append(f"{name} UnitFileState={got['UnitFileState']!r} != 'enabled'")
        else:
            if got["ActiveState"] == "active":
                problems.append(f"{name} is active but the queue was not enabled")
            if got["UnitFileState"] == "enabled":
                problems.append(f"{name} is enabled but the queue was not enabled")
    triggered = _show(path_unit, "Unit", runner)
    paths = _show(path_unit, "Paths", runner)
    props["path_unit_triggers"] = triggered
    props["path_unit_paths"] = paths
    if triggered != unit:
        problems.append(f"{path_unit} triggers {triggered!r}, not {unit}")
    if paths is None or requests not in paths.split():
        problems.append(f"Paths={paths!r} does not watch {requests}")
    state = "enabled and active" if enabled else "installed, not enabled, not active (inert)"
    return Check(
        "trigger_units", not problems, "; ".join(problems) or f"{path_unit} {state}", props
    )


def check_stop_paths(config: OpsdConfig, unit: str, runner: Runner) -> Check:
    stop_files = list(config.stop_files)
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
    return Check(
        "stop_paths",
        not problems,
        "; ".join(problems) or "both stop paths configured, root-controlled and visible",
        {"stop_files": [str(p) for p in stop_files], "parents": parents},
    )


def check_audit_log(config: OpsdConfig, runner: Runner) -> Check:
    """The audit log exists, is root-owned and carries the append-only inode flag."""
    path = config.log_path
    try:
        info = os.lstat(path)
    except OSError as exc:
        return Check("audit_log", False, f"cannot inspect {path} ({type(exc).__name__})", {})
    problems = []
    if not stat.S_ISREG(info.st_mode):
        problems.append("not a regular file")
    if info.st_mode & 0o027:
        problems.append(f"mode {stat.S_IMODE(info.st_mode):04o} is too open")
    rc, out = runner(["lsattr", "-d", str(path)])
    flags = out.split()[0] if rc == 0 and out.split() else ""
    if "a" not in flags:
        problems.append("append-only flag (chattr +a) missing" if rc == 0 else "lsattr failed")
    return Check(
        "audit_log",
        not problems,
        "; ".join(problems) or "regular file, root-only, append-only (chattr +a)",
        {"path": str(path), "flags": flags, "uid": info.st_uid},
    )


def check_executables(
    config: OpsdConfig,
    ident: Identity,
    trusted_uids: Sequence[int],
    *,
    script_ceiling: Path = Path("/"),
) -> Check:
    """The three programs a verb can reach are root-controlled; so is the script's path.

    ``apply-monitoring.sh`` lives in the shugo-owned tree and runs as root, so every
    parent directory up to ``/`` must be owned by root or the script owner and not
    group/other writable (the runner enforces the same rule before each run).
    """
    script_uids = set(trusted_uids) | resolve_uids(config.script_owner_users, (), ident.uid_of)
    wanted = {
        config.wrapper_path: set(trusted_uids),
        config.systemctl_path: set(trusted_uids),
        config.monitoring_script: script_uids,
    }
    problems = []
    observed: dict[str, Any] = {}
    for path, owners in wanted.items():
        try:
            info = os.stat(path)
        except OSError as exc:
            problems.append(f"{path}: cannot inspect ({type(exc).__name__})")
            continue
        observed[path] = f"uid={info.st_uid} mode={stat.S_IMODE(info.st_mode):04o}"
        if not stat.S_ISREG(info.st_mode):
            problems.append(f"{path}: not a regular file")
        if info.st_uid not in owners:
            problems.append(f"{path}: owner uid {info.st_uid} is not trusted")
        if info.st_mode & 0o022:
            problems.append(f"{path}: group/other writable")
    chain = unsafe_script_chain(config.monitoring_script, script_uids, ceiling=script_ceiling)
    if chain is not None:
        problems.append(f"{config.monitoring_script}: {chain}")
    return Check(
        "executables",
        not problems,
        "; ".join(problems)
        or "wrapper, systemctl, apply-monitoring.sh and its parent directories are root-controlled",
        observed,
    )


def check_verb_table() -> Check:
    problems = self_check()
    return Check(
        "verb_table",
        not problems,
        "; ".join(problems) or "allowlist self-check clean (no forbidden words, enums closed)",
        {},
    )


def build_receipt(
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    unit: str = DEFAULT_UNIT,
    path_unit: str = DEFAULT_PATH_UNIT,
    timer_unit: str = DEFAULT_TIMER_UNIT,
    threshold: float = DEFAULT_THRESHOLD,
    runner: Runner = run_command,
    identity: Identity | None = None,
    trusted_uids: Sequence[int] = (0,),
    now: datetime | None = None,
    enabled: bool = False,
    root_uid: int = 0,
    script_ceiling: Path = Path("/"),
) -> dict[str, Any]:
    """``enabled`` = the operator turned the queue on (``--enable-queue``)."""
    ident = identity or Identity.system()
    checks = [
        check_systemd_analyze(unit, threshold, runner),
        check_service_identity(unit, runner),
        check_verb_table(),
    ]
    try:
        config = load_opsd_config(config_path, trusted_uids=trusted_uids)
    except OpsdRefused as exc:
        checks.append(Check("config", False, f"cannot load {config_path}: {exc}", {}))
        config = None
    if config is not None:
        checks += [
            check_trigger_units(config, path_unit, timer_unit, unit, runner, enabled=enabled),
            check_spool(config, ident, root_uid=root_uid),
            check_requester_group(config, ident),
            check_stop_paths(config, unit, runner),
            check_audit_log(config, runner),
            check_executables(config, ident, trusted_uids, script_ceiling=script_ceiling),
        ]
    ok = all(c.ok for c in checks)
    return {
        "schema_version": RECEIPT_SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "host": socket.gethostname(),
        "unit": unit,
        "path_unit": path_unit,
        "timer_unit": timer_unit,
        "config_path": str(config_path),
        "queue_enabled": enabled,
        "result": "pass" if ok else "fail",
        "checks": [c.as_dict() for c in checks],
    }
