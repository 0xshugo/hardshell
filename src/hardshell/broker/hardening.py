"""Read-only post-install hardening checks for hardshell-broker.service.

Used by ``operations/install-hardshell-broker.sh --verify`` through
``hardshell broker hardening-receipt``. A sibling of the executor receipt with the
same rules: checks only read state, the one write is the JSON receipt, and a check
that cannot be completed is a failure.
"""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hardshell.broker.drop import DropHost, check_retention, drop_checks
from hardshell.broker.inbox import (
    BROKER_USER,
    DEFAULT_CONFIG_PATH,
    DEFAULT_STOP_FILES,
    DROP_GROUP,
    PRIVATE_SUBDIRS,
    SYSTEM_UID_MAX,
    BrokerConfig,
    BrokerRefused,
    load_broker_config,
)
from hardshell.executor.hardening import (
    CLIENT_GROUP,
    DEFAULT_THRESHOLD,
    Check,
    Identity,
    Runner,
    _show,
    check_systemd_analyze,
    run_command,
)

RECEIPT_SCHEMA = "hardshell.broker-hardening-receipt/v1"
DEFAULT_UNIT = "hardshell-broker.service"
DEFAULT_PATH_UNIT = "hardshell-broker.path"
DEFAULT_RECEIPT = Path("/var/lib/hardshell-broker/hardening-receipt.json")


def _dir_state(path: Path) -> tuple[int, int, int] | str:
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"cannot inspect ({type(exc).__name__})"
    if not stat.S_ISDIR(info.st_mode):
        return "not a directory (or a symlink)"
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)


def check_spool(config: BrokerConfig, ident: Identity) -> Check:
    try:
        broker_uid = ident.uid_of(BROKER_USER)
        broker_gid = ident.gid_of(BROKER_USER)
        drop_gid = ident.gid_of(DROP_GROUP)
    except KeyError as exc:
        return Check("spool_layout", False, f"missing identity: {exc}", {})
    expected: dict[Path, tuple[int, int, int]] = {
        config.spool_dir: (broker_uid, drop_gid, 0o710),
        config.dir("inbox"): (broker_uid, drop_gid, 0o1730),
        config.log_path.parent: (broker_uid, broker_gid, 0o750),
    }
    for name in PRIVATE_SUBDIRS:
        expected[config.dir(name)] = (broker_uid, broker_gid, 0o700)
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
        "; ".join(problems) or "inbox 1730 broker:drop, private dirs 0700, log 0750",
        observed,
    )


def check_drop_identity(config: BrokerConfig, ident: Identity) -> Check:
    """Only system accounts on the allowlist may deliver; never a login user (shugo)."""
    try:
        members = sorted(ident.group_members(DROP_GROUP))
    except KeyError:
        return Check("drop_identity", False, f"group {DROP_GROUP} does not exist", {})
    problems = []
    if config.owner_uid_max > SYSTEM_UID_MAX:
        problems.append(f"owner_uid_max {config.owner_uid_max} admits login users")
    for name in members:
        try:
            uid = ident.uid_of(name)
        except KeyError:
            problems.append(f"{DROP_GROUP} member {name} does not resolve")
            continue
        if uid == 0 or uid > SYSTEM_UID_MAX:
            problems.append(f"{DROP_GROUP} member {name} (uid {uid}) is root or a login user")
        if name not in config.allowed_owner_users and uid not in config.allowed_owner_uids:
            problems.append(f"{DROP_GROUP} member {name} is not an allowed owner")
    for uid in config.allowed_owner_uids:
        if uid > SYSTEM_UID_MAX:
            problems.append(f"allowed_owner_uids has login uid {uid}")
    return Check(
        "drop_identity",
        not problems,
        "; ".join(problems) or f"{DROP_GROUP}: system accounts on the allowlist only",
        {
            "group_members": members,
            "allowed_owner_users": list(config.allowed_owner_users),
            "allowed_owner_uids": sorted(config.allowed_owner_uids),
            "owner_uid_max": config.owner_uid_max,
        },
    )


def check_service_identity(unit: str, ident: Identity, runner: Runner) -> Check:
    props = {p: _show(unit, p, runner) for p in ("User", "Type", "LoadState")}
    problems = []
    if props["User"] != BROKER_USER:
        problems.append(f"unit User={props['User']!r}")
    if props["Type"] != "oneshot":
        problems.append(f"unit Type={props['Type']!r} != 'oneshot'")
    if props["LoadState"] != "loaded":
        problems.append(f"unit LoadState={props['LoadState']!r}")
    try:
        uid = ident.uid_of(BROKER_USER)
        members = ident.group_members(CLIENT_GROUP)
    except KeyError as exc:
        return Check("service_identity", False, f"missing identity: {exc}", props)
    if uid == 0 or uid > SYSTEM_UID_MAX:
        problems.append(f"{BROKER_USER} uid {uid} is not a system account")
    if BROKER_USER not in members:
        problems.append(f"{BROKER_USER} is not in {CLIENT_GROUP}")
    return Check(
        "service_identity",
        not problems,
        "; ".join(problems) or f"oneshot as {BROKER_USER} (member of {CLIENT_GROUP})",
        {**props, "broker_uid": uid},
    )


def check_path_unit(config: BrokerConfig, path_unit: str, unit: str, runner: Runner) -> Check:
    props = {p: _show(path_unit, p, runner) for p in ("LoadState", "ActiveState", "Unit", "Paths")}
    problems = []
    for prop, want in (("LoadState", "loaded"), ("ActiveState", "active"), ("Unit", unit)):
        if props[prop] != want:
            problems.append(f"{prop}={props[prop]!r} != {want!r}")
    inbox = str(config.dir("inbox"))
    if props["Paths"] is None or inbox not in props["Paths"].split():
        problems.append(f"Paths={props['Paths']!r} does not watch {inbox}")
    return Check(
        "path_unit",
        not problems,
        "; ".join(problems) or f"{path_unit} active, watching {inbox}",
        {"unit": path_unit, **props},
    )


def check_mode(config: BrokerConfig) -> Check:
    return Check(
        "forward_mode",
        config.mode == "dry_run",
        f"mode is {config.mode}",
        {"mode": config.mode},
    )


def check_stop_paths(config: BrokerConfig, unit: str, runner: Runner) -> Check:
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


def build_receipt(
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    unit: str = DEFAULT_UNIT,
    path_unit: str = DEFAULT_PATH_UNIT,
    threshold: float = DEFAULT_THRESHOLD,
    runner: Runner = run_command,
    identity: Identity | None = None,
    trusted_uids: Sequence[int] = (0,),
    now: datetime | None = None,
    drop: bool = False,
    drop_host: DropHost | None = None,
) -> dict[str, Any]:
    """``drop`` = the operator enabled the hardshell-drop sftp account (--enable-drop).

    Without it the receipt asserts the drop account is fully absent (inert).
    """
    ident = identity or Identity.system()
    host = drop_host or DropHost()
    checks = [
        check_systemd_analyze(unit, threshold, runner),
        check_service_identity(unit, ident, runner),
    ]
    try:
        config = load_broker_config(config_path, trusted_uids=trusted_uids)
    except BrokerRefused as exc:
        checks.append(Check("config", False, f"cannot load {config_path}: {exc}", {}))
        config = None
    if config is not None:
        checks += [
            check_path_unit(config, path_unit, unit, runner),
            check_spool(config, ident),
            check_drop_identity(config, ident),
            check_mode(config),
            check_stop_paths(config, unit, runner),
            check_retention(config.spool_dir, host, runner),
        ]
        inbox = host.spool_inbox or config.dir("inbox")
        checks += drop_checks(inbox, host, runner, enabled=drop)
    ok = all(c.ok for c in checks)
    return {
        "schema_version": RECEIPT_SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "host": socket.gethostname(),
        "unit": unit,
        "path_unit": path_unit,
        "config_path": str(config_path),
        "drop_enabled": drop,
        "result": "pass" if ok else "fail",
        "checks": [c.as_dict() for c in checks],
    }
