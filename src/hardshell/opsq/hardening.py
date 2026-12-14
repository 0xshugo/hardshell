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

import json
import os
import socket
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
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
    untrusted_component,
)
from hardshell.opsq.verbs import HELPERS, self_check

RECEIPT_SCHEMA = "hardshell.opsd-hardening-receipt/v1"
DEFAULT_UNIT = "hardshell-opsd.service"
DEFAULT_PATH_UNIT = "hardshell-opsd.path"
DEFAULT_TIMER_UNIT = "hardshell-opsd.timer"
DEFAULT_RECEIPT = Path("/var/lib/hardshell-opsd/hardening-receipt.json")
# The fleet controller. Its supplementary groups are whatever the account has
# now, not a list kept in this repo. A new group applies only after restart.
ORCA_SERVER_UNIT = "orca-server.service"
# setgid keeps new result files in hardshell-ops-req (tests patch it where setgid is blocked).
RESULTS_MODE = 0o2750
# The tree the runner-prune helper works in (RUNNER_DIR default in opsd-runner-prune.sh).
RUNNER_DIR = "/home/runner-user/actions-runner"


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
    """The programs a verb can reach are root-controlled; so is the script's path.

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
    # Helper verbs (runner-prune, restart-container): root-owned only, like the wrapper.
    for helper in sorted(HELPERS.values()):
        wanted[f"{config.helper_dir.rstrip('/')}/{helper}"] = set(trusted_uids)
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
        or "wrapper, systemctl, helpers, apply-monitoring.sh and its parent directories are"
        " root-controlled",
        observed,
    )


# Properties that shape the mount namespace the script chain is stat'ed in. Read from the
# loaded unit (so host drop-ins count) and handed to systemd-run for the probe.
SANDBOX_PROPS = (
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "TemporaryFileSystem",
    "BindPaths",
    "BindReadOnlyPaths",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
)


def _covers(base: str, path: str) -> bool:
    return Path(path) == Path(base) or Path(base) in Path(path).parents


def home_sandbox_problems(props: Mapping[str, str | None], script: str) -> list[str]:
    """Static signs that the sandbox gives a script below /home an untrusted parent.

    ``ProtectHome=tmpfs`` mounts a tmpfs on /home with mode 1777, which the script-chain
    trust check rightly refuses; so does a ``TemporaryFileSystem=`` covering the script
    without a ``mode=`` that is neither group- nor world-writable.
    """
    problems = []
    if (props.get("ProtectHome") or "").strip() == "tmpfs" and _covers("/home", script):
        problems.append(
            "ProtectHome=tmpfs mounts /home as a tmpfs with mode 1777 inside the sandbox, so "
            f"the trust check refuses it as world-writable for {script}; use "
            "ProtectHome=read-only with ReadWritePaths"
        )
    for entry in (props.get("TemporaryFileSystem") or "").split():
        base, _, options = entry.partition(":")
        if not _covers(base, script):
            continue
        mode = None
        for option in options.split(","):
            if option.startswith("mode="):
                try:
                    mode = int(option[5:], 8)
                except ValueError:
                    mode = None
        if mode is None or mode & 0o022:
            shown = "no mode (tmpfs default 1777)" if mode is None else f"mode {mode & 0o7777:04o}"
            problems.append(
                f"TemporaryFileSystem={base} has {shown}; the trust check refuses a "
                f"group/world-writable parent of {script} (use mode=0755)"
            )
    return problems


def _bind_destination(entry: str) -> str:
    """``[-+]source[:destination[:options]]`` as ``systemctl show`` prints BindPaths."""
    parts = entry.lstrip("-+").split(":")
    return parts[1] if len(parts) > 1 and parts[1] else parts[0]


def hidden_path_problems(props: Mapping[str, str | None], paths: Sequence[str]) -> list[str]:
    """Needed paths the sandbox replaces with an empty tree and no bind mount brings back.

    ``TemporaryFileSystem=`` and ``ProtectHome=yes|tmpfs`` hide what the host has there
    (``ReadWritePaths=`` does not bring it back). The deepest mount covering a path decides,
    so a ``BindPaths=``/``BindReadOnlyPaths=`` at or below the hiding directory exposes it.
    """
    protect = (props.get("ProtectHome") or "").strip()
    bound = [
        _bind_destination(entry)
        for name in ("BindPaths", "BindReadOnlyPaths")
        for entry in (props.get(name) or "").split()
    ]
    problems = []
    for path in paths:
        hiders: dict[str, str] = {}
        if protect in ("yes", "tmpfs"):
            for base in ("/home", "/root", "/run/user"):
                if _covers(base, path):
                    hiders[base] = f"ProtectHome={protect}"
        for entry in (props.get("TemporaryFileSystem") or "").split():
            base = entry.partition(":")[0]
            if _covers(base, path):
                hiders[base] = f"TemporaryFileSystem={entry}"
        if not hiders:
            continue
        deepest = max(hiders, key=lambda base: len(Path(base).parts))
        depth = len(Path(deepest).parts)
        if any(_covers(dst, path) and len(Path(dst).parts) >= depth for dst in bound):
            continue
        problems.append(f"{path} is hidden by {hiders[deepest]} with no BindPaths")
    return problems


def check_sandbox_needed_paths(config: OpsdConfig, unit: str, runner: Runner) -> Check:
    """The unit's effective properties (drop-ins included) leave the verbs' paths visible.

    Static on purpose: it holds even when the ``systemd-run`` probe cannot run, and it
    covers the runner directory, which the script-chain probe never looks at.
    """
    names = ("ProtectHome", "TemporaryFileSystem", "BindPaths", "BindReadOnlyPaths")
    props = {name: _show(unit, name, runner) for name in names}
    paths = [config.monitoring_script, RUNNER_DIR]
    problems = [
        f"systemctl show {name} failed" for name, value in props.items() if value is None
    ] or hidden_path_problems(props, paths)
    detail = "apply-monitoring.sh and the runner directory are visible to the unit"
    if problems:
        hint = f"look for a drop-in: systemctl cat {unit}; docs/ops/ops-request-queue.md 7.1"
        detail = f"{'; '.join(problems)} ({hint})"
    return Check(
        "sandbox_needed_paths", not problems, detail, {"paths": paths, "properties": props}
    )


def script_chain_report(
    config_path: Path,
    *,
    trusted_uids: Sequence[int] = (0,),
    ceiling: Path = Path("/"),
) -> dict[str, Any]:
    """Run the runner's own trust check on apply-monitoring.sh in *this* mount namespace.

    ``hardshell opsd check-script-chain`` prints this; ``check_sandbox_script_chain`` runs
    it under ``systemd-run`` with the unit's sandbox properties. Same function as the
    runner uses, no second implementation.
    """
    config = load_opsd_config(config_path, trusted_uids=trusted_uids)
    owners = set(trusted_uids) | resolve_uids(config.script_owner_users)
    fault = untrusted_component(config.monitoring_script, owners, ceiling=ceiling)
    return {
        "script": config.monitoring_script,
        "trusted": fault is None,
        "message": None if fault is None else fault[0],
        "untrusted": None if fault is None else fault[1],
    }


def _probe_report(rc: int, out: str) -> dict[str, Any] | None:
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                data = json.loads(line)
            except ValueError:
                return None
            if isinstance(data, dict) and isinstance(data.get("trusted"), bool):
                return data
            return None
    return None


def check_sandbox_script_chain(
    config: OpsdConfig,
    config_path: Path,
    unit: str,
    runner: Runner,
    *,
    python: str | None = None,
) -> Check:
    """The script chain is still trusted *inside the unit's sandbox*, not only on the host.

    The host's real directories can pass while the sandbox presents others (``ProtectHome=tmpfs``
    makes /home a 1777 tmpfs), which the runner would refuse on every request. Two layers:
    the unit's effective properties are checked for known-bad combinations, and the runner's
    trust check is run for real under ``systemd-run`` with those properties (a transient,
    sandboxed, short-lived root process; it reads and writes nothing).
    """
    props = {p: _show(unit, p, runner) for p in SANDBOX_PROPS}
    script = config.monitoring_script
    static = home_sandbox_problems(props, script)
    observed: dict[str, Any] = {"script": script, "properties": props}
    argv = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect"]
    for name in SANDBOX_PROPS:
        if props[name]:
            argv += ["-p", f"{name}={props[name]}"]
    argv += [
        python or sys.executable,
        "-I",
        "-m",
        "hardshell",
        "opsd",
        "check-script-chain",
        "--config",
        str(config_path),
    ]
    rc, out = runner(argv)
    report = _probe_report(rc, out)
    observed["probe_exit_code"] = rc
    if report is None:
        # The probe itself could not run (no systemd-run, unparseable property, ...). The
        # static rules still catch the known-bad combination; say plainly what was skipped.
        note = f"probe under systemd-run did not run (exit {rc}); static check only"
        observed["probe"] = "unavailable"
        return Check(
            "sandbox_script_chain",
            not static,
            "; ".join(static) or f"no known-bad /home sandbox settings ({note})",
            observed,
        )
    observed["probe"] = report
    if report["trusted"]:
        return Check(
            "sandbox_script_chain",
            True,
            f"{script} and its parents are trusted inside the unit's sandbox",
            observed,
        )
    detail = f"inside the sandbox: {report.get('message')}"
    return Check("sandbox_script_chain", False, "; ".join([detail, *static]), observed)


def _default_group_name(gid: int) -> str:
    import grp

    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _id_set(field: str) -> set[int]:
    return {int(tok) for tok in field.split() if tok.isdigit()}


def check_running_account_groups(
    runner: Runner,
    proc: Path | None = None,
    *,
    unit: str = ORCA_SERVER_UNIT,
    group_name: Callable[[int], str] | None = None,
) -> Check:
    """Warn when the running main process does not have the account's groups.

    The expected set is ``id -G`` of the unit's ``User`` (primary and
    supplementary). It is not a hardcoded list: a group added by another
    procedure, such as ``nexus-outcome``, counts the same as ``hardshell-ops-req``.
    ``/proc/<pid>/status`` ``Groups`` is the supplementary list from process
    start; ``Gid`` is included so a kernel that omits the primary group from
    ``Groups`` does not look like drift. ``id`` and ``sudo -u`` start a new
    process and are not this check.

    Drift is a warning. The receipt still passes: restarting the fleet
    controller is an owner decision, and this check must not fail an opsd
    install that is otherwise sound.
    """
    name_of = group_name or _default_group_name
    root = proc or Path("/proc")
    user = _show(unit, "User", runner)
    pid_text = _show(unit, "MainPID", runner)
    observed: dict[str, Any] = {"unit": unit, "User": user, "MainPID": pid_text}
    if user is None and pid_text is None:
        return Check(
            "running_groups",
            True,
            f"{unit} is not installed; group drift not checked",
            observed,
        )
    if not user:
        return Check(
            "running_groups",
            True,
            f"warning: {unit} has no User; group drift not checked",
            observed,
        )
    rc, out = runner(["id", "-G", user])
    if rc != 0 or not out.strip():
        return Check(
            "running_groups",
            True,
            f"warning: cannot read groups of {user}",
            observed,
        )
    expected = _id_set(out)
    observed["account_groups"] = sorted(name_of(gid) for gid in expected)
    pid = int(pid_text) if pid_text and pid_text.isdigit() else 0
    if pid <= 0:
        return Check(
            "running_groups",
            True,
            f"warning: {unit} is not running; live groups were not compared",
            observed,
        )
    try:
        status = (root / str(pid) / "status").read_text()
    except OSError as exc:
        return Check(
            "running_groups",
            True,
            f"warning: cannot read process status ({type(exc).__name__})",
            observed,
        )
    fields = {}
    for line in status.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key] = value.strip()
    # Groups is the supplementary set captured at start. Union Gid so the
    # primary group is not reported missing when the kernel leaves it out.
    actual = _id_set(fields.get("Groups", "")) | _id_set(fields.get("Gid", ""))
    observed["process_groups"] = sorted(name_of(gid) for gid in actual)
    missing = sorted(name_of(gid) for gid in expected - actual)
    extra = sorted(name_of(gid) for gid in actual - expected)
    observed["missing_from_process"] = missing
    observed["extra_in_process"] = extra
    if not missing and not extra:
        return Check(
            "running_groups",
            True,
            f"running groups match account {user}",
            observed,
        )
    parts = [f"warning: {unit} main process groups differ from account {user}"]
    if missing:
        parts.append("missing in the process: " + ", ".join(missing))
    if extra:
        parts.append("only in the process: " + ", ".join(extra))
    parts.append(
        "restart the service after the owner approves, then compare again; "
        "id and sudo -u do not show the running process"
    )
    return Check("running_groups", True, "; ".join(parts), observed)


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
        check_running_account_groups(runner),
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
            check_sandbox_needed_paths(config, unit, runner),
            check_sandbox_script_chain(config, config_path, unit, runner),
        ]
    ok = all(c.ok for c in checks)
    warnings = [c.detail for c in checks if c.detail.startswith("warning:")]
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
        "warnings": warnings,
        "checks": [c.as_dict() for c in checks],
    }
