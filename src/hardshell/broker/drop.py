"""SSH/sftp delivery account ``hardshell-drop`` and spool retention (docs/hcap-broker.md §4).

Signed plans reach the broker by sftp push to the non-login system account
``hardshell-drop``. sshd confines it to ``internal-sftp`` inside a root-owned chroot
(``/var/lib/hardshell-drop``) whose only entry is a bind mount of the broker inbox:

    /var/lib/hardshell-drop          root:root 0755, the ChrootDirectory (no g/o write)
    /var/lib/hardshell-drop/inbox    bind mount of /var/spool/hardshell-broker/inbox
                                     (1730 hardshell-broker:hardshell-broker-drop)

The broker never touches the chroot path. It claims files by renaming them from
``/var/spool/hardshell-broker/inbox`` to ``.../work`` on the same mount, so its
private rename model is unchanged.

This module is the single source for the sshd drop-in (``render_sshd_dropin``) and
the values ``--verify`` expects from ``sshd -T -C user=hardshell-drop``. It also holds
the read-only drop and retention checks for the broker hardening receipt.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hardshell.broker.inbox import DEFAULT_DROP_USER, DROP_GROUP, SYSTEM_UID_MAX
from hardshell.executor.hardening import Check, Runner, _show

DROP_USER = DEFAULT_DROP_USER
CHROOT = Path("/var/lib/hardshell-drop")
CHROOT_INBOX = CHROOT / "inbox"
SSHD_DROPIN = Path("/etc/ssh/sshd_config.d/60-hardshell-drop.conf")
AUTHORIZED_KEYS = Path("/etc/ssh/hardshell-drop/authorized_keys")
SYSUSERS = Path("/etc/sysusers.d/hardshell-drop.conf")
BROKER_TMPFILES = Path("/etc/tmpfiles.d/hardshell-broker.conf")
# systemd-escape --path --suffix=mount /var/lib/hardshell-drop/inbox
MOUNT_UNIT = "var-lib-hardshell\\x2ddrop-inbox.mount"
MOUNT_UNIT_PATH = Path("/etc/systemd/system") / MOUNT_UNIT
TMPFILES_CLEAN_TIMER = "systemd-tmpfiles-clean.timer"

# The broker reads an uploaded file as "other": it owns the inbox directory, not the
# file, and is in neither of the deliverer's groups. So the umask must keep o+r.
# 0033 turns a 0644/0666 upload into 0644 and strips every write/exec bit for
# group and other. Other users still cannot reach the file: the inbox is 1730 and
# the spool root 0710, so only the broker and the drop group can traverse them.
# (0007 would strip o+r and every delivery would be quarantined as "unreadable".)
SFTP_UMASK = "0033"
FORCE_COMMAND = f"internal-sftp -u {SFTP_UMASK} -l INFO -d /inbox"
NOLOGIN_SHELLS = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"})

# (keyword, value) in file order. Every keyword is valid inside a Match block.
SSHD_SETTINGS: tuple[tuple[str, str], ...] = (
    ("ForceCommand", FORCE_COMMAND),
    ("ChrootDirectory", str(CHROOT)),
    ("AuthorizedKeysFile", str(AUTHORIZED_KEYS)),
    ("AuthorizedKeysCommand", "none"),
    ("AuthenticationMethods", "publickey"),
    ("PubkeyAuthentication", "yes"),
    ("PasswordAuthentication", "no"),
    ("KbdInteractiveAuthentication", "no"),
    ("PermitTTY", "no"),
    ("PermitTunnel", "no"),
    ("PermitUserRC", "no"),
    ("X11Forwarding", "no"),
    ("AllowTcpForwarding", "no"),
    ("AllowAgentForwarding", "no"),
    ("AllowStreamLocalForwarding", "no"),
    ("GatewayPorts", "no"),
    ("DisableForwarding", "yes"),
)
# What `sshd -T -C user=hardshell-drop` must print (keys are lower-cased there).
EXPECTED_SSHD: dict[str, str] = {
    key.lower(): value for key, value in SSHD_SETTINGS if key != "KbdInteractiveAuthentication"
}

RETENTION_AGE = "90d"
RETENTION_DIRS = ("done", "rejected", "quarantine")
# Never aged out: undelivered or in-flight files.
NO_RETENTION_DIRS = ("inbox", "work", "deferred")


def render_sshd_dropin() -> str:
    """The sshd drop-in shipped as operations/ssh/sshd_config.d/60-hardshell-drop.conf."""
    lines = [
        "# /etc/ssh/sshd_config.d/60-hardshell-drop.conf",
        "# Generated from src/hardshell/broker/drop.py (render_sshd_dropin); keep in sync.",
        "# Installed only by `install-hardshell-broker.sh --enable-drop` (sshd -t before reload).",
        "#",
        f"# {DROP_USER}: sftp-only courier for signed HCAP plans (docs/hcap-broker.md §4).",
        f"# Chroot {CHROOT} is root-owned and holds only the bind-mounted broker inbox",
        f"# (1730 hardshell-broker:{DROP_GROUP}): create files, never list or read back.",
        f"# umask {SFTP_UMASK}: the broker reads uploads as 'other', so o+r must survive.",
        f"# Keys: root-owned {AUTHORIZED_KEYS}, one line per relay key, each with",
        '#   restrict,from="<relay address>" ssh-ed25519 AAAA... <comment>',
        f"Match User {DROP_USER}",
    ]
    lines += [f"    {key} {value}" for key, value in SSHD_SETTINGS]
    lines += [
        "# Close the Match block so nothing included after this file inherits it.",
        "Match all",
    ]
    return "\n".join(lines) + "\n"


def parse_sshd_t(output: str) -> dict[str, list[str]]:
    """``sshd -T`` prints one ``keyword value...`` per line; some keywords repeat."""
    found: dict[str, list[str]] = {}
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        found.setdefault(parts[0].lower(), []).append(parts[1] if len(parts) > 1 else "")
    return found


def _user_listed(patterns: list[str], user: str) -> bool:
    from fnmatch import fnmatchcase

    names = [p.split("@", 1)[0] for value in patterns for p in value.split()]
    return any(fnmatchcase(user, name) for name in names)


def check_sshd_effective(runner: Runner) -> Check:
    """Effective sshd settings for the drop account, as sshd itself resolves them."""
    rc, out = runner(["sshd", "-T", "-C", f"user={DROP_USER}"])
    if rc != 0:
        return Check(
            "drop_sshd",
            False,
            f"sshd -T failed (exit {rc}); config invalid or sshd missing",
            {"exit_code": rc},
        )
    effective = parse_sshd_t(out)
    observed: dict[str, Any] = {key: " ".join(effective.get(key, [])) for key in EXPECTED_SSHD}
    problems = []
    for key, want in EXPECTED_SSHD.items():
        got = effective.get(key)
        if got is None or got[-1] != want:
            problems.append(f"{key}={observed[key]!r} != {want!r}")
    if "allowusers" in effective and not _user_listed(effective["allowusers"], DROP_USER):
        problems.append(f"AllowUsers excludes {DROP_USER}")
    if "denyusers" in effective and _user_listed(effective["denyusers"], DROP_USER):
        problems.append(f"DenyUsers lists {DROP_USER}")
    if "allowgroups" in effective and not any(
        _user_listed(effective["allowgroups"], g) for g in (DROP_USER, DROP_GROUP)
    ):
        problems.append(f"AllowGroups excludes {DROP_USER}")
    observed["usepam"] = " ".join(effective.get("usepam", []))
    return Check(
        "drop_sshd",
        not problems,
        "; ".join(problems) or f"sshd -T -C user={DROP_USER}: sftp-only, chrooted, publickey only",
        observed,
    )


# ------------------------------------------------------------------ account
@dataclass(frozen=True)
class Account:
    uid: int
    gid: int
    home: str
    shell: str
    primary_group: str
    groups: tuple[str, ...]  # supplementary group names


def system_account(name: str) -> Account | None:
    import grp
    import pwd

    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return None
    try:
        primary = grp.getgrgid(entry.pw_gid).gr_name
    except KeyError:
        primary = str(entry.pw_gid)
    groups = tuple(sorted(g.gr_name for g in grp.getgrall() if name in g.gr_mem))
    return Account(entry.pw_uid, entry.pw_gid, entry.pw_dir, entry.pw_shell, primary, groups)


def shadow_password(name: str, path: Path) -> str | None:
    """The password field from /etc/shadow (root only); None if the user is absent."""
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            fields = line.rstrip("\n").split(":")
            if len(fields) > 1 and fields[0] == name:
                return fields[1]
    return None


def _no_password(value: str) -> bool:
    # "!", "*", "!*", "!!": locked with no hash. Empty would mean "no password needed".
    return bool(re.fullmatch(r"[!*]+", value))


@dataclass
class DropHost:
    """Host paths and lookups for the drop checks, injectable for tests."""

    chroot: Path = CHROOT
    spool_inbox: Path | None = None  # defaults to the broker config's inbox
    sshd_dropin: Path = SSHD_DROPIN
    authorized_keys: Path = AUTHORIZED_KEYS
    sysusers: Path = SYSUSERS
    mount_unit_path: Path = MOUNT_UNIT_PATH
    tmpfiles: Path = BROKER_TMPFILES
    shadow: Path = Path("/etc/shadow")
    root_uid: int = 0
    # Highest directory whose ownership is checked for the chroot (sshd checks up to /).
    parents_root: Path = Path("/")
    account: Callable[[str], Account | None] = field(default=system_account)


def check_drop_account(host: DropHost) -> Check:
    account = host.account(DROP_USER)
    if account is None:
        return Check("drop_account", False, f"user {DROP_USER} does not exist", {})
    observed: dict[str, Any] = {
        "uid": account.uid,
        "shell": account.shell,
        "home": account.home,
        "primary_group": account.primary_group,
        "groups": list(account.groups),
    }
    problems = []
    if not 0 < account.uid <= SYSTEM_UID_MAX:
        problems.append(f"uid {account.uid} is not a system account")
    if account.shell not in NOLOGIN_SHELLS:
        problems.append(f"shell {account.shell!r} is a login shell")
    if list(account.groups) != [DROP_GROUP]:
        problems.append(f"supplementary groups {list(account.groups)} != [{DROP_GROUP!r}]")
    if account.primary_group not in (DROP_USER, DROP_GROUP):
        problems.append(f"primary group {account.primary_group!r} is shared")
    try:
        password = shadow_password(DROP_USER, host.shadow)
    except OSError as exc:
        problems.append(f"cannot read {host.shadow} ({type(exc).__name__})")
        password = None
    else:
        if password is None:
            problems.append(f"{DROP_USER} has no shadow entry")
        elif not _no_password(password):
            problems.append(f"{DROP_USER} has a password (or an empty one)")
        observed["password"] = "locked, no hash" if password and _no_password(password) else "set"
    return Check(
        "drop_account",
        not problems,
        "; ".join(problems) or f"{DROP_USER}: system uid, nologin, no password, {DROP_GROUP} only",
        observed,
    )


def _root_dir_problem(path: Path, root_uid: int) -> str | None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"{path}: cannot inspect ({type(exc).__name__})"
    if not stat.S_ISDIR(info.st_mode):
        return f"{path}: not a directory (or a symlink)"
    if info.st_uid != root_uid or info.st_mode & 0o022:
        return f"{path}: must be root-owned and not group/other writable"
    return None


def check_drop_chroot(host: DropHost, spool_inbox: Path) -> Check:
    """sshd's chroot rules, and the bind mount really showing the broker inbox."""
    problems = []
    chain = [host.chroot, *host.chroot.parents]
    for path in chain:
        problem = _root_dir_problem(path, host.root_uid)
        if problem:
            problems.append(problem)
        if path == host.parents_root:
            break
    observed: dict[str, Any] = {"chroot": str(host.chroot), "spool_inbox": str(spool_inbox)}
    try:
        entries = sorted(os.listdir(host.chroot))
    except OSError as exc:
        entries = []
        problems.append(f"cannot list {host.chroot} ({type(exc).__name__})")
    observed["entries"] = entries
    if entries and entries != ["inbox"]:
        problems.append(f"chroot holds {entries}, want only ['inbox']")
    try:
        # lstat on both: a mount point reports the mounted directory, a symlink does not.
        inner = os.lstat(host.chroot / "inbox")
        outer = os.lstat(spool_inbox)
    except OSError as exc:
        problems.append(f"inbox mount uninspectable ({type(exc).__name__})")
    else:
        same = (inner.st_dev, inner.st_ino) == (outer.st_dev, outer.st_ino)
        observed["bind_mounted"] = same
        if not same:
            problems.append(f"{host.chroot / 'inbox'} is not a bind mount of {spool_inbox}")
    return Check(
        "drop_chroot",
        not problems,
        "; ".join(problems) or f"{host.chroot} root-owned, holds only the bind-mounted inbox",
        observed,
    )


_KEY_TYPE = re.compile(r"^(ssh-|ecdsa-|sk-)")


def split_key_options(line: str) -> tuple[list[str], str]:
    """Split an authorized_keys line into its options and the rest (quotes respected)."""
    line = line.strip()
    if _KEY_TYPE.match(line):
        return [], line
    options: list[str] = []
    current: list[str] = []
    quoted = False
    rest = ""
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif not quoted and char in " \t":
            rest = line[index + 1 :].strip()
            break
        elif not quoted and char == ",":
            options.append("".join(current))
            current = []
            continue
        current.append(char)
    options.append("".join(current))
    return [o for o in options if o], rest


def check_authorized_keys(host: DropHost) -> Check:
    """Root-owned key file; every key restricted and pinned to a source address."""
    path = host.authorized_keys
    problems = []
    for item, want_dir in ((path.parent, True), (path, False)):
        try:
            info = os.lstat(item)
        except OSError as exc:
            problems.append(f"{item}: cannot inspect ({type(exc).__name__})")
            continue
        kind_ok = stat.S_ISDIR(info.st_mode) if want_dir else stat.S_ISREG(info.st_mode)
        if not kind_ok:
            problems.append(f"{item}: wrong file type (or a symlink)")
        if info.st_uid != host.root_uid or info.st_mode & 0o022:
            problems.append(f"{item}: must be root-owned and not group/other writable")
    keys = 0
    if not problems:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"cannot read {path} ({type(exc).__name__})")
            text = ""
        for number, raw in enumerate(text.splitlines(), 1):
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            keys += 1
            options, _ = split_key_options(raw)
            names = {o.split("=", 1)[0].lower() for o in options}
            if "restrict" not in names:
                problems.append(f"line {number}: key without 'restrict'")
            if "from" not in names:
                problems.append(f'line {number}: key without from="..."')
    detail = "; ".join(problems) or (
        f"{keys} restricted key(s)" if keys else "no key yet: nobody can log in (inert)"
    )
    return Check("drop_authorized_keys", not problems, detail, {"path": str(path), "keys": keys})


def check_drop_inert(host: DropHost) -> Check:
    """Without --enable-drop nothing of the drop account may exist (no half install)."""
    present = []
    if host.account(DROP_USER) is not None:
        present.append(f"user {DROP_USER}")
    for path in (host.sshd_dropin, host.sysusers, host.mount_unit_path):
        if os.path.lexists(path):
            present.append(str(path))
    if present:
        detail = (
            f"partially enabled: {', '.join(present)} "
            "(verify with --enable-drop, or roll the drop account back)"
        )
    else:
        detail = "drop delivery not enabled (inert): no account, no sshd drop-in"
    return Check("drop_account", not present, detail, {"enabled": False, "present": present})


# ---------------------------------------------------------------- retention
def parse_tmpfiles(text: str) -> dict[str, list[str]]:
    """path -> [type, mode, user, group, age] for each tmpfiles.d line."""
    entries: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        cols = parts[:1] + parts[2:6]
        cols += ["-"] * (5 - len(cols))
        entries[parts[1]] = cols
    return entries


def check_retention(spool_dir: Path, host: DropHost, runner: Runner) -> Check:
    """90-day tmpfiles age on done/rejected/quarantine; never on inbox/work/deferred."""
    try:
        entries = parse_tmpfiles(host.tmpfiles.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        return Check("retention", False, f"cannot read {host.tmpfiles} ({type(exc).__name__})", {})
    problems = []
    observed: dict[str, Any] = {}
    for name in (*RETENTION_DIRS, *NO_RETENTION_DIRS):
        path = str(spool_dir / name)
        entry = entries.get(path)
        age = entry[4] if entry else None
        observed[name] = age
        want = RETENTION_AGE if name in RETENTION_DIRS else "-"
        if entry is None or entry[0] != "d" or age != want:
            problems.append(f"{path}: age {age!r} != {want!r}")
    timer = _show(TMPFILES_CLEAN_TIMER, "ActiveState", runner)
    observed["clean_timer"] = timer
    if timer != "active":
        problems.append(f"{TMPFILES_CLEAN_TIMER} is {timer!r}, so nothing is ever aged out")
    return Check(
        "retention",
        not problems,
        "; ".join(problems)
        or f"done/rejected/quarantine age out after {RETENTION_AGE}; inbox/work/deferred never",
        observed,
    )


def drop_checks(spool_inbox: Path, host: DropHost, runner: Runner, *, enabled: bool) -> list[Check]:
    if not enabled:
        return [check_drop_inert(host)]
    account = check_drop_account(host)
    account.observed["enabled"] = True
    return [
        account,
        check_sshd_effective(runner),
        check_drop_chroot(host, spool_inbox),
        check_authorized_keys(host),
    ]
