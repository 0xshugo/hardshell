"""hardshell-drop sftp delivery account, chroot layout and spool retention (Refs #23)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path

import pytest

from hardshell.broker.drop import (
    CHROOT,
    EXPECTED_SSHD,
    FORCE_COMMAND,
    MOUNT_UNIT,
    RETENTION_DIRS,
    SFTP_UMASK,
    Account,
    DropHost,
    check_authorized_keys,
    check_drop_account,
    check_drop_chroot,
    check_drop_inert,
    check_retention,
    check_sshd_effective,
    drop_checks,
    parse_sshd_t,
    parse_tmpfiles,
    render_sshd_dropin,
    split_key_options,
)

ROOT = Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "operations" / "systemd"
DROPIN = ROOT / "operations" / "ssh" / "sshd_config.d" / "60-hardshell-drop.conf"
DROP_SYSUSERS = SYSTEMD / "hardshell-drop.sysusers"
DROP_TMPFILES = SYSTEMD / "hardshell-drop.tmpfiles"
DROP_MOUNT = SYSTEMD / "hardshell-drop-inbox.mount"
BROKER_TMPFILES = SYSTEMD / "hardshell-broker.tmpfiles"
INSTALL = ROOT / "operations" / "install-hardshell-broker.sh"
# Real `sshd -T -C user=hardshell-drop` output (OpenSSH 9.6p1) for a config that
# includes the shipped drop-in and sets PasswordAuthentication/X11Forwarding yes globally.
SSHD_T = (ROOT / "tests" / "fixtures" / "sshd-T-hardshell-drop.txt").read_text()
SPOOL = Path("/var/spool/hardshell-broker")
UID = os.getuid()


class Runner:
    def __init__(self, sshd_t: str = SSHD_T, rc: int = 0, timer: str = "active") -> None:
        self.sshd_t = sshd_t
        self.rc = rc
        self.timer = timer
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> tuple[int, str]:
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] == "sshd":
            return self.rc, self.sshd_t
        if argv == [
            "systemctl",
            "show",
            "--value",
            "-p",
            "ActiveState",
            "systemd-tmpfiles-clean.timer",
        ]:
            return 0, self.timer + "\n"
        raise AssertionError(argv)


def with_setting(key: str, value: str) -> str:
    lines = [ln for ln in SSHD_T.splitlines() if ln.split(" ", 1)[0] != key]
    return "\n".join([*lines, f"{key} {value}"]) + "\n"


# ------------------------------------------------------------ config generation
def test_shipped_sshd_dropin_is_the_generated_one():
    assert DROPIN.read_text() == render_sshd_dropin()


def test_sshd_dropin_confines_the_drop_user():
    lines = [ln.strip() for ln in DROPIN.read_text().splitlines() if ln and not ln.startswith("#")]
    assert lines[0] == "Match User hardshell-drop"
    # The Match block is closed so nothing after this file inherits it.
    assert lines[-1] == "Match all"
    body = dict(ln.split(" ", 1) for ln in lines[1:-1])
    assert body["ForceCommand"].startswith("internal-sftp -u ")
    assert body["ChrootDirectory"] == "/var/lib/hardshell-drop"
    assert body["AuthorizedKeysFile"] == "/etc/ssh/hardshell-drop/authorized_keys"
    assert body["AuthenticationMethods"] == "publickey"
    assert body["PasswordAuthentication"] == "no"
    for key in (
        "AllowTcpForwarding",
        "X11Forwarding",
        "PermitTTY",
        "PermitTunnel",
        "AllowAgentForwarding",
        "AllowStreamLocalForwarding",
    ):
        assert body[key] == "no", key


def test_umask_keeps_other_read_for_the_broker_and_strips_writes():
    umask = int(SFTP_UMASK, 8)
    # The broker owns the inbox, not the file, and is in neither of the deliverer's
    # groups: it reads uploads through the "other" bits.
    assert 0o644 & ~umask == 0o644
    assert 0o666 & ~umask == 0o644
    assert umask & 0o022 == 0o022 and umask & 0o011 == 0o011
    assert f"-u {SFTP_UMASK}" in FORCE_COMMAND and "-d /inbox" in FORCE_COMMAND


def test_drop_sysusers_makes_a_nologin_system_user_in_the_drop_group_only():
    lines = [ln for ln in DROP_SYSUSERS.read_text().splitlines() if ln and ln[0] != "#"]
    assert lines == [
        "g hardshell-broker-drop -",
        'u hardshell-drop - "Hardshell signed-plan drop (sftp only)" / /usr/sbin/nologin',
        "m hardshell-drop hardshell-broker-drop",
    ]
    assert "shugo" not in DROP_SYSUSERS.read_text()


def test_drop_tmpfiles_never_touches_the_mount_point():
    entries = parse_tmpfiles(DROP_TMPFILES.read_text())
    assert entries["/var/lib/hardshell-drop"] == ["d", "0755", "root", "root", "-"]
    assert entries["/etc/ssh/hardshell-drop"] == ["d", "0755", "root", "root", "-"]
    # "f" creates an empty file once and never truncates an enrolled key.
    assert entries["/etc/ssh/hardshell-drop/authorized_keys"] == ["f", "0644", "root", "root", "-"]
    # A "d" line on the mount point would chown/chmod the real broker inbox.
    assert "/var/lib/hardshell-drop/inbox" not in entries


def test_bind_mount_unit_matches_its_escaped_name():
    text = DROP_MOUNT.read_text()
    assert "What=/var/spool/hardshell-broker/inbox" in text
    assert "Where=/var/lib/hardshell-drop/inbox" in text
    assert "Options=bind,nosuid,nodev,noexec" in text
    where = "/var/lib/hardshell-drop/inbox"
    escaped = where.strip("/").replace("-", "\\x2d").replace("/", "-") + ".mount"
    assert MOUNT_UNIT == escaped
    assert str(CHROOT / "inbox") == where


def test_retention_rule_covers_outcome_dirs_only():
    entries = parse_tmpfiles(BROKER_TMPFILES.read_text())
    for name in RETENTION_DIRS:
        assert entries[f"{SPOOL}/{name}"][4] == "90d", name
    for name in ("inbox", "work", "deferred"):
        assert entries[f"{SPOOL}/{name}"][4] == "-", name


# --------------------------------------------------------------- sshd -T parsing
def test_parse_sshd_t_keeps_repeated_keywords():
    parsed = parse_sshd_t("ForceCommand internal-sftp -u 0033\nhostkey /a\nhostkey /b\n\n")
    assert parsed == {"forcecommand": ["internal-sftp -u 0033"], "hostkey": ["/a", "/b"]}


def test_sshd_effective_passes_on_real_output():
    runner = Runner()
    check = check_sshd_effective(runner)
    assert check.ok, check.detail
    assert runner.calls == [["sshd", "-T", "-C", "user=hardshell-drop"]]
    assert check.observed["forcecommand"] == FORCE_COMMAND
    assert check.observed["usepam"] == "yes"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("forcecommand", "none"),
        ("chrootdirectory", "none"),
        ("passwordauthentication", "yes"),
        ("authenticationmethods", "any"),
        ("permittty", "yes"),
        ("allowtcpforwarding", "yes"),
        ("x11forwarding", "yes"),
        ("authorizedkeysfile", ".ssh/authorized_keys .ssh/authorized_keys2"),
    ],
)
def test_sshd_effective_flags_each_wrong_value(key, value):
    check = check_sshd_effective(Runner(with_setting(key, value)))
    assert not check.ok and key in check.detail


def test_sshd_effective_fails_when_the_dropin_is_not_included():
    # Without the drop-in sshd falls back to its defaults.
    missing = "\n".join(
        ln for ln in SSHD_T.splitlines() if not ln.startswith(("forcecommand", "chrootdirectory"))
    )
    assert not check_sshd_effective(Runner(missing)).ok
    assert not check_sshd_effective(Runner("", rc=255)).ok


def test_sshd_effective_respects_allow_and_deny_lists():
    assert not check_sshd_effective(Runner(SSHD_T + "allowusers shugo\n")).ok
    assert check_sshd_effective(Runner(SSHD_T + "allowusers shugo\nallowusers hardshell-*\n")).ok
    assert not check_sshd_effective(Runner(SSHD_T + "denyusers hardshell-drop@*\n")).ok
    assert not check_sshd_effective(Runner(SSHD_T + "allowgroups sudo\n")).ok
    assert check_sshd_effective(Runner(SSHD_T + "allowgroups hardshell-broker-drop\n")).ok


def test_expected_values_are_what_the_dropin_sets():
    for key, value in EXPECTED_SSHD.items():
        assert parse_sshd_t(SSHD_T)[key] == [value], key


# ------------------------------------------------------------------ host checks
@pytest.fixture()
def host():
    root = Path(tempfile.mkdtemp(prefix="hd-"))
    chroot = root / "chroot"
    (chroot / "inbox").mkdir(parents=True)
    chroot.chmod(0o755)
    keys = root / "ssh" / "authorized_keys"
    keys.parent.mkdir()
    keys.parent.chmod(0o755)
    keys.write_text("")
    keys.chmod(0o644)
    shadow = root / "shadow"
    shadow.write_text("root:*:20000::::::\nhardshell-drop:!*:20000::::::\n")
    tmpfiles = root / "hardshell-broker.conf"
    shutil.copy(BROKER_TMPFILES, tmpfiles)
    account = Account(
        990, 990, "/", "/usr/sbin/nologin", "hardshell-drop", ("hardshell-broker-drop",)
    )
    yield DropHost(
        chroot=chroot,
        # Stand-in for the bind mount: the chroot inbox *is* the spool inbox.
        spool_inbox=chroot / "inbox",
        sshd_dropin=root / "60-hardshell-drop.conf",
        authorized_keys=keys,
        sysusers=root / "hardshell-drop.sysusers",
        mount_unit_path=root / MOUNT_UNIT,
        tmpfiles=tmpfiles,
        shadow=shadow,
        root_uid=UID,
        parents_root=chroot,
        account=lambda name: account if name == "hardshell-drop" else None,
    )
    shutil.rmtree(root, ignore_errors=True)


def with_account(host: DropHost, **changes) -> DropHost:
    base = Account(990, 990, "/", "/usr/sbin/nologin", "hardshell-drop", ("hardshell-broker-drop",))
    fields = {**base.__dict__, **changes}
    host.account = lambda name: Account(**fields)
    return host


def test_drop_account_passes_for_a_locked_nologin_system_user(host):
    check = check_drop_account(host)
    assert check.ok, check.detail
    assert check.observed["password"] == "locked, no hash"


@pytest.mark.parametrize(
    "changes",
    [
        {"shell": "/bin/bash"},
        {"uid": 1000},
        {"groups": ("hardshell-broker-drop", "sudo")},
        {"groups": ()},
        {"primary_group": "users"},
    ],
)
def test_drop_account_flags_bad_identity(host, changes):
    assert not check_drop_account(with_account(host, **changes)).ok


@pytest.mark.parametrize("password", ["", "$y$j9T$salt$hash", "!$6$salt$hash"])
def test_drop_account_must_have_no_password(host, password):
    host.shadow.write_text(f"hardshell-drop:{password}:20000::::::\n")
    check = check_drop_account(host)
    assert not check.ok and "password" in check.detail


def test_missing_drop_account_fails(host):
    host.account = lambda name: None
    assert not check_drop_account(host).ok


def test_chroot_holds_only_the_bind_mounted_inbox(host):
    check = check_drop_chroot(host, host.spool_inbox)
    assert check.ok, check.detail
    assert check.observed["bind_mounted"] is True


def test_chroot_without_the_bind_mount_fails(host):
    elsewhere = host.chroot.parent / "spool-inbox"
    elsewhere.mkdir()
    check = check_drop_chroot(host, elsewhere)
    assert not check.ok and "bind mount" in check.detail


def test_chroot_must_be_root_only_and_hold_nothing_else(host):
    (host.chroot / "stray").write_text("x")
    assert not check_drop_chroot(host, host.spool_inbox).ok
    (host.chroot / "stray").unlink()
    host.chroot.chmod(0o775)
    assert not check_drop_chroot(host, host.spool_inbox).ok


def test_chroot_inbox_symlink_is_not_a_bind_mount(host):
    target = host.chroot.parent / "spool-inbox"
    target.mkdir()
    (host.chroot / "inbox").rmdir()
    (host.chroot / "inbox").symlink_to(target)
    assert not check_drop_chroot(host, target).ok


def test_empty_key_file_is_inert_and_passes(host):
    check = check_authorized_keys(host)
    assert check.ok and check.observed["keys"] == 0 and "inert" in check.detail


def test_keys_must_be_restricted_and_pinned(host):
    good = 'restrict,from="100.64.0.0/10,10.0.0.1" ssh-ed25519 AAAAC3Nz relay\n'
    host.authorized_keys.write_text("# relay\n" + good)
    check = check_authorized_keys(host)
    assert check.ok and check.observed["keys"] == 1
    host.authorized_keys.write_text(good + "ssh-ed25519 AAAAC3Nz bare\n")
    assert "line 2" in check_authorized_keys(host).detail
    host.authorized_keys.write_text('from="10.0.0.1" ssh-ed25519 AAAA x\n')
    assert "restrict" in check_authorized_keys(host).detail
    host.authorized_keys.write_text("restrict ssh-ed25519 AAAA x\n")
    assert "from=" in check_authorized_keys(host).detail


def test_key_file_must_be_root_owned_and_not_writable(host):
    host.authorized_keys.chmod(0o664)
    assert not check_authorized_keys(host).ok
    host.authorized_keys.chmod(0o644)
    host.authorized_keys.parent.chmod(0o775)
    assert not check_authorized_keys(host).ok


def test_split_key_options_respects_quotes():
    options, rest = split_key_options(
        'restrict,from="1.2.3.4,5.6.7.8",command="internal-sftp -u 0033" ssh-ed25519 AAAA c'
    )
    assert options == ["restrict", 'from="1.2.3.4,5.6.7.8"', 'command="internal-sftp -u 0033"']
    assert rest == "ssh-ed25519 AAAA c"
    assert split_key_options("ssh-ed25519 AAAA c") == ([], "ssh-ed25519 AAAA c")


def test_inert_check_wants_nothing_installed(host):
    host.account = lambda name: None
    assert check_drop_inert(host).ok
    host.sshd_dropin.write_text("Match User hardshell-drop\n")
    check = check_drop_inert(host)
    assert not check.ok and "partially enabled" in check.detail
    host.sshd_dropin.unlink()
    host.account = lambda name: Account(990, 990, "/", "/usr/sbin/nologin", "x", ())
    assert not check_drop_inert(host).ok


def test_retention_check(host):
    assert check_retention(SPOOL, host, Runner()).ok
    assert not check_retention(SPOOL, host, Runner(timer="inactive")).ok
    host.tmpfiles.write_text(
        host.tmpfiles.read_text().replace(
            "hardshell-broker/inbox           1730 hardshell-broker hardshell-broker-drop -",
            "hardshell-broker/inbox           1730 hardshell-broker hardshell-broker-drop 1d",
        )
    )
    check = check_retention(SPOOL, host, Runner())
    assert not check.ok and "inbox" in check.detail
    host.tmpfiles.unlink()
    assert not check_retention(SPOOL, host, Runner()).ok


def test_drop_checks_enabled_all_pass(host):
    checks = drop_checks(host.spool_inbox, host, Runner(), enabled=True)
    assert [c.name for c in checks] == [
        "drop_account",
        "drop_sshd",
        "drop_chroot",
        "drop_authorized_keys",
    ]
    assert all(c.ok for c in checks), [c.detail for c in checks if not c.ok]


# --------------------------------------------------------------------- installer
def _install(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(INSTALL), *args],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_default_install_leaves_the_drop_account_out():
    res = _install("--dry-run")
    assert res.returncode == 0, res.stderr
    assert "6-9. delivery account hardshell-drop: skipped" in res.stdout
    for absent in ("hardshell-drop.conf", "sshd", "60-hardshell-drop", "x2ddrop"):
        assert not [
            ln for ln in res.stdout.splitlines() if ln.startswith("[dry-run]") and absent in ln
        ]


def test_enable_drop_dry_run_shows_every_step_and_tests_sshd_before_reload():
    res = _install("--enable-drop", "--dry-run")
    assert res.returncode == 0, res.stderr
    lines = res.stdout.splitlines()
    for n in range(10):
        assert any(ln.startswith(f"==> {n}.") for ln in lines), n
    runs = [ln for ln in lines if ln.startswith("[dry-run]")]
    assert "[dry-run] systemd-sysusers /etc/sysusers.d/hardshell-drop.conf" in runs
    assert "[dry-run] systemd-tmpfiles --create /etc/tmpfiles.d/hardshell-drop.conf" in runs
    assert any("enable --now var-lib-hardshell" in ln for ln in runs)
    install_at = runs.index(
        f"[dry-run] install -m 0644 -o root -g root {DROPIN} "
        "/etc/ssh/sshd_config.d/60-hardshell-drop.conf"
    )
    test_at = runs.index("[dry-run] sshd -t")
    reload_at = runs.index("[dry-run] systemctl try-reload-or-restart ssh.service")
    assert install_at < test_at < reload_at
    # No key is ever written by the installer.
    assert not [ln for ln in runs if "authorized_keys" in ln and "tee" in ln]


def test_verify_passes_the_drop_flag_through():
    out = _install("--verify", "--dry-run").stdout
    assert out.rstrip().endswith("--no-drop")
    out = _install("--verify", "--enable-drop", "--dry-run").stdout
    assert out.rstrip().endswith("--drop")
    assert "sshd -T -C user=hardshell-drop" in out
    assert (
        "ssh.service" in _install("--enable-drop", "--dry-run", "--sshd-unit", "ssh.service").stdout
    )
    assert (
        "sshd.service"
        in _install("--enable-drop", "--dry-run", "--sshd-unit", "sshd.service").stdout
    )
