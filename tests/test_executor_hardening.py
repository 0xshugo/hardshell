"""Post-install hardening receipt: read-only checks with mocked systemd output."""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from hardshell.executor.daemon import ExecutorDaemonConfig
from hardshell.executor.hardening import (
    CLIENT_GROUP,
    EXEC_USER,
    RECEIPT_SCHEMA,
    Identity,
    build_receipt,
    check_service_user,
    parse_exposure,
    write_receipt,
)

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "operations" / "install-hardshell-executor.sh"
UNIT = "hardshell-executor.service"
SOCKET_UNIT = "hardshell-executor.socket"
BROKER_UID = 991

ANALYZE_OK = """\
  NAME                         DESCRIPTION                                    EXPOSURE
✗ PrivateNetwork=              Service has access to the host's network            0.5
✓ UMask=                       Files created by service are accessible only by ...

→ Overall exposure level for hardshell-executor.service: 1.1 OK 🙂
"""


def analyze(score: str, label: str) -> str:
    return ANALYZE_OK.replace("1.1 OK", f"{score} {label}")


class FakeSystemd:
    def __init__(self, pid: int) -> None:
        self.analyze = ANALYZE_OK
        self.analyze_rc = 0
        self.props = {"User": EXEC_USER, "MainPID": str(pid), "InaccessiblePaths": ""}
        self.socket_props = {
            "LoadState": "loaded",
            "ActiveState": "active",
            "Listen": "",  # filled in by receipt_for with the configured path
            "SocketUser": EXEC_USER,
            "SocketGroup": CLIENT_GROUP,
            "SocketMode": "0660",
            "RemoveOnStop": "yes",
            "Triggers": UNIT,
        }
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> tuple[int, str]:
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["systemd-analyze", "security"]:
            return self.analyze_rc, self.analyze
        if argv[:4] == ["systemctl", "show", "--value", "-p"]:
            if argv[5] == SOCKET_UNIT:
                value = self.socket_props[argv[4]]
                return (1, "") if value is None else (0, value + "\n")
            assert argv[5] == UNIT
            return 0, self.props[argv[4]] + "\n"
        raise AssertionError(f"unexpected command {argv}")


@pytest.fixture()
def host():
    # Short path: AF_UNIX socket paths are limited to ~108 bytes.
    root = Path(tempfile.mkdtemp(prefix="hh-"))
    sock_path = root / "executor.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    os.chmod(sock_path, 0o660)
    proc = root / "proc"
    (proc / "4242").mkdir(parents=True)
    uid = os.getuid()
    (proc / "4242" / "status").write_text(f"Name:\thardshell\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    yield root, sock_path, proc
    server.close()
    shutil.rmtree(root, ignore_errors=True)


def write_config(root: Path, sock_path: Path, **overrides) -> Path:
    values = {"socket_path": sock_path, "socket_group": CLIENT_GROUP}
    values.update(overrides)
    path = root / "executor.json"
    path.write_text(ExecutorDaemonConfig(**values).model_dump_json())
    path.chmod(0o644)
    return path


def identity(members: list[str] | None = None) -> Identity:
    uids = {EXEC_USER: os.getuid(), "hardshell-broker": BROKER_UID}
    gids = {CLIENT_GROUP: os.getgid()}
    return Identity(
        uid_of=uids.__getitem__,
        gid_of=gids.__getitem__,
        group_members=lambda name: list(members if members is not None else ["hardshell-broker"]),
    )


class FakeClock:
    """Monotonic clock that only moves when the code under test sleeps."""

    def __init__(self, on_sleep=None) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []
        self.on_sleep = on_sleep

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep(len(self.sleeps))


def receipt_for(host, systemd: FakeSystemd, *, members=None, clock=None, **config) -> dict:
    root, sock_path, proc = host
    clock = clock or FakeClock()
    if not systemd.socket_props["Listen"]:
        systemd.socket_props["Listen"] = f"{config.get('socket_path', sock_path)} (Stream)"
    return build_receipt(
        config_path=write_config(root, sock_path, **config),
        unit=UNIT,
        socket_unit=SOCKET_UNIT,
        runner=systemd,
        identity=identity(members),
        trusted_uids=(os.getuid(),),
        proc=proc,
        now=datetime(2026, 11, 30, tzinfo=UTC),
        sleep=clock.sleep,
        clock=clock,
    )


def statuses(receipt: dict) -> dict[str, str]:
    return {c["name"]: c["status"] for c in receipt["checks"]}


def test_parse_exposure_takes_the_overall_line():
    assert parse_exposure(ANALYZE_OK) == (1.1, "OK")
    assert parse_exposure(analyze("9.6", "UNSAFE")) == (9.6, "UNSAFE")
    assert parse_exposure("Unit hardshell-executor.service not found.") is None


def test_receipt_passes_on_a_hardened_install(host, tmp_path):
    systemd = FakeSystemd(pid=4242)
    receipt = receipt_for(host, systemd)
    assert statuses(receipt) == {
        "systemd_analyze_security": "pass",
        "socket_unit": "pass",
        "socket": "pass",
        "apply_disabled": "pass",
        "stop_paths": "pass",
        "client_identity": "pass",
        "service_user": "pass",
    }, receipt
    assert receipt["result"] == "pass"
    assert receipt["schema_version"] == RECEIPT_SCHEMA
    assert receipt["generated_at"] == "2026-11-30T00:00:00+00:00"
    analyze_check = receipt["checks"][0]
    assert analyze_check["observed"]["score"] == 1.1
    assert analyze_check["observed"]["label"] == "OK"
    assert analyze_check["observed"]["threshold"] == 2.0
    # Only read-only inspection commands were run.
    assert {tuple(c[:2]) for c in systemd.calls} <= {
        ("systemd-analyze", "security"),
        ("systemctl", "show"),
    }

    out = tmp_path / "receipts" / "hardening-receipt.json"
    write_receipt(receipt, out)
    assert json.loads(out.read_text()) == receipt
    assert stat.S_IMODE(out.stat().st_mode) == 0o640


@pytest.mark.parametrize(
    ("score", "label", "ok"),
    [("2.0", "OK", True), ("0.9", "SAFE", True), ("2.1", "OK", False), ("2.4", "MEDIUM", False)],
)
def test_exposure_threshold(host, score, label, ok):
    systemd = FakeSystemd(pid=4242)
    systemd.analyze = analyze(score, label)
    receipt = receipt_for(host, systemd)
    assert statuses(receipt)["systemd_analyze_security"] == ("pass" if ok else "fail")
    assert receipt["result"] == ("pass" if ok else "fail")


def test_unparsable_analyze_output_fails_closed(host):
    systemd = FakeSystemd(pid=4242)
    systemd.analyze, systemd.analyze_rc = "Failed to connect to bus", 1
    receipt = receipt_for(host, systemd)
    assert statuses(receipt)["systemd_analyze_security"] == "fail"
    assert receipt["result"] == "fail"


def test_apply_enabled_fails(host):
    receipt = receipt_for(host, FakeSystemd(pid=4242), apply_enabled=True)
    assert statuses(receipt)["apply_disabled"] == "fail"
    assert receipt["result"] == "fail"


def test_socket_mode_and_group_are_checked(host):
    _, sock_path, _ = host
    os.chmod(sock_path, 0o666)
    receipt = receipt_for(host, FakeSystemd(pid=4242))
    check = next(c for c in receipt["checks"] if c["name"] == "socket")
    assert check["status"] == "fail" and "0666" in check["detail"]

    os.chmod(sock_path, 0o660)
    receipt = receipt_for(host, FakeSystemd(pid=4242), socket_group=None)
    assert statuses(receipt)["socket"] == "fail"


def test_socket_gid_must_be_the_client_group(host):
    # The 2026-11-29 host failure: socket created by the daemon itself, so it kept
    # the daemon's primary group (hardshell-exec) instead of hardshell-exec-clients.
    root, sock_path, proc = host
    receipt = build_receipt(
        config_path=write_config(root, sock_path),
        unit=UNIT,
        socket_unit=SOCKET_UNIT,
        runner=FakeSystemd(pid=4242),
        identity=Identity(
            uid_of={EXEC_USER: os.getuid(), "hardshell-broker": BROKER_UID}.__getitem__,
            gid_of={CLIENT_GROUP: os.getgid() + 1}.__getitem__,
            group_members=lambda _name: ["hardshell-broker"],
        ),
        trusted_uids=(os.getuid(),),
        proc=proc,
    )
    check = next(c for c in receipt["checks"] if c["name"] == "socket")
    assert check["status"] == "fail"
    assert f"group gid {os.getgid()} != {CLIENT_GROUP}" in check["detail"]
    assert receipt["result"] == "fail"


@pytest.mark.parametrize(
    ("prop", "value", "needle"),
    [
        ("ActiveState", "inactive", "ActiveState"),
        ("LoadState", "not-found", "LoadState"),
        ("SocketGroup", EXEC_USER, "SocketGroup"),
        ("SocketUser", "root", "SocketUser"),
        ("SocketMode", "0666", "SocketMode"),
        ("RemoveOnStop", "no", "RemoveOnStop"),
        ("Listen", "/run/other.sock (Stream)", "Listen"),
        ("Triggers", "", "Triggers"),
        ("SocketGroup", None, "systemctl show failed"),
    ],
)
def test_socket_unit_is_checked(host, prop, value, needle):
    systemd = FakeSystemd(pid=4242)
    systemd.socket_props[prop] = value
    receipt = receipt_for(host, systemd)
    check = next(c for c in receipt["checks"] if c["name"] == "socket_unit")
    assert check["status"] == "fail", check
    assert needle in check["detail"]
    assert receipt["result"] == "fail"


def test_missing_socket_fails(host):
    root, _, _ = host
    receipt = receipt_for(host, FakeSystemd(pid=4242), socket_path=root / "absent.sock")
    assert statuses(receipt)["socket"] == "fail"


def test_service_not_running_or_wrong_user_fails(host):
    systemd = FakeSystemd(pid=0)
    assert statuses(receipt_for(host, systemd))["service_user"] == "fail"
    systemd = FakeSystemd(pid=4242)
    systemd.props["User"] = "root"
    assert statuses(receipt_for(host, systemd))["service_user"] == "fail"
    _, _, proc = host
    (proc / "4242" / "status").write_text("Uid:\t0\t0\t0\t0\n")
    clock = FakeClock()
    receipt = receipt_for(host, FakeSystemd(pid=4242), clock=clock)
    check = next(c for c in receipt["checks"] if c["name"] == "service_user")
    assert check["status"] == "fail"
    # Retried for about 10 s, then gave up.
    assert check["observed"]["retries"] == len(clock.sleeps) == 20
    assert 9.5 <= clock.now <= 10.0


def test_service_user_waits_for_setuid_after_restart(host):
    # Right after `systemctl restart`, a Type=simple MainPID can still be uid 0.
    _, _, proc = host
    status = proc / "4242" / "status"
    status.write_text("Name:\thardshell\nUid:\t0\t0\t0\t0\n")
    want = os.getuid()  # the fake maps hardshell-exec to the test uid (977 on the host)

    def flip(n_sleeps: int) -> None:
        if n_sleeps == 3:
            status.write_text(f"Name:\thardshell\nUid:\t{want}\t{want}\t{want}\t{want}\n")

    clock = FakeClock(on_sleep=flip)
    receipt = receipt_for(host, FakeSystemd(pid=4242), clock=clock)
    check = next(c for c in receipt["checks"] if c["name"] == "service_user")
    assert check["status"] == "pass", check
    assert check["observed"]["retries"] == 3
    assert check["observed"]["uids"] == [str(want)] * 4


def test_service_user_flips_from_root_to_977(host):
    _, _, proc = host
    status = proc / "4242" / "status"
    status.write_text("Uid:\t0\t0\t0\t0\n")

    def flip(n_sleeps: int) -> None:
        status.write_text("Uid:\t977\t977\t977\t977\n")

    ident = Identity(
        uid_of={EXEC_USER: 977}.__getitem__,
        gid_of=lambda name: os.getgid(),
        group_members=lambda name: [],
    )
    clock = FakeClock(on_sleep=flip)
    check = check_service_user(
        UNIT, ident, FakeSystemd(pid=4242), proc, sleep=clock.sleep, clock=clock
    )
    assert check.ok and check.observed["retries"] == 1
    assert check.observed["uids"] == ["977"] * 4


def test_wrong_unit_user_is_not_retried(host):
    systemd = FakeSystemd(pid=4242)
    systemd.props["User"] = "root"
    clock = FakeClock()
    receipt = receipt_for(host, systemd, clock=clock)
    check = next(c for c in receipt["checks"] if c["name"] == "service_user")
    assert check["status"] == "fail" and check["observed"]["retries"] == 0
    assert clock.sleeps == []


def test_login_user_in_client_group_fails(host):
    receipt = receipt_for(host, FakeSystemd(pid=4242), members=["hardshell-broker", "shugo"])
    check = next(c for c in receipt["checks"] if c["name"] == "client_identity")
    assert check["status"] == "fail" and "shugo" in check["detail"]
    extra_uid = receipt_for(host, FakeSystemd(pid=4242), allowed_peer_uids=frozenset({1000}))
    assert statuses(extra_uid)["client_identity"] == "fail"


def test_stop_paths_must_stay_configured_and_visible(host):
    receipt = receipt_for(host, FakeSystemd(pid=4242), stop_files=(Path("/etc/other/STOP"),))
    assert statuses(receipt)["stop_paths"] == "fail"
    systemd = FakeSystemd(pid=4242)
    systemd.props["InaccessiblePaths"] = "-/run/docker.sock -/etc/hardshell-executor"
    check = next(c for c in receipt_for(host, systemd)["checks"] if c["name"] == "stop_paths")
    assert check["status"] == "fail" and "InaccessiblePaths" in check["detail"]


def test_unloadable_config_fails_closed(host):
    root, _, proc = host
    receipt = build_receipt(
        config_path=root / "missing.json",
        unit=UNIT,
        runner=FakeSystemd(pid=4242),
        identity=identity(),
        trusted_uids=(os.getuid(),),
        proc=proc,
    )
    assert statuses(receipt)["config"] == "fail"
    assert receipt["result"] == "fail"


def test_cli_writes_receipt_and_exits_nonzero_on_fail(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    import hardshell.executor.hardening as hardening
    from hardshell.cli import app

    def fake_build(**kwargs):
        assert kwargs["threshold"] == 1.5
        return {"schema_version": RECEIPT_SCHEMA, "result": "fail", "checks": []}

    monkeypatch.setattr(hardening, "build_receipt", fake_build)
    out = tmp_path / "r.json"
    res = CliRunner().invoke(
        app,
        ["executor", "hardening-receipt", "--receipt", str(out), "--threshold", "1.5"],
    )
    assert res.exit_code == 6, res.output
    assert json.loads(out.read_text())["result"] == "fail"


def test_install_verify_dry_run_prints_the_checks():
    res = subprocess.run(
        ["bash", str(INSTALL), "--verify", "--dry-run", "--receipt", "/tmp/r.json"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "==> verify: read-only hardening checks" in out
    assert "[dry-run] /opt/hardshell-executor/venv/bin/hardshell executor hardening-receipt" in out
    assert "--receipt /tmp/r.json" in out
    assert "--socket-unit hardshell-executor.socket" in out
    assert "==> verify: hardshell-executor.socket active" in out
    bad = subprocess.run(
        ["bash", str(INSTALL), "--verify", "--dry-run", "--threshold", "x"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert bad.returncode == 64
