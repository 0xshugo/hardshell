"""A check counts as done only with evidence: real scanners, fake tools, up to `send --dry-run`.

The fake output follows the public source of trivy and grype. It is not a recording.
"""

from __future__ import annotations

import json
import time
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from typer.testing import CliRunner

from hardshell import early_warning, guardian
from hardshell.cli import app
from hardshell.scanners import lynis, system
from tests.test_guardian import machine, server  # noqa: F401

# The system scanner reports two good settings of the fake host as "info".
NOTHING = dict.fromkeys(guardian.SEVERITIES) | {"info": 2}
ZEROS = dict.fromkeys(guardian.SEVERITIES, 0) | {"info": 2}
IMAGE = "sha256:" + "a" * 64


def trivy_report(family="debian", name="13.1"):
    return {
        "Metadata": {"OS": {"Family": family, "Name": name}},
        "Results": [
            {
                "Target": "host",
                "Class": "os-pkgs",
                "Type": family,
                "Packages": [{"Name": "bash", "Version": "5.2"}],
            }
        ],
    }


def grype_report():
    return {
        "matches": [
            {
                "artifact": {"name": "bash", "version": "5.2", "type": "deb"},
                "vulnerability": {
                    "id": "CVE-2026-0001",
                    "severity": "Low",
                    "namespace": "debian:distro:debian:13",
                },
            }
        ],
        "distro": {"name": "debian", "version": "13", "idLike": []},
        "descriptor": {
            "name": "grype",
            "version": "0.106.0",
            "db": {"status": {"built": datetime.now(UTC).isoformat(), "valid": True}},
        },
    }


def vulnerability(severity, name="CVE-2026-0002"):
    return {"VulnerabilityID": name, "PkgName": "bash", "Severity": severity}


class Host:
    """A Linux host: its files under ``root``, and the tools on it with what they print."""

    def __init__(self, root: Path):
        self.root = root
        self.tools = {"apt", "ss", "ufw", "fail2ban-client", "docker", "lynis"} | {"trivy", "grype"}
        self.trivy = trivy_report()
        self.image = trivy_report("alpine", "3.22.1")
        self.grype = grype_report()
        self.unexpected = []
        self.lynis_writes = "hardening_index=90\nfinish=true\n"
        self.write(
            "/etc/ssh/sshd_config", "Port 2222\nPermitRootLogin no\nPasswordAuthentication no\n"
        )
        self.write("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Lists "1";\n')
        self.write("/sys/module/apparmor/parameters/enabled", "Y\n")
        (root / "var/log").mkdir(parents=True)

    def path(self, name) -> Path:
        name = str(name)
        inside = name.startswith("/") and not name.startswith(str(self.root))
        return self.root / name[1:] if inside else Path(name)

    def write(self, name, text):
        self.path(name).parent.mkdir(parents=True, exist_ok=True)
        self.path(name).write_text(text)

    def output(self, argv) -> str:
        match argv:
            case ["ss", *_]:
                return "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            case ["ufw", *_]:
                return "Status: active\n"
            case ["fail2ban-client", *_]:
                return "Status\n`- Jail list: sshd\n"
            case ["apt", *_]:
                return "Listing... Done\n"
            case ["docker", "info", *_]:
                return '["name=seccomp,profile=builtin","name=rootless"]\n'
            case ["docker", "images", *_] | ["docker", "ps", "--format", "{{.Names}}"]:
                return ""
            case ["docker", "ps", *_]:
                return "c1\n"
            case ["docker", "container", "inspect", *_]:
                return f"{IMAGE}\t/web\tacme/app:1\n"
            case ["docker", "image", "inspect", *_]:
                return f'{IMAGE}\t["acme/app:1"]\t[]\n'
            case ["trivy", "image", *_]:
                return json.dumps(self.image)
            case ["trivy", *_]:
                return json.dumps(self.trivy)
            case ["grype", *_]:
                return json.dumps(self.grype)
            case ["lynis", *_]:
                if self.lynis_writes is not None:
                    self.write("/var/log/lynis-report.dat", self.lynis_writes)
                return ""
        self.unexpected.append(argv)  # a scanner may swallow an error raised here
        return ""

    async def start(self, *argv, **_):
        process = AsyncMock(returncode=0)
        process.communicate.return_value = (self.output(list(argv)).encode(), b"")
        return process


@pytest.fixture
def host(tmp_path, monkeypatch):
    made = Host(tmp_path / "root")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("shutil.which", lambda name, *_, **__: name in made.tools or None)
    monkeypatch.setattr("asyncio.create_subprocess_exec", made.start)
    monkeypatch.setattr(system, "Path", made.path)
    monkeypatch.setattr(system, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(lynis, "Path", made.path)
    yield made
    assert made.unexpected == []


@pytest.fixture
def shown(host, machine):  # noqa: F811
    """`hardshell scan --enrich` and then the payload that `send --dry-run` shows."""

    def run(scanners, exit_code=0):
        machine.server.now = int(time.time())
        machine.report()
        machine.scan.unlink()
        args = ["--scanner", scanners, "--enrich", "--format", "json", "--output", machine.scan]
        with patch("hardshell.intel.epss.enrich_epss", AsyncMock()):
            result = CliRunner().invoke(app, ["scan", *map(str, args)])
        assert result.exit_code == exit_code, result.output
        sent = machine.send("--dry-run")
        assert sent.exit_code == 0, sent.output
        assert machine.server.requests == []
        return json.loads(sent.stdout)["send"]["body"]["posture_summary"]["payload"]

    return run


def assert_unverified(payload, scanner):
    """No zero, no "matched", not verified, and the scanner is named as not finished."""
    scan = payload["scan"]
    assert payload["overall_status"] != "verified"
    assert 0 not in scan["counts"].values()
    assert (scan["kev_checked"], scan["kev_open"]) == (False, None)
    assert scanner not in scan["completed_scanners"]
    assert scanner in scan["failed_scanners"]


def drop(*path):
    """A change that removes one key; the last step may be a list index."""

    def change(report):
        for step in path[:-1]:
            report = report[step]
        del report[path[-1]]

    return change


def put(value, *path):
    def change(report):
        for step in path[:-1]:
            report = report[step]
        report[path[-1]] = value

    return change


# ── Everything looked at: the only way to a zero ─────────────────────────────


def test_a_host_that_was_looked_at_in_full_is_verified(shown):
    payload = shown("system,trivy,trivy-image,lynis")
    assert payload["overall_status"] == "verified"
    assert payload["scan"]["counts"] == ZEROS | {"info": 3}  # and the index of lynis
    assert (payload["scan"]["kev_checked"], payload["scan"]["kev_open"]) == (True, 0)
    assert payload["scan"]["completed_scanners"] == ["lynis", "system", "trivy", "trivy-image"]
    assert payload["scan"]["failed_scanners"] == []


def test_grype_that_checked_the_host_is_enough(shown):
    payload = shown("system,grype")
    assert payload["overall_status"] == "verified"
    assert payload["scan"]["counts"] == ZEROS | {"low": 1}


# ── Remove one piece of evidence at a time ───────────────────────────────────

TRIVY = {
    "no metadata": drop("Metadata"),
    "no OS": drop("Metadata", "OS"),
    "no OS family": drop("Metadata", "OS", "Family"),
    "no OS version": drop("Metadata", "OS", "Name"),
    "OS version of another type": put(13, "Metadata", "OS", "Name"),
    "end of support": put(True, "Metadata", "OS", "EOSL"),
    "end of support unreadable": put("?", "Metadata", "OS", "EOSL"),
    "Fedora: OS named, no os-pkgs result": put(
        [{"Target": "app", "Class": "lang-pkgs", "Packages": [{"Name": "x"}]}], "Results"
    ),
    "class missing": drop("Results", 0, "Class"),
    "class unknown": put("os-pkgs-files", "Results", 0, "Class"),
    "no packages": drop("Results", 0, "Packages"),
    "packages empty": put([], "Results", 0, "Packages"),
    "packages of another type": put({"Name": "x"}, "Results", 0, "Packages"),
}
GRYPE = {
    "no distro": drop("distro"),
    "distro empty": put({"name": "", "version": "", "idLike": None}, "distro"),
    "distro without version": drop("distro", "version"),
    "distro of another type": put("debian", "distro"),
    "no grype version": drop("descriptor", "version"),
    "version that does not report end of support": put("0.105.0", "descriptor", "version"),
    "end of support": put([{"type": "distro-eol"}], "alertsByPackage"),
    "alerts of another type": put("?", "alertsByPackage"),
    "no match of an OS package": put([], "matches"),
    "match of a language package": put("npm", "matches", 0, "artifact", "type"),
    "match from another source": put(
        "github:language:python", "matches", 0, "vulnerability", "namespace"
    ),
    "database validity missing": drop("descriptor", "db", "status", "valid"),
    "database age missing": drop("descriptor", "db", "status", "built"),
}


@pytest.mark.parametrize(
    ("scanner", "change"),
    [
        pytest.param(scanner, change, id=f"{scanner}: {name}")
        for scanner, changes in (("trivy", TRIVY), ("grype", GRYPE))
        for name, change in changes.items()
    ],
)
def test_without_one_piece_of_evidence_nothing_is_verified(host, shown, scanner, change):
    report = deepcopy(getattr(host, scanner))
    change(report)
    setattr(host, scanner, report)
    payload = shown(f"system,{scanner}")
    assert_unverified(payload, scanner)


@pytest.mark.parametrize("change", TRIVY.values(), ids=TRIVY)
def test_an_image_without_evidence_is_not_a_finished_check(host, shown, change):
    change(host.image)
    payload = shown("system,trivy,trivy-image")
    assert payload["overall_status"] == "partial_verified"
    assert payload["scan"]["counts"] == NOTHING
    assert payload["scan"]["completed_scanners"] == ["system", "trivy"]
    assert payload["scan"]["failed_scanners"] == ["trivy-image"]


def test_images_alone_say_nothing_about_the_host(shown):
    payload = shown("system,trivy-image")
    assert payload["scan"]["completed_scanners"] == ["system", "trivy-image"]
    assert payload["scan"]["counts"] == NOTHING
    assert payload["scan"]["kev_checked"] is False
    assert payload["overall_status"] == "partial_verified"


# ── Unknown severity ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("severity", ["UNKNOWN", "", None, "Severe"])
def test_trivy_unknown_severity_is_not_sent_as_zero_critical(host, shown, severity):
    host.trivy["Results"][0]["Vulnerabilities"] = [
        vulnerability(severity),
        vulnerability("LOW", "CVE-2026-0003"),
    ]
    payload = shown("system,trivy")
    assert payload["scan"]["counts"] == NOTHING | {"low": 1, "other": 1}
    assert payload["overall_status"] == "partial_verified"


@pytest.mark.parametrize("severity", ["Unknown", "", None, "Severe"])
def test_grype_unknown_severity_is_not_sent_as_zero_critical(host, shown, severity):
    host.grype["matches"][0]["vulnerability"]["severity"] = severity
    payload = shown("system,grype")
    assert payload["scan"]["counts"] == NOTHING | {"other": 1}
    assert payload["overall_status"] == "partial_verified"


# ── Settings of the host ─────────────────────────────────────────────────────


def no_ss(host):
    host.tools.remove("ss")


def no_package_manager(host):
    host.tools.remove("apt")


def unreadable_ssh(host):
    host.path("/etc/ssh/sshd_config").chmod(0)


def unreadable_updates(host):
    host.path("/etc/apt/apt.conf.d/20auto-upgrades").chmod(0)


@pytest.mark.parametrize(
    ("change", "item"),
    [
        (no_ss, "listening_ports"),
        (no_package_manager, "packages"),
        (unreadable_ssh, "ssh_config"),
        (unreadable_updates, "automatic_updates"),
    ],
)
def test_a_setting_that_was_not_read_is_not_a_finished_check(
    host,
    shown,
    machine,  # noqa: F811
    change,
    item,
):
    change(host)
    payload = shown("system,trivy")
    assert payload["overall_status"] == "partial_verified"
    assert payload["scan"]["counts"] == NOTHING | {
        name: count for name, count in payload["scan"]["counts"].items() if count
    }
    assert payload["scan"]["completed_scanners"] == ["trivy"]
    assert payload["scan"]["failed_scanners"] == ["system"]
    evidence = json.loads(machine.scan.read_text())["scanner_evidence"]["system"]
    assert evidence == {"coverage": "partial", "not_checked": [item]}


def test_missing_docker_and_fail2ban_are_not_a_gap(host, shown):
    host.tools.remove("docker")
    assert shown("system,trivy")["scan"]["completed_scanners"] == ["system", "trivy"]


# ── Lynis ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("writes", [None, "hardening_index=90\n"], ids=["old report", "cut off"])
def test_lynis_counts_only_with_a_finished_report_of_this_run(host, shown, writes):
    host.write("/var/log/lynis-report.dat", "hardening_index=90\nfinish=true\n")
    host.lynis_writes = writes
    payload = shown("system,trivy,lynis")
    assert payload["overall_status"] == "partial_verified"
    assert payload["scan"]["completed_scanners"] == ["system", "trivy"]
    assert payload["scan"]["failed_scanners"] == ["lynis"]
    assert payload["scan"]["counts"]["critical"] is None


# ── Web servers that run on the host itself ──────────────────────────────────


def start(proc, pid, name, cgroup="0::/system.slice/web.service"):
    (proc / str(pid)).mkdir()
    (proc / str(pid) / "comm").write_text(name + "\n")
    (proc / str(pid) / "cgroup").write_text(cgroup + "\n")


def reasons():
    return [gap["reason"] for gap in early_warning._host_runtime_gaps()]


def test_host_runtime_gaps(host_without_web_server, monkeypatch, tmp_path):
    proc = host_without_web_server
    both = ["nginx_runtime_unverified", "php_runtime_unverified"]
    assert reasons() == []
    start(proc, 7, "nginx", "0::/system.slice/docker-abc.scope")
    assert reasons() == []  # belongs to a container, which is probed on its own
    start(proc, 8, "nginx")
    assert reasons() == both[:1]
    start(proc, 9, "php-fpm8.4")
    assert reasons() == both
    monkeypatch.setattr(early_warning, "HOST_PROC", tmp_path / "missing")
    assert reasons() == both


def test_an_unreadable_process_or_a_container_view_is_a_gap(host_without_web_server, monkeypatch):
    marker = host_without_web_server / "marker"
    marker.touch()
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", (marker,))
    assert len(reasons()) == 2
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", ())
    start(host_without_web_server, 7, "sshd")
    (host_without_web_server / "7" / "comm").chmod(0)
    assert len(reasons()) == 2


def test_nginx_on_the_host_is_counted_as_unverified(
    host_without_web_server,
    shown,
    machine,  # noqa: F811
):
    start(host_without_web_server, 8, "nginx")
    assert shown("system,trivy")["overall_status"] == "verified"
    with patch("subprocess.check_output", return_value=""):
        inventory = early_warning.collect_inventory()
    warning = json.loads(machine.warning.read_text()) | {"coverage_gaps": inventory["gaps"]}
    machine.warning.write_text(json.dumps(warning))
    payload = json.loads(machine.send("--dry-run").stdout)
    payload = payload["send"]["body"]["posture_summary"]["payload"]
    assert payload["early_warning"]["coverage_gaps_total"] == 1
    assert payload["early_warning"]["actionable"] is None
    assert payload["overall_status"] == "partial_verified"
