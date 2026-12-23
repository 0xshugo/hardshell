"""A check counts as done only with evidence: real scanners, fake tools, up to `send --dry-run`.

``fixtures/scanner_outputs.json`` holds real output of trivy and grype (public container images,
2026-12), cut down to the fields that are read and at most two packages and findings.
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
from hardshell.scanners import grype, lynis, system, trivy
from tests.test_guardian import machine, server  # noqa: F401

# The system scanner reports two good settings of the fake host as "info".
NOTHING = dict.fromkeys(guardian.SEVERITIES) | {"info": 2}
ZEROS = dict.fromkeys(guardian.SEVERITIES, 0) | {"info": 2}
IMAGE = "sha256:" + "a" * 64
REAL = json.loads((Path(__file__).parent / "fixtures/scanner_outputs.json").read_text())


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
            "configuration": deepcopy(REAL["grype_configuration"]["0.106.0"]),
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
    "package null": put([None], "Results", 0, "Packages"),
    "package without a name": put([{}], "Results", 0, "Packages"),
    "vulnerabilities of another type": put({"a": 1}, "Results", 0, "Vulnerabilities"),
    "vulnerability null": put([None], "Results", 0, "Vulnerabilities"),
    "vulnerability without a name": put([{}], "Results", 0, "Vulnerabilities"),
    "Debian testing": put("forky/sid", "Metadata", "OS", "Name"),
    "Kali": put("kali-rolling", "Metadata", "OS", "Name"),
    "Debian release that does not exist": put("99", "Metadata", "OS", "Name"),
    "Ubuntu release that does not exist": put(
        {"Family": "ubuntu", "Name": "99.10"}, "Metadata", "OS"
    ),
    "Ubuntu without its month": put({"Family": "ubuntu", "Name": "24"}, "Metadata", "OS"),
    "unknown OS": put({"Family": "exampleos", "Name": "1"}, "Metadata", "OS"),
    "end of support that trivy did not report": put("11.11", "Metadata", "OS", "Name"),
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
    "match for another release": put(
        "debian:distro:debian:12", "matches", 0, "vulnerability", "namespace"
    ),
    "match for another distribution": put(
        "ubuntu:distro:ubuntu:13", "matches", 0, "vulnerability", "namespace"
    ),
    "release that does not exist": put("99", "distro", "version"),
    "end of support that grype did not report": put("11", "distro", "version"),
    "no settings": drop("descriptor", "configuration"),
    "settings of another type": put("?", "descriptor", "configuration"),
    "only fixed": put(True, "descriptor", "configuration", "only-fixed"),
    "excluded path": put(["/usr/**"], "descriptor", "configuration", "exclude"),
    "ignored vulnerability": put(
        [{"vulnerability": "CVE-2026-0001"}], "descriptor", "configuration", "ignore"
    ),
    "no search by CPE": put(False, "descriptor", "configuration", "match", "stock", "using-cpes"),
    "unknown setting": put({"hide": "x"}, "descriptor", "configuration", "new"),
    "another database": put(
        "https://db.example", "descriptor", "configuration", "db", "update-url"
    ),
    "database validity missing": drop("descriptor", "db", "status", "valid"),
    "database age missing": drop("descriptor", "db", "status", "built"),
}


# These stop the scan (exit code 2): a finding may be lost, so the report is not used at all.
UNREADABLE = {"vulnerabilities of another type", "vulnerability null"}


@pytest.mark.parametrize(
    ("scanner", "change", "exit_code"),
    [
        pytest.param(scanner, change, 2 if name in UNREADABLE else 0, id=f"{scanner}: {name}")
        for scanner, changes in (("trivy", TRIVY), ("grype", GRYPE))
        for name, change in changes.items()
    ],
)
def test_without_one_piece_of_evidence_nothing_is_verified(host, shown, scanner, change, exit_code):
    report = deepcopy(getattr(host, scanner))
    change(report)
    setattr(host, scanner, report)
    payload = shown(f"system,{scanner}", exit_code)
    assert_unverified(payload, scanner)


@pytest.mark.parametrize("name", TRIVY)
def test_an_image_without_evidence_is_not_a_finished_check(host, shown, name):
    TRIVY[name](host.image)
    payload = shown("system,trivy,trivy-image", 2 if name in UNREADABLE else 0)
    assert payload["overall_status"] == "partial_verified"
    counted = {"other": 1} if name == "vulnerability without a name" else {}
    assert payload["scan"]["counts"] == NOTHING | counted
    assert payload["scan"]["completed_scanners"] == ["system", "trivy"]
    assert payload["scan"]["failed_scanners"] == ["trivy-image"]


def test_images_alone_say_nothing_about_the_host(shown):
    payload = shown("system,trivy-image")
    assert payload["scan"]["completed_scanners"] == ["system", "trivy-image"]
    assert payload["scan"]["counts"] == NOTHING
    assert payload["scan"]["kev_checked"] is False
    assert payload["overall_status"] == "partial_verified"


# ── Settings that trivy reads by itself ──────────────────────────────────────


@pytest.mark.parametrize(
    "name", ["trivy.yaml", ".trivyignore", ".trivyignore.yaml", "TRIVY_SEVERITY", "TRIVY_NEW"]
)
def test_settings_that_can_hide_results_are_not_a_finished_check(
    host, shown, monkeypatch, tmp_path, name
):
    if name.startswith("TRIVY_"):
        monkeypatch.setenv(name, "x")
    else:
        (tmp_path / name).touch()
    payload = shown("system,trivy,trivy-image")
    assert_unverified(payload, "trivy")
    assert "trivy-image" in payload["scan"]["failed_scanners"]


def test_settings_that_hide_nothing_are_fine(shown, monkeypatch):
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/var/cache/trivy")
    assert shown("system,trivy")["overall_status"] == "verified"


# ── Real output ──────────────────────────────────────────────────────────────

SETTINGS = "scanner_settings_may_hide_results"
REAL_GAPS = {
    "trivy": {
        "debian-testing": "os_support_unknown",
        "debian-sid": "os_support_unknown",
        "kali": "os_support_unknown",
        "fedora44": "os_packages_not_checked",
    },
    "grype": {
        "debian-testing": "os_not_detected",
        "debian-sid": "os_not_detected",
        "kali": "os_support_unknown",
        "hide-distro": "os_out_of_support",
        "hide-env": SETTINGS,
        "hide-exclude": SETTINGS,
        "hide-grype.yaml": SETTINGS,
        "hide-onlyfixed": SETTINGS,
    },
}


def real_gap(tool, case):
    version, where = case.split(" ")
    if where.endswith("-eol"):
        return "os_out_of_support"
    if version == "0.105.0":
        return "os_support_unknown"  # this grype does not report end of support
    return REAL_GAPS[tool].get(where)


@pytest.mark.parametrize("case", REAL["trivy"])
def test_real_trivy_output(case):
    assert trivy.os_packages_gap(REAL["trivy"][case]) == real_gap("trivy", case)


@pytest.mark.parametrize("case", REAL["grype"])
def test_real_grype_output(case):
    output = dict(REAL["grype"][case])
    configuration = REAL["grype_configuration"][output.pop("configuration")]
    output["descriptor"] = {"version": output.pop("version"), "configuration": configuration}
    assert grype.os_packages_gap(output) == real_gap("grype", case)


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


RELATED = {row["match"]["vulnerability"]["id"]: row["match"] for row in REAL["grype_related"]}
WITH_CVE = {
    name: cves
    for name, match in RELATED.items()
    if (cves := [r["id"] for r in match["relatedVulnerabilities"] if r["id"].startswith("CVE-")])
}


def test_the_real_grype_matches_cover_both_kinds():
    assert len(WITH_CVE) == 4
    assert len(RELATED) - len(WITH_CVE) == 4


@pytest.mark.parametrize("name", RELATED)
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "not listed"])
def test_real_grype_match_without_its_own_cve_id(host, shown, monkeypatch, name, listed):
    cves = WITH_CVE.get(name)
    catalog = {"CVE-2020-0001", *(cves if listed and cves else [])}
    monkeypatch.setattr("hardshell.intel.kev._fetch_kev_cves", AsyncMock(return_value=catalog))
    host.grype["matches"].append(RELATED[name])
    scan = shown("system,grype")["scan"]
    if cves is None:  # never 0, never "matched"
        assert (scan["kev_checked"], scan["kev_open"]) == (False, None)
    else:
        assert (scan["kev_checked"], scan["kev_open"]) == (True, int(listed))


@pytest.mark.parametrize(
    "rows",
    [None, {}, "CVE-2026-1111", [None], [{}], [{"id": 7}], [{"id": "CVE-2026-1"}]],
    ids=["null", "object", "text", "null row", "no id", "number", "malformed"],
)
def test_a_related_list_that_cannot_be_read_is_not_a_match(host, shown, rows):
    good = RELATED["GO-2026-4341"]
    if isinstance(rows, list):
        rows = good["relatedVulnerabilities"] + rows
    host.grype["matches"].append(good | {"relatedVulnerabilities": rows})
    scan = shown("system,grype")["scan"]
    assert (scan["kev_checked"], scan["kev_open"]) == (False, None)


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


# ── Web servers that run outside the probed containers ───────────────────────

SHOWN = "0123456789ab"  # as `docker ps` prints it
FULL = SHOWN + "c" * 52
BOTH = ["nginx_runtime_unverified", "php_runtime_unverified"]


def start(proc, pid, name, cgroup="0::/system.slice/web.service"):
    (proc / str(pid)).mkdir()
    (proc / str(pid) / "comm").write_text(name + "\n")
    (proc / str(pid) / "cgroup").write_text(cgroup + "\n")


def seen(containers=None):
    """What the process list alone gives: (where, reason) of each gap."""
    sightings = early_warning._process_sightings(containers or {})
    gaps = early_warning._unlinked_sightings([], sightings)
    return [(gap["asset_id"], gap["reason"]) for gap in gaps]


def reasons():
    return [reason for _where, reason in seen()]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("nginx", BOTH[:1]),
        ("nginx-debug", BOTH[:1]),
        ("php-fpm8.4", BOTH[1:]),
        ("lsphp", BOTH[1:]),
        ("frankenphp", BOTH[1:]),
        ("sshd", []),
    ],
)
def test_host_runtime_gaps(host_without_web_server, name, expected):
    assert reasons() == []
    start(host_without_web_server, 8, name)
    assert reasons() == expected


def test_no_process_list_is_a_gap(monkeypatch, tmp_path):
    monkeypatch.setattr(early_warning, "HOST_PROC", tmp_path / "missing")
    assert reasons() == BOTH


@pytest.mark.parametrize(
    ("cgroup", "where"),
    [
        (f"0::/system.slice/docker-{FULL}.scope", "web"),
        (f"0::/docker/{FULL}", "web"),
        (f"12:pids:/docker/{FULL}\n0::/system.slice/containerd.service", "web"),
        (f"0::/system.slice/docker-{'d' * 64}.scope", "host"),
        (f"0::/system.slice/docker-{FULL}.scope/docker/{'d' * 64}", "host"),
        (f"0::/machine.slice/libpod-{'d' * 64}.scope/container", "host"),
        (f"0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-{'d' * 64}.scope", "host"),
        ("0::/lxc.payload.web/system.slice/nginx.service", "host"),
    ],
    ids=["systemd", "cgroupfs", "v1", "hidden", "nested", "podman", "kubernetes", "lxc"],
)
def test_a_process_belongs_to_a_shown_container_or_to_the_host(
    host_without_web_server, cgroup, where
):
    start(host_without_web_server, 6, "sh", f"0::/system.slice/docker-{FULL}.scope")
    start(host_without_web_server, 7, "nginx", cgroup)
    assert seen({SHOWN: "web"}) == [(where, "nginx_runtime_unverified")]


def test_a_container_without_a_visible_process_is_a_gap(host_without_web_server):
    assert seen({SHOWN: "web"}) == [("web", reason) for reason in BOTH]
    start(host_without_web_server, 6, "sh", f"0::/system.slice/docker-{FULL}.scope")
    assert seen({SHOWN: "web"}) == []


@pytest.mark.parametrize("name", ["apache2", "httpd"])
def test_php_inside_apache(host_without_web_server, name):
    start(host_without_web_server, 7, name)
    maps = host_without_web_server / "7" / "maps"
    maps.write_text("7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/apache2/modules/mod_ssl.so\n")
    assert reasons() == []
    maps.write_text("7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/apache2/modules/libphp8.3.so\n")
    assert reasons() == BOTH[1:]
    maps.chmod(0)
    assert reasons() == BOTH[1:]


def test_containers_are_told_apart_by_their_id(host_without_web_server):
    start(host_without_web_server, 7, "nginx", f"0::/system.slice/docker-{FULL}.scope")
    probed = patch.object(early_warning, "_probe_container", return_value=([], [], [], []))
    for line, where in ((f"web\tnginx:1\t\t{SHOWN}\n", "web"), ("web\tnginx:1\t\n", "host")):
        with probed, patch("subprocess.check_output", return_value=line):
            gaps = early_warning.collect_inventory()["gaps"]
        assert [(gap["asset_id"], gap["reason"]) for gap in gaps] == [(where, BOTH[0])]


def test_a_container_view_is_a_gap_an_unreadable_process_is_not(
    host_without_web_server, monkeypatch
):
    marker = host_without_web_server / "marker"
    marker.touch()
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", (marker,))
    assert len(reasons()) == 2
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", ())
    start(host_without_web_server, 7, "sshd")
    (host_without_web_server / "7" / "comm").chmod(0)
    assert reasons() == []  # unreadable, not a gap: nothing was seen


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
