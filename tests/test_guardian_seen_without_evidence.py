"""Nothing that was seen may look checked: nginx and PHP without a version, and the allowlist.

Everything here goes through the real commands or the real inventory, and ends at the
``overall_status`` that ``guardian send`` would publish.
"""

from __future__ import annotations

import itertools
import json
import subprocess
from datetime import UTC, date, datetime

import pytest
from typer.testing import CliRunner

from hardshell import early_warning, guardian
from hardshell.cli import app
from hardshell.intel import kev, vendor
from hardshell.scanners import os_support
from tests.test_guardian import START, clean_scan, clean_warning, machine, server  # noqa: F401
from tests.test_guardian_evidence import host, shown, vulnerability  # noqa: F401

ID = "c" * 64
DIGEST = "sha256:" + "d" * 64
PHP, NGINX = "8.3.14", "1.29.4"
PROGRAMS = {
    "php": ("php-fpm8.3", f"X-Powered-By: PHP/{PHP}"),
    "nginx": ("nginx", f"Server: nginx/{NGINX}"),
}


class Container:
    """What `docker` prints about the one running container ``web``."""

    def __init__(self, ref="acme/shop:1", config=None, answers=None):
        self.ref = ref
        self.config = config
        self.answers = answers or {}  # product: the version that `docker exec` prints

    def check_output(self, cmd, **_):
        if cmd[:2] == ["docker", "ps"]:
            return f"web\t{self.ref}\t\t{ID[:12]}\n"
        if cmd[:3] == ["docker", "image", "inspect"]:
            if "{{json .Config}}" not in cmd:
                return "[]"
            if self.config is None:
                raise subprocess.CalledProcessError(1, cmd)
            return json.dumps(self.config)
        if cmd[:3] == ["docker", "image", "history"]:
            return ""
        wanted = cmd[cmd.index("--format") + 1] if "--format" in cmd else ""
        if "Config.Image" in wanted:
            return self.ref + "\n"
        if any(name in wanted for name in ("Labels", "Ports", "Networks")):
            return "{}\n"
        return DIGEST + "\n"

    def run(self, cmd, **_):
        assert cmd[:3] == ["docker", "exec", "web"]
        version = self.answers.get(cmd[3])
        if version is None:
            return subprocess.CompletedProcess(cmd, 127, "", "not found")
        if cmd[3] == "nginx":
            return subprocess.CompletedProcess(cmd, 0, "", f"nginx version: nginx/{version}\n")
        return subprocess.CompletedProcess(cmd, 0, version, "")


def run_program(proc, pid, product, cgroup):
    name, content = PROGRAMS[product]
    (proc / pid).mkdir()
    program = proc / f"program-{pid}" / name
    program.parent.mkdir()
    program.write_text(content)
    (proc / pid / "comm").write_text(name + "\n")
    (proc / pid / "exe").symlink_to(program)
    if cgroup is not None:
        (proc / pid / "cgroup").write_text(cgroup + "\n")


# ── The cases of the review, through `watch`, `scan` and `send --dry-run` ────

IN_DOCKER = f"0::/system.slice/docker-{ID}.scope"
SCRIPT = {"Env": ["PATH=/bin"], "Cmd": ["/start.sh"]}
REVIEW = {
    "php named by the image": (Container("acme/app:1", {"Cmd": ["php-fpm8.3", "-F"]}), ["php"]),
    "php behind a start script": (Container(config=SCRIPT), ["php"]),
    "nginx answers, php does not": (
        Container(
            config={"Cmd": ["/start.sh"], "Labels": {"php": "8.3"}}, answers={"nginx": NGINX}
        ),
        ["php"],
    ),
    "nginx off PATH": (Container("acme/edge:1", SCRIPT), ["nginx"]),
    "php and nginx off PATH": (Container(config=SCRIPT), ["php", "nginx"]),
    "excluded": (Container("acme/app:1", {"Cmd": ["php-fpm8.3"]}), ["php"]),
    "excluded, nothing runs": (Container("acme/app:1", SCRIPT), []),
}


@pytest.mark.parametrize("case", REVIEW)
def test_the_cases_of_the_review(
    case,
    shown,  # noqa: F811
    machine,  # noqa: F811
    monkeypatch,
    tmp_path,
    host_without_web_server,
):
    container, running = REVIEW[case]
    for pid, product in enumerate(running, 77):
        run_program(host_without_web_server, str(pid), product, IN_DOCKER)
    now = datetime.now(UTC).isoformat()

    async def feed(**_):
        return {"advisories": [], "gaps": [], "observed_at": now}

    async def catalog(*_args, **_kwargs):
        return {"observed_at": now, "cves": {"CVE-2020-0001": "2020-01-01"}}

    monkeypatch.setattr(vendor, "fetch_php", feed)
    monkeypatch.setattr(vendor, "fetch_nginx", feed)
    monkeypatch.setattr(kev, "fetch_kev_catalog", catalog)
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("HARDSHELL_PUSHGATEWAY_URL", raising=False)
    if case.startswith("excluded"):
        rule = '[[early_warning.php_probe_exclude]]\ncontainer="web"\nreason="r"\n'
        (tmp_path / "hardshell.toml").write_text(rule)
    written = tmp_path / "early-warning.json"
    with monkeypatch.context() as patched:
        patched.setattr(subprocess, "check_output", container.check_output)
        patched.setattr(subprocess, "run", container.run)
        CliRunner().invoke(app, ["watch", "-o", str(written)])
    warning = json.loads(written.read_text())
    assert warning["feed_gaps"] == []

    original = machine.report
    monkeypatch.setattr(machine, "report", lambda: original(warning=warning))
    payload = shown("system,trivy")
    wanted = {f"{product}_runtime_unverified" for product in running or ["php"]}
    assert wanted <= {gap["reason"] for gap in warning["coverage_gaps"]}
    assert payload["early_warning"]["actionable"] is None
    assert payload["overall_status"] == "partial_verified"


# ── Every combination ────────────────────────────────────────────────────────

RUNNING = ([], ["php"], ["nginx"], ["php", "nginx"])
STARTED_BY = ("name", "script")
ANSWER = ("same version", "other version", "off PATH")
IMAGE = ("labels", "versions", "nothing", "unreadable")
EXCLUDED = (False, True)
OWNER = {
    "docker, systemd": IN_DOCKER,
    "docker, cgroupfs": f"0::/docker/{ID}",
    "docker, not shown": f"0::/system.slice/docker-{'e' * 64}.scope",
    "podman": f"0::/machine.slice/libpod-{'e' * 64}.scope",
    "kubernetes": f"0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-{'e' * 64}.scope",
    "lxc": "0::/lxc.payload.one/system.slice/web.service",
    "own cgroup namespace": "0::/",
    "unknown": None,
    "host": "0::/system.slice/web.service",
}


def image_config(running, started_by, image):
    if image == "unreadable":
        return None
    named = [PROGRAMS[product][0] for product in running]
    config = {"Cmd": named if started_by == "name" and named else ["/start.sh"]}
    if image == "labels":
        config["Labels"] = {"php": "8.3", "proxy": "nginx"}
    elif image == "versions":
        config["Env"] = [f"PHP_VERSION={PHP}", f"NGINX_VERSION={NGINX}"]
    return config


@pytest.mark.parametrize("owner", OWNER)
def test_no_combination_is_verified_without_evidence(
    owner, monkeypatch, tmp_path, tmp_path_factory
):
    wrong, verified, combinations = [], [], 0
    for running in RUNNING:
        proc = tmp_path_factory.mktemp("proc")
        (proc / "1").mkdir()
        (proc / "1" / "comm").write_text("systemd\n")
        (proc / "1" / "cgroup").write_text("0::/init.scope\n")
        run_program(proc, "70", "php", IN_DOCKER)  # something else that runs in ``web``
        (proc / "70" / "comm").write_text("sleep\n")
        (proc / "70" / "exe").unlink()
        for pid, product in enumerate(running, 77):
            run_program(proc, str(pid), product, OWNER[owner])
        monkeypatch.setattr(early_warning, "HOST_PROC", proc)
        for case in itertools.product(STARTED_BY, ANSWER, IMAGE, EXCLUDED):
            started_by, answer, image, excluded = case
            combinations += 1
            answers = {
                "same version": {"php": PHP, "nginx": NGINX},
                "other version": {"php": "8.4.1", "nginx": "1.28.0"},
                "off PATH": {},
            }[answer]
            container = Container(config=image_config(running, started_by, image), answers=answers)
            rule = {"container": "web", "reason": "r"}
            with monkeypatch.context() as patched:
                patched.setattr(subprocess, "check_output", container.check_output)
                patched.setattr(subprocess, "run", container.run)
                inventory = early_warning.collect_inventory(
                    php_policy={"exclude": [rule] if excluded else [], "include": []}
                )
            warning = clean_warning() | {
                "coverage_gaps": inventory["gaps"],
                "observed_runtimes": inventory["assets"],
            }
            payload = guardian.build_payload(clean_scan(), warning, tmp_path, START)
            is_verified = payload["overall_status"] == "verified"

            # Written without looking at the code: a program counts only with its own evidence.
            in_web = owner in ("docker, systemd", "docker, cgroupfs")
            evidence = {
                "php": in_web
                and not excluded
                and (image == "versions" or (answer == "same version")),
                "nginx": in_web and answer == "same version",
            }
            missing = [product for product in running if not evidence[product]]
            reasons = {gap["reason"] for gap in inventory["gaps"]}
            named = all(
                {f"{product}_runtime_unverified", f"embedded_{product}_unverified"} & reasons
                for product in missing
            )
            if (missing or excluded) and (is_verified or not named):
                wrong.append((running, *case))
            if is_verified:
                verified.append((running, *case))
    assert combinations == 192
    assert wrong == []
    assert any(running == [] for running, *_ in verified)
    if owner.startswith("docker, ") and owner != "docker, not shown":
        assert any(running == ["php", "nginx"] for running, *_ in verified)
    else:
        assert all(running == [] for running, *_ in verified)


# ── What a process runs ──────────────────────────────────────────────────────

MODULE = "/usr/lib/apache2/modules/libphp8.3.so"


def one_process(tmp_path, *, comm, content=None, exe="program", module=None, state="S"):
    pid = tmp_path / "77"
    (pid / "map_files").mkdir(parents=True)
    (pid / "comm").write_text(comm + "\n")
    (pid / "stat").write_text(f"77 ({comm}) {state} 1 1\n")
    program = tmp_path / exe
    program.write_text("X" if content is None or module else content)
    (pid / "exe").symlink_to(program)
    if module:
        (pid / "maps").write_text(f"00400000-00500000 r--p 00000000 08:01 12 {module}\n")
        if content is not None:
            (pid / "map_files" / "400000-500000").write_text(content)
    return early_warning._running_products(pid, {})[0]


HEADER = PROGRAMS["php"][1]
PROCESSES = {
    "a script with #!/usr/bin/php": (
        {"comm": "worker", "exe": "php8.3", "content": HEADER},
        {"php": PHP},
    ),
    "PHP in Apache": ({"comm": "apache2", "module": MODULE, "content": HEADER}, {"php": PHP}),
    "PHP in Apache, module unreadable": ({"comm": "apache2", "module": MODULE}, {"php": None}),
    "PHP in uWSGI": (
        {"comm": "uwsgi", "module": "/usr/lib/uwsgi/plugins/php83_plugin.so", "content": HEADER},
        {"php": PHP},
    ),
    "two versions in one file": (
        {"comm": "php", "content": HEADER + "\nX-Powered-By: PHP/8.1.2"},
        {"php": None},
    ),
    "swoole-cli": ({"comm": "swoole-cli", "content": HEADER}, {"php": PHP}),
    "hestia-php": ({"comm": "hestia-php", "content": HEADER}, {"php": PHP}),
    "hestia-nginx": ({"comm": "hestia-nginx", "content": "nginx"}, {"nginx": None}),
    "a tool that watches PHP": ({"comm": "php-fpm_exporte", "content": "go"}, {"php": None}),
    "no version in the file": ({"comm": "nginx", "content": "nginx"}, {"nginx": None}),
    "gVisor": ({"comm": "runsc-sandbox"}, {"php": None, "nginx": None}),
    "ended": ({"comm": "php-fpm", "content": HEADER, "state": "Z"}, {}),
    "Apache without PHP": ({"comm": "apache2"}, {}),
    "another program": ({"comm": "redis-server"}, {}),
}


@pytest.mark.parametrize("case", PROCESSES)
def test_what_a_process_runs(case, tmp_path):
    process, expected = PROCESSES[case]
    assert one_process(tmp_path, **process) == expected


def test_a_version_across_two_parts_of_a_program_is_found(tmp_path, monkeypatch):
    monkeypatch.setattr(early_warning, "PROGRAM_CHUNK_BYTES", 64)
    program = tmp_path / "php"
    for offset in range(130):
        program.write_bytes(b"\x7f" * offset + b"X-Powered-By: PHP/8.3.17" + b"\0" * 80)
        assert early_warning._program_version(program, "php", {}) == "8.3.17"
    program.write_bytes(b"\0" * 40 + b"X-Powered-By: PHP/8.3.17")
    assert early_warning._program_version(program, "php", {}) == "8.3.17"


# ── The allowlist ────────────────────────────────────────────────────────────

ALLOW = '[[allowlist]]\nfinding_id="CVE-2026-0002"\n'


@pytest.fixture
def kev_listed(monkeypatch):
    async def cves():
        return {"CVE-2026-0002"}

    monkeypatch.setattr(kev, "_fetch_kev_cves", cves)


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])
def test_a_check_with_an_allowlisted_finding_is_not_verified(
    host,  # noqa: F811
    shown,  # noqa: F811
    tmp_path,
    severity,
):
    host.trivy["Results"][0]["Vulnerabilities"] = [vulnerability(severity)]
    (tmp_path / "hardshell.toml").write_text(ALLOW)
    payload = shown("system,trivy")
    assert payload["scan"]["status"] == "partial"
    if severity == "CRITICAL":
        assert payload["scan"]["counts"]["critical"] == 1
        assert payload["overall_status"] == "attention_required"
    else:
        assert payload["scan"]["counts"]["critical"] is None
        assert payload["overall_status"] == "partial_verified"
    assert "CVE-2026-0002" not in json.dumps(payload)


@pytest.mark.usefixtures("kev_listed")
def test_an_allowlisted_finding_in_kev_is_still_open(host, shown, tmp_path):  # noqa: F811
    host.trivy["Results"][0]["Vulnerabilities"] = [vulnerability("LOW")]
    (tmp_path / "hardshell.toml").write_text(ALLOW)
    payload = shown("system,trivy")
    assert payload["scan"]["kev_open"] == 1
    assert payload["overall_status"] == "attention_required"


def test_an_allowlist_that_took_nothing_out_changes_nothing(shown, tmp_path):  # noqa: F811
    (tmp_path / "hardshell.toml").write_text(ALLOW)
    assert shown("system,trivy")["overall_status"] == "verified"


@pytest.mark.parametrize(
    "value", [None, [], {}, "x", {"critical": 0}, {"critical": -1}, {"critical": True}]
)
def test_a_report_that_does_not_say_what_was_taken_out_is_partial(value, tmp_path):
    scan = clean_scan() | {"allowlisted": value}
    payload = guardian.build_payload(scan, clean_warning(), tmp_path, START)
    assert payload["scan"]["status"] == "partial"
    assert payload["overall_status"] == "partial_verified"


# ── The end of the public updates ────────────────────────────────────────────


@pytest.mark.parametrize(
    ("family", "version", "last"),
    [("ubuntu", "24.04", date(2029, 5, 31)), ("ubuntu", "22.04", date(2027, 5, 31))]
    + [("debian", "12", date(2028, 6, 30)), ("alma", "8", date(2029, 5, 31))],
)
def test_support_ends_with_the_free_public_updates(monkeypatch, family, version, last):
    assert os_support._SUPPORTED_UNTIL[family][version] == last
