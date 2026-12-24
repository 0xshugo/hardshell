"""PHP news is left out only for a server that was shown to have no PHP."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hardshell import early_warning, guardian, php_absence
from hardshell.cli import app
from hardshell.intel import kev, vendor
from tests.test_guardian import clean_scan

WEB, OTHER = "a" * 64, "b" * 64
MOUNT = "1 0 8:1 / {} rw,relatime shared:1 - {} source rw\n"


class Server:
    """A host with one running container, as /proc and Docker show them."""

    def __init__(self, base: Path):
        self.proc = base / "proc"
        self.host = base / "host"
        self.web = base / "web"
        self.running = [f"{WEB}\tweb"]
        self.info = "overlay2\t/var/lib/docker\n"
        self.info_error = None
        for root in (self.host, self.web):
            for name in ("etc", "usr/bin", "proc", "srv"):
                (root / name).mkdir(parents=True)
            self.put(root, "usr/bin/nginx")
        self.layers = self.host / "var/lib/docker/overlay2"
        self.layers.mkdir(parents=True)
        self.process(1, self.host, "host", "0::/init.scope")
        self.process(8, self.host, "host", "0::/system.slice/ssh.service")
        self.process(50, self.web, "web", f"0::/system.slice/docker-{WEB}.scope", fs="overlay")

    def put(self, root, name, mode=0o755, content=b""):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)

    def process(self, pid, root, namespace, cgroup, fs="ext4"):
        here = self.proc / str(pid)
        (here / "ns").mkdir(parents=True)
        (here / "root").symlink_to(root)
        (here / "ns" / "mnt").symlink_to(f"mnt:[{namespace}]")
        (here / "cgroup").write_text(cgroup + "\n")
        (here / "comm").write_text("x\n")
        (here / "mountinfo").write_text(MOUNT.format("/", fs) + MOUNT.format("/proc", "proc"))

    def mount(self, pid, point, fs):
        with (self.proc / str(pid) / "mountinfo").open("a") as table:
            table.write(MOUNT.format(point, fs))

    def docker(self, command, **_kwargs):
        if command[1] == "ps":
            assert "--no-trunc" in command
            return "".join(f"{line}\n" for line in self.running)
        assert command[1] == "info"
        if self.info_error:
            raise self.info_error
        return self.info


@pytest.fixture
def server(tmp_path, monkeypatch):
    made = Server(tmp_path)
    monkeypatch.setattr(early_warning, "HOST_PROC", made.proc)
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", (tmp_path / "marker",))
    monkeypatch.setattr(php_absence.subprocess, "check_output", made.docker)
    return made


def inventory(**changes):
    return {"assets": [], "gaps": [], "php_probe_excluded": []} | changes


def is_absent(given, **options):
    return php_absence.look_for_php(given, **options)[0]


def test_a_server_that_was_read_in_full_has_no_php(server):
    nginx = {"asset_id": "web", "product": "nginx"}
    gap = {"asset_id": "host", "reason": "nginx_runtime_unverified"}
    assert is_absent(inventory(assets=[nginx], gaps=[gap]))


# ── PHP somewhere ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    [
        "usr/bin/php",
        "usr/bin/php8.4",
        "usr/sbin/php-fpm8.4",
        "usr/bin/php-cgi",
        "opt/lsws/lsphp83/bin/lsphp",
        "usr/local/bin/frankenphp",
        "opt/swoole-cli",
        "usr/local/hestia/php/sbin/hestia-php",
        "usr/lib/apache2/modules/libphp8.4.so",
        "usr/lib/uwsgi/plugins/php_plugin.so",
        "etc/php/8.4/fpm/php.ini",
        "usr/local/etc/php/php.ini-production",
    ],
)
@pytest.mark.parametrize("place", ["host", "web", "layers"])
def test_php_is_found_on_the_host_in_a_container_and_in_an_image(server, place, name):
    # "layers": an image or a stopped container, which no process shows.
    server.put(getattr(server, place), name, 0o755 if "bin" in name or "swoole" in name else 0o644)
    assert not is_absent(inventory())


def test_a_link_named_php_counts(server):
    (server.web / "usr/bin/php").symlink_to("/opt/runtime")
    assert not is_absent(inventory())


def test_files_about_php_are_not_php(server):
    server.put(server.host, "usr/share/bash-completion/completions/php", 0o644)
    server.put(server.host, "usr/share/vim/syntax/php.vim", 0o644)
    assert is_absent(inventory())


TRACERS = ["phpcalls-bpfcc", "phpflow-bpfcc", "phpstat-bpfcc"]


def test_the_php_tracers_of_an_ubuntu_server_are_not_php(server):
    # bpfcc-tools is part of Ubuntu 24.04 Server: three scripts of about 50 bytes.
    for name in TRACERS:
        server.put(server.host, f"usr/sbin/{name}")
        (server.host / "usr/sbin" / name).write_text("#!/bin/bash\n" + "x" * 42)
    assert is_absent(inventory())


@pytest.mark.parametrize("name", TRACERS)
def test_a_program_with_the_name_of_a_tracer_counts(server, name):
    server.put(server.host, f"usr/sbin/{name}")
    (server.host / "usr/sbin" / name).write_bytes(b"x" * 5000)
    assert not is_absent(inventory())


@pytest.mark.parametrize("name", ["phpcalls", "phpstat-bpfcc2", "php-bpfcc", "php8.3-bpfcc"])
def test_a_name_like_that_of_a_tracer_counts(server, name):
    server.put(server.host, f"usr/sbin/{name}")
    assert not is_absent(inventory())


def test_php_beside_the_tracers_counts(server):
    for name in TRACERS:
        server.put(server.host, f"usr/sbin/{name}")
    server.put(server.layers, "x/diff/usr/bin/php")
    assert not is_absent(inventory())


def test_php_in_a_container_that_docker_does_not_show(server):
    pod = server.host.parent / "pod"
    server.put(pod, "usr/bin/php")
    server.process(70, pod, "pod", f"0::/machine.slice/libpod-{OTHER}.scope", fs="overlay")
    assert not is_absent(inventory())


def test_php_in_a_mount_that_only_the_container_sees(server):
    server.put(server.web, "srv/tools/php")
    server.mount(50, "/srv", "tmpfs")
    assert not is_absent(inventory())


def test_a_php_file_mounted_into_a_container(server):
    server.put(server.web, "srv/php")
    server.mount(50, "/srv/php", "ext4")
    assert not is_absent(inventory())


def test_php_that_a_mount_covers_on_the_host_but_not_for_another_process(server):
    server.put(server.host, "srv/data/bin/php")
    server.mount(1, "/srv/data", "proc")
    assert is_absent(inventory())
    server.process(60, server.host, "without that mount", "0::/system.slice/x.service")
    assert not is_absent(inventory())


# ── Something was not looked at ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "changes",
    [
        {"assets": [{"asset_id": "app", "product": "php"}]},
        {"gaps": [{"asset_id": "app", "reason": "php_runtime_unverified"}]},
        {"gaps": [{"asset_id": "app", "reason": "runtime_probe_timeout"}]},
        {"gaps": [{"asset_id": "app", "reason": "image_changed"}]},
        {"gaps": [{"reason": "runtime_collection_budget_exceeded"}]},
        {"gaps": [{"reason": "a_new_reason"}]},
        {"php_probe_excluded": [{"asset_id": "app"}]},
    ],
    ids=lambda changes: str(next(iter(changes.values()))[0].get("reason", next(iter(changes)))),
)
def test_a_doubt_in_the_inventory(server, changes):
    assert not is_absent(inventory(**changes))


@pytest.mark.parametrize("key", ["assets", "gaps", "php_probe_excluded"])
def test_an_inventory_without_a_part(server, key):
    given = inventory()
    del given[key]
    assert not is_absent(given)


@pytest.mark.parametrize("fs", ["nfs4", "cifs", "fuse.sshfs", "autofs", "something_new"])
@pytest.mark.parametrize("pid", [1, 50])
def test_a_file_system_that_is_not_read(server, fs, pid):
    server.mount(pid, "/srv", fs)
    assert not is_absent(inventory())


def test_a_network_mount_is_not_hidden_by_a_kernel_one(server):
    server.mount(1, "/srv", "nfs4")
    server.mount(1, "/srv", "proc")
    assert not is_absent(inventory())


def test_the_mounts_of_an_ordinary_server_are_fine(server):
    server.mount(1, "/proc/sys/fs/binfmt_misc", "autofs")
    server.mount(1, "/proc/sys/fs/binfmt_misc", "binfmt_misc")
    server.mount(1, "/srv", "tmpfs")
    assert is_absent(inventory())


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("place", ["host", "web"])
def test_a_directory_that_cannot_be_read(server, place):
    closed = getattr(server, place) / "srv"
    closed.chmod(0)
    try:
        assert not is_absent(inventory())
    finally:
        closed.chmod(0o755)


@pytest.mark.parametrize("missing", ["root", "ns/mnt", "mountinfo"])
def test_a_host_that_cannot_be_seen(server, missing):
    (server.proc / "1" / missing).unlink()
    assert not is_absent(inventory())


def test_a_mount_table_that_cannot_be_read(server):
    (server.proc / "50" / "mountinfo").write_text("nonsense\n")
    assert not is_absent(inventory())


def table(server, pid, *mounts):
    """Mounts as (number, parent, file system, directory in it, mount point, type)."""
    (server.proc / str(pid) / "mountinfo").write_text(
        "".join(
            f"{number} {parent} {device} {top} {point} rw shared:1 - {fs} source rw\n"
            for number, parent, device, top, point, fs in mounts
        )
    )


ROOT = (20, 1, "8:1", "/", "/", "ext4")
RUN = (21, 20, "0:25", "/", "/run", "tmpfs")
USER = (22, 21, "0:60", "/", "/run/user/1000", "tmpfs")


@pytest.fixture
def protected(server):
    """A user is logged in, and a service with ProtectHome=yes has a cover over /run/user."""
    (server.host / "run/user/1000").mkdir(parents=True)
    service = server.host.parent / "service"
    (service / "run/user").mkdir(parents=True)
    server.process(60, service, "service", "0::/system.slice/systemd-resolved.service")
    table(server, 1, ROOT, RUN, USER)
    cover = (43, 41, "0:25", "/systemd/inaccessible/dir", "/run/user", "tmpfs")
    server.covered = [(40, 2, *ROOT[2:]), (41, 40, *RUN[2:]), (42, 41, *USER[2:]), cover]
    table(server, 60, *server.covered)
    return server


def test_a_covered_mount_that_was_read_on_the_host(protected):
    assert is_absent(inventory())


def test_php_in_a_mount_that_is_covered_only_for_a_service(protected):
    protected.put(protected.host, "run/user/1000/php")
    assert not is_absent(inventory())


@pytest.mark.parametrize("device, top", [("0:61", "/"), ("0:60", "/other")])
def test_a_covered_mount_that_was_not_read_anywhere(protected, device, top):
    protected.covered[2] = (42, 41, device, top, "/run/user/1000", "tmpfs")
    table(protected, 60, *protected.covered)
    assert not is_absent(inventory())


@pytest.mark.parametrize(
    "cover",
    [
        (23, 22, "0:70", "/", "/run/user/1000", "tmpfs"),
        (23, 21, "0:70", "/", "/run/user", "tmpfs"),
        (23, 20, "0:70", "/", "/run", "tmpfs"),
    ],
)
def test_a_mount_that_is_covered_on_the_host_too_was_not_read(protected, cover):
    table(protected, 1, ROOT, RUN, USER, cover)
    table(protected, 8, ROOT, RUN, USER, cover)
    assert not is_absent(inventory())


def test_a_mount_that_is_gone(server):
    table(server, 50, (30, 2, "0:50", "/", "/", "overlay"), (31, 30, "8:9", "/", "/gone", "ext4"))
    assert not is_absent(inventory())


def test_a_process_that_ends_during_the_walk(server, monkeypatch):
    server.put(server.web, "usr/bin/php")
    real = os.scandir

    def scandir(path):
        if str(path) == str(server.proc / "50" / "root" / "usr"):
            (server.proc / "50" / "root").unlink()  # its files now look deleted
        return real(path)

    monkeypatch.setattr(php_absence.os, "scandir", scandir)
    assert not is_absent(inventory())


def test_a_running_container_without_a_process_here(server):
    server.running.append(OTHER)  # Docker on another machine, or started meanwhile
    assert not is_absent(inventory())


@pytest.mark.parametrize(
    "info",
    ["btrfs\t/var/lib/docker\n", "overlay2\t/elsewhere\n", "overlayfs\t/var/lib/docker\n", "\n"],
    ids=["driver", "directory", "containerd", "empty"],
)
def test_an_image_store_that_was_not_walked(server, info):
    server.info = info
    assert not is_absent(inventory())


def test_containerd_images_are_walked(server):
    server.info = "overlayfs\t/var/lib/docker\n"
    store = f"var/lib/containerd/{php_absence.CONTAINERD_LAYERS}"
    (server.host / store).mkdir(parents=True)
    assert is_absent(inventory())
    server.put(server.host, f"{store}/snapshots/3/fs/usr/bin/php")
    assert not is_absent(inventory())


@pytest.mark.parametrize(
    "error", [FileNotFoundError("docker"), subprocess.TimeoutExpired("docker", 15)]
)
def test_docker_that_does_not_answer(server, error):
    server.info_error = error
    assert not is_absent(inventory())


def test_out_of_time(server):
    assert not is_absent(inventory(), budget_seconds=-1)


def test_hardshell_inside_a_container(server, tmp_path):
    (tmp_path / "marker").write_text("")
    assert not is_absent(inventory())


# ── A server with a PHP that was seen ───────────────────────────────────────

ELF = b"\x7fELF"
SEEN = {"asset_id": "web", "product": "php", "version": "8.3.7"}


def php(version="8.3.7"):
    return ELF + b"\0" * 99 + f"X-Powered-By: PHP/{version}\0".encode()


def unverified(**changes):
    """The places for which the search adds a gap."""
    _, gaps = php_absence.look_for_php(inventory(**{"assets": [SEEN]} | changes))
    assert all(
        gap == {**gap, "reason": "php_runtime_unverified", "blocks_status": False} for gap in gaps
    )
    return [gap["asset_id"] for gap in gaps]


def test_an_idle_php_in_a_running_image_without_evidence(server):
    # The case of cron: no process, nothing in the metadata of the image, no other PHP.
    server.put(server.web, "opt/app/bin/php", content=php())
    assert unverified(assets=[]) == ["web"]


def test_a_server_without_php_gets_no_gap(server):
    assert unverified(assets=[]) == []


@pytest.mark.parametrize("name", ["usr/local/bin/php", "opt/tool/hestia-php", "opt/swoole-cli"])
@pytest.mark.parametrize(
    "place, version, gaps",
    [
        ("web", "8.3.7", []),
        ("web", "8.1.2", ["web"]),
        ("layers", "8.3.7", []),
        ("layers", "8.1.2", ["host"]),
        ("host", "8.3.7", ["host"]),  # nothing confirms a PHP of the host itself
    ],
)
def test_a_program_needs_a_runtime_of_its_version(server, name, place, version, gaps):
    server.put(getattr(server, place), name, content=php(version))
    assert unverified() == gaps


def test_the_runtime_of_one_container_says_nothing_about_another(server):
    api = server.host.parent / "api"
    server.put(api, "usr/bin/php", content=php())
    server.process(70, api, "api", f"0::/system.slice/docker-{OTHER}.scope", fs="overlay")
    server.running.append(f"{OTHER}\tapi")
    assert unverified() == ["api"]


def test_a_container_that_docker_does_not_show_is_part_of_the_host(server):
    pod = server.host.parent / "pod"
    server.put(pod, "usr/bin/php", content=php())
    server.process(70, pod, "pod", f"0::/machine.slice/libpod-{OTHER}.scope", fs="overlay")
    assert unverified() == ["host"]


@pytest.mark.parametrize(
    "name, content, gaps",
    [
        ("usr/local/bin/docker-php-entrypoint", b"#!/bin/sh\n", []),
        ("usr/bin/php-tool", ELF + b"no version in here", ["web"]),
        ("usr/bin/php", php("8.3.7") + php("8.1.2"), ["web"]),
        ("usr/sbin/php-embed", ELF + b"needs libphp.so", []),
        ("usr/lib/libphp.so", php(), []),
        ("usr/lib/libphp.so", php("8.1.2"), ["web"]),
        ("usr/lib/php_redis.so", ELF + b"get_module", []),
        ("usr/lib/libphp.so", ELF + b"no version in here", ["web"]),
        ("usr/bin/php-ext", ELF + b"get_module", ["web"]),
        ("usr/local/etc/php/php.ini-production", b"", []),
    ],
)
def test_what_a_file_holds_decides(server, name, content, gaps):
    server.put(server.web, name, content=content)
    assert unverified() == gaps


def test_a_link_is_judged_by_what_it_leads_to(server):
    server.put(server.web, "opt/runtime", content=php("8.1.2"))
    server.put(server.host, "opt/runtime", content=php("8.3.7"))
    (server.web / "usr/bin/php").symlink_to("/opt/runtime")  # inside the container
    assert unverified() == ["web"]


def test_a_link_that_leads_nowhere_is_a_trace(server):
    (server.web / "usr/bin/php").symlink_to("/gone")
    assert unverified() == []
    assert unverified(assets=[]) == ["web"]


def test_a_link_in_an_image_does_not_lead_to_the_host(server):
    server.put(server.host, "opt/runtime", content=php("8.1.2"))
    (server.layers / "l1").mkdir()
    (server.layers / "l1/php").symlink_to(server.host / "opt/runtime")
    assert unverified() == ["host"]


@pytest.mark.parametrize("target", ["/opt/runtime", "../../opt/runtime", "/usr/bin/link"])
@pytest.mark.parametrize("version, gaps", [("8.3.7", []), ("8.1.2", ["host"])])
def test_a_link_in_a_layer_starts_at_the_root_of_the_layer(server, target, version, gaps):
    # As Debian does: /usr/bin/php -> /etc/alternatives/php -> /usr/bin/php8.3
    layer = server.layers / "l1/diff"
    server.put(server.host, "opt/runtime", content=php("7.4.1"))  # not what the link means
    server.put(layer, "opt/runtime", content=php(version))
    (layer / "usr/bin").mkdir(parents=True)
    (layer / "usr/bin/link").symlink_to("/opt/runtime")
    (layer / "usr/bin/php").symlink_to(target)
    assert unverified() == gaps


@pytest.mark.parametrize("name", ["php", "php8.3", "libphp.so"])
@pytest.mark.parametrize("target", ["/opt/runtime", "../../opt/runtime", "php"])
def test_a_link_to_another_layer_is_not_cleared_by_a_runtime(server, name, target):
    layer = server.layers / "l1/diff"
    server.put(server.layers / "l2/diff", "opt/runtime", content=php("8.1.2"))
    server.put(server.host, "opt/runtime", content=php())
    (layer / "usr/bin").mkdir(parents=True)
    (layer / "usr/bin" / name).symlink_to(target)
    assert unverified() == ["host"]
    assert not is_absent(inventory())


def test_a_link_in_a_layer_of_containerd(server):
    server.info = "overlayfs\t/var/lib/docker\n"
    layer = server.host / "var/lib/containerd" / php_absence.CONTAINERD_LAYERS / "snapshots/7/fs"
    server.put(layer, "opt/runtime", content=php())
    (layer / "php").symlink_to("/opt/runtime")
    assert unverified() == []
    (layer / "php8").symlink_to("/gone")
    assert unverified() == ["host"]


@pytest.mark.parametrize("new", ["file", "pipe", "link"])
def test_a_program_that_is_replaced_before_it_is_opened(server, monkeypatch, new):
    server.put(server.web, "usr/bin/php", content=php())
    server.put(server.web, "opt/runtime", content=php())
    path = server.web / "usr/bin/php"
    assert unverified() == []
    open_file = os.open

    def replace(name, flags, *rest, **options):
        if str(name).endswith("usr/bin/php"):
            path.rename(server.web / "opt/old")
            if new == "file":
                server.put(server.web, "usr/bin/php", content=php())
            elif new == "pipe":
                os.mkfifo(path)
            else:
                path.symlink_to("/opt/runtime")
        return open_file(name, flags, *rest, **options)

    monkeypatch.setattr(php_absence.os, "open", replace)
    # A link cannot be opened, so the search ends there and the gap is that of the host.
    assert unverified() == (["host"] if new == "link" else ["web"])


def test_an_executable_script_needs_any_confirmed_runtime(server):
    server.put(server.host, "srv/app/php.js", content=b"export default 1\n")
    assert unverified(assets=[]) == ["host"]
    assert unverified() == []
    (server.host / "srv/app/php.js").chmod(0o644)
    assert unverified(assets=[]) == []


def test_a_search_that_was_not_finished_is_a_gap(server):
    server.mount(1, "/srv", "nfs4")
    assert unverified() == ["host"]
    assert unverified(assets=[]) == ["host"]


def test_a_file_that_cannot_be_read_is_a_gap(server, monkeypatch):
    server.put(server.web, "usr/bin/php", content=php())

    def refuse(*_):
        raise PermissionError

    monkeypatch.setattr(php_absence._Search, "_read_version", staticmethod(refuse))
    assert unverified() == ["host"]


def test_a_gap_that_is_already_there_is_not_repeated(server):
    server.put(server.web, "usr/bin/php", content=php("8.1.2"))
    known = {"asset_id": "web", "reason": "php_runtime_unverified"}
    assert unverified(gaps=[known]) == []


@pytest.mark.parametrize("name", ["swoole-cli", "Hestia-PHP", "php8.4", "lsphp", "frankenphp"])
def test_processes_and_files_are_judged_by_the_same_names(server, name):
    assert early_warning.names_product(name, "php")
    server.put(server.host, f"opt/{name}")
    assert unverified(assets=[]) == ["host"]


# ── `hardshell watch` ────────────────────────────────────────────────────────

PHP_GAP = {"source": "https://www.php.net/x", "reason": "origin_request_budget_exhausted"}
NGINX_GAP = {"source": "https://nginx.org/x", "reason": "nginx_severity_unparsed"}


@pytest.fixture
def watch(server, tmp_path, monkeypatch):
    now = datetime.now(UTC).isoformat()
    php = {"advisories": [], "gaps": [PHP_GAP], "observed_at": "2020-01-01T00:00:00+00:00"}
    nginx = {"advisories": [], "gaps": [], "observed_at": now}

    async def fetch_php(**_kwargs):
        if php.get("fail"):
            raise OSError("down")
        return php

    async def fetch_nginx(**_kwargs):
        return nginx

    async def catalog(*_args, **_kwargs):
        return {"observed_at": now, "cves": {"CVE-2020-0001": "2020-01-01"}}

    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("HARDSHELL_PUSHGATEWAY_URL", raising=False)
    monkeypatch.setattr(vendor, "fetch_php", fetch_php)
    monkeypatch.setattr(vendor, "fetch_nginx", fetch_nginx)
    monkeypatch.setattr(kev, "fetch_kev_catalog", catalog)
    monkeypatch.setattr(early_warning, "collect_inventory", lambda **_: inventory())

    def run(*arguments):
        output = tmp_path / "early-warning.json"
        result = CliRunner().invoke(app, ["watch", "-o", str(output), *map(str, arguments)])
        report = json.loads(output.read_text())
        return result.exit_code, report["feed_gaps"], report.get("php_confirmed_absent")

    run.php, run.nginx = php, nginx
    return run


@pytest.mark.parametrize("fail", [False, True], ids=["incomplete", "unreachable"])
def test_watch_without_php_does_not_wait_for_php_news(watch, fail):
    watch.php["fail"] = fail
    assert watch() == (0, [], True)


def test_watch_searches_also_when_the_news_of_php_is_complete(watch, server, tmp_path):
    watch.php.update(gaps=[], observed_at=watch.nginx["observed_at"])
    assert watch() == (0, [], None)
    server.put(server.web, "opt/app/bin/php")
    assert watch() == (0, [], None)  # the exit code of the free check stays the same
    report = json.loads((tmp_path / "early-warning.json").read_text())
    gap = {"asset_id": "web", "reason": "php_runtime_unverified", "blocks_status": False}
    assert report["coverage_gaps"] == [gap]
    now = int(datetime.fromisoformat(report["generated_at"].replace("Z", "+00:00")).timestamp())
    payload = guardian.build_payload(clean_scan(now), report, tmp_path, now)
    assert payload["overall_status"] == "partial_verified"


def test_watch_keeps_the_gaps_of_other_sources(watch):
    watch.nginx["gaps"] = [NGINX_GAP]
    assert watch() == (2, [NGINX_GAP], True)


def test_watch_without_any_fresh_source_stays_unverified(watch):
    watch.nginx["observed_at"] = None
    code, gaps, _ = watch()
    assert (code, [gap["reason"] for gap in gaps]) == (2, ["stale_or_missing_observation"])


@pytest.mark.parametrize("place", ["host", "web", "layers"])
def test_watch_with_php_anywhere_keeps_the_gap(watch, server, place):
    server.put(getattr(server, place), "usr/bin/php")
    code, gaps, absent = watch()
    assert (code, absent) == (2, None)
    assert PHP_GAP in gaps


def test_watch_with_a_supplied_inventory_proves_nothing(watch, tmp_path):
    given = tmp_path / "inventory.json"
    given.write_text(json.dumps(inventory()))
    code, gaps, absent = watch("--inventory", given)
    assert (code, absent) == (2, None)
    assert PHP_GAP in gaps
