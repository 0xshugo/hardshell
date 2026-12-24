"""A process that cannot be read is not a coverage gap; a readable, unmatched one still is."""

from __future__ import annotations

from hardshell import early_warning

SHOWN = "0123456789ab"  # as `docker ps` prints it
FULL = SHOWN + "c" * 52
IN_WEB = f"0::/system.slice/docker-{FULL}.scope"


def start(proc, pid, name, cgroup):
    (proc / str(pid)).mkdir()
    (proc / str(pid) / "comm").write_text(name + "\n")
    (proc / str(pid) / "cgroup").write_text(cgroup + "\n")


def asset(product, version, name="web"):
    return {"asset_id": name, "product": product, "version": version}


def gaps(assets, containers=None):
    sightings = early_warning._process_sightings(containers or {})
    return [
        (g["asset_id"], g["reason"]) for g in early_warning._unlinked_sightings(assets, sightings)
    ]


def unreadable(monkeypatch, found):
    """What a watch that is not root gets: the program is seen, its version is not."""
    monkeypatch.setattr(early_warning, "_running_products", lambda pid, known: (found(pid), False))


def test_unreadable_process_in_a_container_with_an_asset_is_no_gap(
    host_without_web_server, monkeypatch
):
    start(host_without_web_server, 7, "nginx", IN_WEB)
    unreadable(monkeypatch, lambda pid: {"nginx": None} if pid.name == "7" else {})
    assert gaps([asset("nginx", "1.27.0")], {SHOWN: "web"}) == []


def test_unreadable_process_in_a_container_without_an_asset_is_still_a_gap(
    host_without_web_server, monkeypatch
):
    start(host_without_web_server, 7, "nginx", IN_WEB)
    unreadable(monkeypatch, lambda pid: {"nginx": None} if pid.name == "7" else {})
    assert gaps([], {SHOWN: "web"}) == [("web", "nginx_runtime_unverified")]


def test_unreadable_processes_do_not_make_the_host_a_gap(host_without_web_server, monkeypatch):
    start(host_without_web_server, 7, "sh", IN_WEB)
    unreadable(monkeypatch, lambda pid: {})
    assert gaps([], {SHOWN: "web"}) == []


def test_readable_unmatched_version_is_still_a_gap(host_without_web_server, monkeypatch):
    start(host_without_web_server, 7, "nginx", IN_WEB)
    monkeypatch.setattr(
        early_warning,
        "_running_products",
        lambda pid, known: ({"nginx": "1.99.0"} if pid.name == "7" else {}, True),
    )
    assert gaps([asset("nginx", "1.27.0")], {SHOWN: "web"}) == [("web", "nginx_runtime_unverified")]


def test_readable_host_nginx_without_asset_is_still_a_gap(host_without_web_server, monkeypatch):
    start(host_without_web_server, 8, "nginx", "0::/system.slice/nginx.service")
    monkeypatch.setattr(
        early_warning,
        "_running_products",
        lambda pid, known: ({"nginx": "1.27.0"} if pid.name == "8" else {}, True),
    )
    assert gaps([]) == [("host", "nginx_runtime_unverified")]


def test_a_missing_process_list_is_still_a_gap(monkeypatch, tmp_path):
    monkeypatch.setattr(early_warning, "HOST_PROC", tmp_path / "missing")
    assert gaps([]) == [
        ("host", "nginx_runtime_unverified"),
        ("host", "php_runtime_unverified"),
    ]


def test_readable_process_with_no_single_version_is_still_a_gap(
    host_without_web_server, monkeypatch
):
    """A readable binary with no or conflicting version markers is not an unreadable one."""
    start(host_without_web_server, 7, "php-fpm", IN_WEB)
    monkeypatch.setattr(
        early_warning,
        "_running_products",
        lambda pid, known: ({"php": None} if pid.name == "7" else {}, True),
    )
    assert gaps([asset("php", "8.3.1")], {SHOWN: "web"}) == [("web", "php_runtime_unverified")]


def test_denied_program_file_marks_the_process_unreadable(tmp_path):
    proc = tmp_path / "9"
    proc.mkdir()
    (proc / "comm").write_text("nginx\n")
    (proc / "exe").symlink_to(tmp_path / "missing-program")
    products, readable = early_warning._running_products(proc, {})
    assert products == {"nginx": None}
    assert readable is False


def test_unreadable_process_with_a_confirmed_unmatched_version_is_still_a_gap(
    host_without_web_server, monkeypatch
):
    start(host_without_web_server, 7, "nginx", IN_WEB)
    monkeypatch.setattr(
        early_warning,
        "_running_products",
        lambda pid, known: ({"nginx": "1.99.0"} if pid.name == "7" else {}, False),
    )
    assert gaps([asset("nginx", "1.27.0")], {SHOWN: "web"}) == [("web", "nginx_runtime_unverified")]


def test_a_container_without_a_visible_process_stays_a_gap_when_some_process_is_unreadable(
    host_without_web_server, monkeypatch
):
    start(host_without_web_server, 7, "sh", "0::/system.slice/web.service")
    unreadable(monkeypatch, lambda pid: {})
    assert gaps([], {SHOWN: "web"}) == [
        ("web", "nginx_runtime_unverified"),
        ("web", "php_runtime_unverified"),
    ]
