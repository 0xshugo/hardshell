"""runtime-eol scanner (SOC report §2-3): Node.js binaries behind or past EOL."""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import typer

from hardshell.cli import _run_scan
from hardshell.config import ScanConfig
from hardshell.scanners import SCANNER_CLASSES
from hardshell.scanners import runtime_eol as rt
from hardshell.scanners.base import ScanIncompleteError
from hardshell.scanners.runtime_eol import (
    ReleaseData,
    RuntimeEolScanner,
    find_node_binaries,
    judge,
    load_release_data,
    owner_of,
    read_node_version,
)

TODAY = date(2026, 12, 13)
INDEX = [
    {"version": "v26.15.0", "security": True},
    {"version": "v26.14.0", "security": False},
    {"version": "v24.24.0", "security": True},
    {"version": "v24.23.1", "security": False},
    {"version": "v22.25.0", "security": False},  # newer than the last security release
    {"version": "v22.24.0", "security": True},
    {"version": "v22.22.2", "security": False},
    {"version": "v20.20.0", "security": True},
]
EOL = [
    {"cycle": "26", "eol": "2029-04-30"},
    {"cycle": "24", "eol": "2028-04-30"},
    {"cycle": "22", "eol": "2027-04-30"},
    {"cycle": "20", "eol": "2026-04-30"},
    {"cycle": "16", "eol": "2023-09-11"},
]
DATA = ReleaseData(INDEX, EOL)


def test_registered_as_a_scanner() -> None:
    assert SCANNER_CLASSES["runtime-eol"] is RuntimeEolScanner


def test_daily_and_weekly_scans_run_it() -> None:
    scan_sh = (Path(__file__).resolve().parents[1] / "bin" / "scan.sh").read_text()
    for line in (ln for ln in scan_sh.splitlines() if ln.strip().startswith("SCANNERS=")):
        assert "runtime-eol" in line, line


@pytest.mark.parametrize(
    ("path", "version", "expected"),
    [
        # Behind the newest security release of its line: high, fixed = newest release.
        ("/usr/bin/node", (22, 22, 2), ("RUNTIME-NODE-OUTDATED", "high", "22.25.0", "apt")),
        (
            "/home/shugo/.nvm/versions/node/v24.12.0/bin/node",
            (24, 12, 0),
            ("RUNTIME-NODE-OUTDATED", "high", "24.24.0", "nvm"),
        ),
        # EOL line: critical, whatever the patch level.
        (
            "/home/runner-user/actions-runner/externals.2.338.2/node20/bin/node",
            (20, 20, 0),
            ("RUNTIME-NODE-EOL", "critical", None, "runner"),
        ),
        (
            "/home/runner-user/actions-runner/_work/__externals__/node16/bin/node",
            (16, 20, 2),
            ("RUNTIME-NODE-EOL", "critical", None, "runner"),
        ),
        # Current: nothing.
        ("/home/linuxbrew/.linuxbrew/Cellar/node/26.15.0/bin/node", (26, 15, 0), None),
        ("/usr/bin/node", (22, 24, 0), None),
        # A line with no data (odd major unknown to both sources): nothing to judge.
        ("/opt/x/bin/node", (27, 0, 0), None),
    ],
)
def test_judge(path: str, version: tuple[int, int, int], expected: tuple | None) -> None:
    finding = judge(Path(path), version, DATA, TODAY)
    if expected is None:
        assert finding is None
        return
    assert finding is not None
    fid, severity, fixed, owner = expected
    assert (finding.id, finding.severity.value, finding.fixed_version) == (fid, severity, fixed)
    assert finding.scanner == "runtime-eol"
    assert finding.affected == "node"
    assert finding.current_version == ".".join(map(str, version))
    assert finding.location == path.lstrip("/")
    assert finding.metadata["owner"] == owner


def test_eol_is_judged_by_date() -> None:
    node20 = Path("/usr/bin/node")
    assert judge(node20, (20, 20, 0), DATA, date(2026, 4, 29)) is None  # last day before EOL
    assert judge(node20, (20, 20, 0), DATA, date(2026, 4, 30)).id == "RUNTIME-NODE-EOL"


@pytest.mark.parametrize(
    ("path", "owner"),
    [
        ("/home/shugo/.cursor-server/bin/abc/node", "ide"),
        ("/home/linuxbrew/.linuxbrew/bin/node", "brew"),
        ("/home/shugo/tools/node", "user"),
        ("/opt/orca/runtimes/bin/node", "unknown"),
    ],
)
def test_owner_of(path: str, owner: str) -> None:
    assert owner_of(Path(path)) == owner


def _node(prefix: Path, body: bytes = b"", header: str | None = None) -> Path:
    binary = prefix / "bin" / "node"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(body)
    binary.chmod(0o755)
    if header is not None:
        h = prefix / "include" / "node" / "node_version.h"
        h.parent.mkdir(parents=True)
        h.write_text(header)
    return binary


def test_version_is_read_without_running_the_binary(tmp_path: Path) -> None:
    header = (
        "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 12\n"
        "#define NODE_PATCH_VERSION 0\n"
    )
    # The "binary" is a shell script that would leave a marker if anything ran it.
    marker = tmp_path / "ran"
    script = f"#!/bin/sh\ntouch {marker}\n".encode()
    assert read_node_version(_node(tmp_path / "nvm", script, header)) == (24, 12, 0)
    url = b"\0" * (rt._CHUNK - 10) + b"https://nodejs.org/download/release/v22.22.2/node.tgz"
    assert read_node_version(_node(tmp_path / "apt", url)) == (22, 22, 2)  # across chunks
    assert read_node_version(_node(tmp_path / "none", script)) is None
    assert not marker.exists()


def test_find_skips_symlinks_and_non_executables(tmp_path: Path) -> None:
    real = _node(tmp_path / "a")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "node").symlink_to(real)
    plain = tmp_path / "c" / "node"
    plain.parent.mkdir()
    plain.write_text("")
    plain.chmod(0o644)
    assert find_node_binaries([str(tmp_path), str(tmp_path / "missing")], 30) == [real]


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _online(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=INDEX if request.url.host == "nodejs.org" else EOL)


def _offline(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("offline", request=request)


async def test_release_data_is_cached_and_used_stale_when_offline(tmp_path: Path) -> None:
    async with _client(_online) as client:
        data, sources = await load_release_data(tmp_path, client)
    assert sources == {"index": "network", "eol": "network"}
    assert data.line(22).latest_security == (22, 24, 0)
    assert data.line(20).eol == date(2026, 4, 30)

    async with _client(_offline) as client:
        _, sources = await load_release_data(tmp_path, client)
    assert sources == {"index": "cache", "eol": "cache"}

    old = time.time() - rt.CACHE_TTL_SECONDS - 60
    for f in tmp_path.glob("node-*.json"):
        os.utime(f, (old, old))
    async with _client(_offline) as client:
        data, sources = await load_release_data(tmp_path, client)
    assert sources == {"index": "stale_cache", "eol": "stale_cache"}
    assert data.line(24).latest == (24, 24, 0)


async def test_scan_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "root"
    url = b"nodejs.org/download/release/v%s/"
    _node(root / "usr", url % b"22.22.2")
    _node(
        root / "home" / "runner-user" / "actions-runner" / "externals" / "node20", url % b"20.1.0"
    )
    _node(root / "opt" / "current", url % b"24.24.0")
    _node(root / "opt" / "unknown", b"no version here")
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "node-index.json").write_text(json.dumps(INDEX))
    (cache / "node-eol.json").write_text(json.dumps(EOL))
    cfg = ScanConfig(runtime_eol_roots=[str(root)], runtime_eol_cache_dir=str(cache))
    scanner = RuntimeEolScanner()
    findings = await scanner.scan(cfg, today=TODAY)
    assert sorted((f.id, f.current_version, f.metadata["owner"]) for f in findings) == [
        ("RUNTIME-NODE-EOL", "20.1.0", "runner"),
        ("RUNTIME-NODE-OUTDATED", "22.22.2", "unknown"),
    ]
    assert scanner.evidence["binaries"] == 4
    assert scanner.evidence["release_data"] == {"index": "cache", "eol": "cache"}
    assert scanner.evidence["unknown_version"] == [str(root / "opt" / "unknown" / "bin" / "node")]


async def test_scan_fails_open_without_release_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def nothing(cache_dir, client=None):
        return ReleaseData(None, None), {"index": "unavailable", "eol": "unavailable"}

    monkeypatch.setattr(rt, "load_release_data", nothing)
    _node(tmp_path / "usr", b"nodejs.org/download/release/v16.0.0/")
    scanner = RuntimeEolScanner()
    cfg = ScanConfig(runtime_eol_roots=[str(tmp_path)], runtime_eol_cache_dir=str(tmp_path))
    assert await scanner.scan(cfg, today=TODAY) == []
    assert scanner.evidence["skipped"] == "release_data_unavailable"


def test_binary_evidence_wins_over_stale_headers(tmp_path: Path) -> None:
    # Headers left from a newer install must not hide an EOL binary.
    header = (
        "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 24\n"
        "#define NODE_PATCH_VERSION 0\n"
    )
    binary = _node(tmp_path / "opt", b"nodejs.org/download/release/v20.20.0/", header)
    assert read_node_version(binary) == (20, 20, 0)


def test_find_reports_roots_whose_walk_timed_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def slow(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1, output=str(tmp_path / "a" / "node").encode())

    monkeypatch.setattr(rt.subprocess, "run", slow)
    timed_out: list[str] = []
    found = find_node_binaries([str(tmp_path)], 1, timed_out)
    assert found == [tmp_path / "a" / "node"] and timed_out == [str(tmp_path)]


async def test_scan_fails_when_the_inventory_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def partial(roots, timeout, timed_out=None, dropped=None, not_searched=None):
        if timed_out is not None:
            timed_out.extend(roots)
        return []

    monkeypatch.setattr(rt, "find_node_binaries", partial)
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "node-index.json").write_text(json.dumps(INDEX))
    (cache / "node-eol.json").write_text(json.dumps(EOL))
    scanner = RuntimeEolScanner()
    cfg = ScanConfig(runtime_eol_roots=[str(tmp_path)], runtime_eol_cache_dir=str(cache))
    with pytest.raises(RuntimeError, match="inventory_incomplete"):
        await scanner.scan(cfg, today=TODAY)
    assert scanner.evidence["incomplete_roots"] == [str(tmp_path)]


URL = b"nodejs.org/download/release/v%s/"


def _config(tmp_path: Path) -> ScanConfig:
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "node-index.json").write_text(json.dumps(INDEX))
    (cache / "node-eol.json").write_text(json.dumps(EOL))
    return ScanConfig(runtime_eol_roots=[str(tmp_path / "root")], runtime_eol_cache_dir=str(cache))


async def _incomplete(cfg: ScanConfig) -> tuple[list, dict]:
    scanner = RuntimeEolScanner()
    with pytest.raises(ScanIncompleteError, match="inventory_incomplete") as exc:
        await scanner.scan(cfg, today=TODAY)
    assert scanner.evidence["failure"] == "inventory_incomplete"
    return exc.value.findings, scanner.evidence


async def test_a_huge_sparse_file_is_cut_off_and_the_rest_is_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rt, "MAX_BINARY_BYTES", 3 * rt._CHUNK)
    cfg = _config(tmp_path)
    huge = _node(tmp_path / "root" / "a")
    os.truncate(huge, 1 << 40)  # 1 TiB of holes
    _node(tmp_path / "root" / "b", URL % b"20.1.0")
    findings, evidence = await _incomplete(cfg)
    assert [f.current_version for f in findings] == ["20.1.0"]
    assert evidence["not_fully_read"] == {"truncated": [str(huge)]}
    assert evidence["unknown_version"] == []


def test_the_per_binary_limit_covers_real_binaries_and_is_exact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert rt.MAX_BINARY_BYTES >= 3 * 130 * 1000 * 1000
    url = URL % b"22.22.2"
    body = b"\0" * (2 * rt._CHUNK) + url
    monkeypatch.setattr(rt, "MAX_BINARY_BYTES", len(body))
    issues: list[str] = []
    assert read_node_version(_node(tmp_path / "fits", body), issues) == (22, 22, 2)
    assert read_node_version(_node(tmp_path / "exact", b"x" * len(body)), issues) is None
    assert issues == []
    assert read_node_version(_node(tmp_path / "over", b"x" * len(url) + body), issues) is None
    assert issues == ["truncated"]


def test_a_truncated_binary_still_uses_its_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rt, "MAX_BINARY_BYTES", 8)
    header = "".join(
        f"#define NODE_{part}_VERSION {n}\n"
        for part, n in (("MAJOR", 20), ("MINOR", 1), ("PATCH", 0))
    )
    issues: list[str] = []
    assert read_node_version(_node(tmp_path / "a", b"x" * 9, header), issues) == (20, 1, 0)
    assert issues == ["truncated"]


async def test_the_total_read_time_is_limited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _config(tmp_path)
    paths = [_node(tmp_path / "root" / n, URL % b"20.1.0") for n in "ab"]
    now = [0.0]
    real_read = os.read

    def slow_read(fd: int, n: int) -> bytes:
        now[0] += rt.READ_BUDGET_SECONDS  # the first read uses up the whole budget
        return real_read(fd, n)

    clock = SimpleNamespace(monotonic=lambda: now[0], time=time.time)
    monkeypatch.setattr(rt, "time", clock)  # this module's clock only, not the event loop's
    monkeypatch.setattr(rt.os, "read", slow_read)
    findings, evidence = await _incomplete(cfg)
    assert [f.location for f in findings] == [str(paths[0]).lstrip("/")]
    assert evidence["not_fully_read"] == {"time_budget": [str(paths[1])]}


@pytest.mark.parametrize("kind", ["fifo", "symlink", "device_symlink", "directory"])
def test_a_file_swapped_after_find_does_not_block(tmp_path: Path, kind: str) -> None:
    binary = tmp_path / "bin" / "node"
    binary.parent.mkdir()
    if kind == "fifo":
        os.mkfifo(binary)  # a plain open() would wait for a writer forever
    elif kind == "symlink":
        binary.symlink_to(_node(tmp_path / "real", URL % b"20.1.0"))
    elif kind == "device_symlink":
        binary.symlink_to("/dev/zero")
    else:
        binary.mkdir()
    issues: list[str] = []
    assert read_node_version(binary, issues) is None
    assert issues == ["not_regular"]


def test_a_device_reached_through_a_swapped_directory_is_not_read(tmp_path: Path) -> None:
    # O_NOFOLLOW only guards the last component; the file type check has to catch this.
    (tmp_path / "bin").symlink_to("/dev")
    issues: list[str] = []
    assert read_node_version(tmp_path / "bin" / "zero", issues) is None
    assert issues == ["not_regular"]


def test_a_fifo_or_endless_header_does_not_block(tmp_path: Path) -> None:
    for name, make in (("fifo", os.mkfifo), ("zero", lambda p: p.symlink_to("/dev/zero"))):
        binary = _node(tmp_path / name)
        header = tmp_path / name / "include" / "node" / "node_version.h"
        header.parent.mkdir(parents=True)
        make(header)
        assert read_node_version(binary) is None


def test_a_file_gone_since_find_is_only_unknown(tmp_path: Path) -> None:
    issues: list[str] = []
    assert read_node_version(tmp_path / "bin" / "node", issues) is None
    assert issues == []


def test_absurd_version_numbers_do_not_crash_the_scan(tmp_path: Path) -> None:
    digits = "9" * 5000  # int() raises ValueError past 4300 digits
    header = "".join(
        f"#define NODE_{part}_VERSION {digits}\n" for part in ("MAJOR", "MINOR", "PATCH")
    )
    url = URL % f"{digits}.0.0".encode()
    assert read_node_version(_node(tmp_path / "a", url, header)) is None


def _owners(monkeypatch: pytest.MonkeyPatch, uid_of) -> None:
    """Pretend the files under tmp_path belong to several users."""
    real = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        fields = list(real(self))
        fields[4] = uid_of(self)
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", lstat)


async def test_one_users_early_paths_cannot_hide_anothers_node(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rt, "MAX_BINARIES", 4)
    cfg = _config(tmp_path)
    fakes = [_node(tmp_path / "root" / f"0fake{i}", URL % b"26.15.0") for i in range(8)]
    victim = _node(tmp_path / "root" / "zz-victim", URL % b"20.1.0")
    system = _node(tmp_path / "root" / "zz-system", URL % b"22.22.2")
    uids = {victim: 1001, system: 0}
    _owners(monkeypatch, lambda p: uids.get(p, 1000))
    findings, evidence = await _incomplete(cfg)
    assert sorted(f.current_version for f in findings) == ["20.1.0", "22.22.2"]
    assert evidence["binaries"] == 4
    assert evidence["dropped_binaries"] == 6
    assert evidence["dropped_sample"] == [str(p) for p in fakes[2:]]


def test_subordinate_uids_share_one_turn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rt, "MAX_BINARIES", 3)
    fakes = [_node(tmp_path / f"0fake{i}") for i in range(4)]
    mine = [_node(tmp_path / f"zz-mine{i}") for i in range(2)]
    _owners(monkeypatch, lambda p: 1000 if p in mine else 100_000 + fakes.index(p))
    assert find_node_binaries([str(tmp_path)], 30) == [mine[0], fakes[0], mine[1]]


def test_nothing_is_dropped_at_the_old_limit(tmp_path: Path) -> None:
    for i in range(201):
        _node(tmp_path / f"{i:03}")
    dropped: list[str] = []
    assert len(find_node_binaries([str(tmp_path)], 30, dropped=dropped)) == 201
    assert dropped == []


async def test_a_timed_out_root_keeps_the_findings_that_were_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _config(tmp_path)
    binary = _node(tmp_path / "root" / "a", URL % b"20.1.0")

    def slow(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1, output=str(binary).encode() + b"\0")

    monkeypatch.setattr(rt.subprocess, "run", slow)
    findings, evidence = await _incomplete(cfg)
    assert [f.current_version for f in findings] == ["20.1.0"]
    assert evidence["incomplete_roots"] == cfg.runtime_eol_roots


async def test_an_incomplete_scan_is_partial_and_keeps_its_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(rt, "MAX_BINARY_BYTES", 64)
    _node(tmp_path / "root" / "a", b"x" * 65)
    _node(tmp_path / "root" / "b", URL % b"16.0.0")
    output = tmp_path / "scan.json"
    cfg = cfg.model_copy(
        update={"scanners": ["runtime-eol"], "format": "json", "output": str(output)}
    )
    with pytest.raises(typer.Exit) as exc:
        await _run_scan(cfg)
    assert exc.value.exit_code == 2
    report = json.loads(output.read_text())
    assert report["status"] == "partial"
    assert report["scanner_status"] == {"runtime-eol": "failed"}
    assert [f["id"] for f in report["findings"]] == ["RUNTIME-NODE-EOL"]
    assert report["summary"]["total"] == 1
    assert list(report["scanner_evidence"]["runtime-eol"]["not_fully_read"]) == ["truncated"]


MOUNT = "36 25 8:1 / {} rw,relatime shared:1 - {} /dev/x rw\n"


@pytest.mark.parametrize(
    ("mounts", "roots", "left_out"),
    [
        ([("/", "ext4")], ["/"], []),
        ([("/", "ext4")], ["/opt"], ["/"]),
        ([("/", "ext4")], [], ["/"]),
        ([("/", "ext4"), ("/home", "ext4")], ["/"], ["/home"]),
        ([("/", "ext4"), ("/srv/my\\040data", "xfs")], ["/"], ["/srv/my data"]),
        ([("/", "ext4"), ("/home", "ext4")], ["/", "/home"], []),
        ([("/", "ext4"), ("/home", "btrfs"), ("/home/a", "btrfs")], ["/", "/home"], ["/home/a"]),
        ([("/", "ext4"), ("/boot", "ext4"), ("/boot/efi", "vfat")], ["/"], []),
        ([("/", "ext4"), ("/var/lib/docker", "ext4"), ("/run", "tmpfs")], ["/"], []),
        ([("/", "ext4"), ("/var/lib/docker-old", "ext4")], ["/"], ["/var/lib/docker-old"]),
        ([("/", "ext4"), ("/same", "ext4")], ["/"], []),
    ],
)
def test_other_file_systems_and_narrow_roots_are_left_out_parts(
    mounts, roots, left_out, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    table = tmp_path / "mountinfo"
    table.write_text("".join(MOUNT.format(*mount) for mount in mounts))
    monkeypatch.setattr(rt, "MOUNTINFO", table)
    monkeypatch.setattr(rt.os.path, "realpath", lambda path: path)
    monkeypatch.setattr(
        rt.os,
        "stat",
        lambda path: SimpleNamespace(st_dev=0 if path in ("/", "/same") else hash(path) or 1),
    )
    assert rt.host_parts_left_out(roots) == left_out


KERNEL_OR_MEMORY = ["proc", "sysfs", "tmpfs", "overlay", "squashfs", "cgroup2", "autofs", "nsfs"]


@pytest.mark.parametrize(
    "fs",
    "ext4 nfs4 cifs smb3 virtiofs 9p fuse.sshfs fuseblk ceph exfat vfat reiserfs "
    "something_new".split()
    + KERNEL_OR_MEMORY,
)
def test_only_file_systems_known_to_hold_no_programs_are_passed_over(
    fs: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    table = tmp_path / "mountinfo"
    table.write_text(MOUNT.format("/", "ext4") + MOUNT.format("/nonexistent-data", fs))
    monkeypatch.setattr(rt, "MOUNTINFO", table)
    assert rt.host_parts_left_out(["/"]) == (
        [] if fs in KERNEL_OR_MEMORY else ["/nonexistent-data"]
    )


@pytest.mark.parametrize(
    ("stderr", "code", "missed"),
    [
        (b"", 0, False),
        (b"find: '/proc/1/x': No such file or directory\n", 1, False),
        (b"find: '/home/a': Permission denied\n", 1, True),
        (b"find: '/home/a': Input/output error\n", 1, True),
        (b"", 2, True),
    ],
)
def test_a_walk_that_could_not_read_everything_is_noted(
    stderr, code, missed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = subprocess.CompletedProcess([], code, stdout=b"", stderr=stderr)
    monkeypatch.setattr(rt.subprocess, "run", lambda *args, **kwargs: done)
    not_searched: list[str] = []
    find_node_binaries([str(tmp_path)], 1, not_searched=not_searched)
    assert not_searched == ([str(tmp_path)] if missed else [])


@pytest.mark.parametrize("left_out", [[], ["/home"]])
async def test_only_a_search_of_the_whole_host_is_complete(
    left_out, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rt, "host_parts_left_out", lambda roots: list(left_out))
    cfg = _config(tmp_path)
    (tmp_path / "root").mkdir()
    scanner = RuntimeEolScanner()
    assert await scanner.scan(cfg, today=TODAY) == []
    assert scanner.evidence["coverage"] == ("partial" if left_out else "complete")


async def test_a_root_that_is_not_there_is_not_a_complete_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rt, "host_parts_left_out", lambda roots: [])
    scanner = RuntimeEolScanner()
    assert await scanner.scan(_config(tmp_path), today=TODAY) == []
    assert scanner.evidence["coverage"] == "partial"
    assert scanner.evidence["not_searched"] == [str(tmp_path / "root")]
