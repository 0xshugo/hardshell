"""runtime-eol scanner (SOC report §2-3): Node.js binaries behind or past EOL."""

from __future__ import annotations

import json
import os
import time
from datetime import date
from pathlib import Path

import httpx
import pytest

from hardshell.config import ScanConfig
from hardshell.scanners import SCANNER_CLASSES
from hardshell.scanners import runtime_eol as rt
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
    import subprocess

    def slow(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1, output=str(tmp_path / "a" / "node").encode())

    monkeypatch.setattr(rt.subprocess, "run", slow)
    timed_out: list[str] = []
    found = find_node_binaries([str(tmp_path)], 1, timed_out)
    assert found == [tmp_path / "a" / "node"] and timed_out == [str(tmp_path)]


async def test_scan_fails_when_the_inventory_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def partial(roots, timeout, timed_out=None):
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
