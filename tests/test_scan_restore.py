"""Restoring scan health series the Pushgateway lost on restart."""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from hardshell.models import Finding, ScanResult, Severity
from hardshell.reporters.json_report import render_json
from hardshell.scan_restore import read_scan_health, restore_scan_metrics

METRICS_SH = Path(__file__).resolve().parents[1] / "bin" / "metrics.sh"
SCANNED = datetime(2026, 12, 5, 22, 45, 42, 223905, tzinfo=UTC)
NOW = datetime(2026, 12, 10, tzinfo=UTC).timestamp()
needs_shell_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "jq", "curl", "flock")),
    reason="needs bash, jq, curl and flock",
)


class Gateway:
    """The two Pushgateway endpoints used here, on a loopback port."""

    def __init__(self) -> None:
        self.groups: dict[str, str] = {}  # mode -> last pushed body
        self.posts: list[tuple[str, str]] = []
        self.gets = 0
        self.after_get = None
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                data = []
                for mode, body in gateway.groups.items():
                    group = {"labels": {"job": "hardshell", "mode": mode}}
                    group.update({n: {} for n in re.findall(r"^(hardshell_\w+)[{ ]", body, re.M)})
                    data.append(group)
                data.append({"labels": {"job": "hardshell_watch"}})
                self._reply(json.dumps({"status": "success", "data": data}).encode())
                gateway.gets += 1
                if gateway.after_get:
                    gateway.after_get(gateway)

            def do_POST(self):
                mode = self.path.removeprefix("/metrics/job/hardshell/mode/")
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                gateway.posts.append((mode, body))
                gateway.groups[mode] = body
                self._reply(b"")

            def _reply(self, payload):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def gateway():
    fake = Gateway()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def write_report(path: Path, timestamp: datetime = SCANNED, **fields) -> Path:
    fields.setdefault("scanner_status", {"system": "ok", "trivy-image": "failed"})
    result = ScanResult(
        timestamp=timestamp,
        findings=[
            Finding(
                id="X-1",
                scanner="system",
                severity=Severity.CRITICAL,
                title='x\n  "timestamp": "2099-01-01T00:00:00Z",\n}',
                description="d",
                affected="a",
            )
        ],
        status="partial",
        scanner_evidence={"trivy-image": {"timestamp": "2099-01-01T00:00:00Z"}},
        **fields,
    )
    path.write_text(render_json(result), encoding="utf-8")
    return path


@pytest.fixture
def reports(tmp_path):
    write_report(tmp_path / "daily-2026-12-09.json", SCANNED + timedelta(days=3))
    write_report(tmp_path / "weekly-2026-11-29.json", SCANNED - timedelta(days=7))
    write_report(tmp_path / "weekly-2026-12-06.json")
    return tmp_path


def health_lines(body: str) -> list[str]:
    return [x for x in body.splitlines() if re.search(r"hardshell_scan(_timestamp|ner_ok)\b", x)]


def test_read_scan_health(tmp_path):
    report = write_report(tmp_path / "r.json")
    assert read_scan_health(report) == (
        int(SCANNED.timestamp()),
        {"system": True, "trivy-image": False},
    )
    empty = write_report(tmp_path / "e.json", scanner_status={})
    assert read_scan_health(empty) == (int(SCANNED.timestamp()), {})


@pytest.mark.parametrize(
    "damage",
    [
        lambda text: text[: len(text) // 2],  # truncated
        lambda text: json.dumps(json.loads(text)),  # not the indented format
        lambda text: text.replace(SCANNED.strftime("%Y-%m-%dT"), "yesterday "),
        lambda text: "",
    ],
)
def test_unusable_report_is_not_published(tmp_path, damage):
    report = write_report(tmp_path / "r.json")
    report.write_text(damage(report.read_text()))
    assert read_scan_health(report) is None


@pytest.mark.asyncio
async def test_restores_absent_series_with_the_report_timestamp(gateway, reports):
    os.utime(reports / "weekly-2026-12-06.json")  # a fresh mtime must not make the scan fresh
    notes = await restore_scan_metrics(gateway.url, reports, now=NOW)
    assert [mode for mode, _ in gateway.posts] == ["daily", "weekly"]
    assert f"hardshell_scan_timestamp {int(SCANNED.timestamp())}" in gateway.groups["weekly"]
    assert 'hardshell_scanner_ok{scanner="trivy-image"} 0' in gateway.groups["weekly"]
    assert "Scan metrics restored (weekly) from weekly-2026-12-06.json" in notes


@pytest.mark.asyncio
async def test_an_old_report_stays_old(gateway, tmp_path):
    old = SCANNED - timedelta(days=30)
    write_report(tmp_path / "weekly-2026-11-08.json", old)
    await restore_scan_metrics(gateway.url, tmp_path, now=NOW)
    assert f"hardshell_scan_timestamp {int(old.timestamp())}" in gateway.groups["weekly"]


@pytest.mark.asyncio
async def test_never_overwrites_a_present_series(gateway, reports):
    gateway.groups["weekly"] = "hardshell_scan_timestamp 9999999999\n"
    await restore_scan_metrics(gateway.url, reports, now=NOW)
    assert [mode for mode, _ in gateway.posts] == ["daily"]
    assert gateway.groups["weekly"] == "hardshell_scan_timestamp 9999999999\n"
    assert await restore_scan_metrics(gateway.url, reports, now=NOW) == []


@pytest.mark.asyncio
async def test_scan_pushing_between_look_and_lock_wins(gateway, reports):
    def scan_pushes(fake):
        if fake.gets == 1:
            fake.groups = dict.fromkeys(("daily", "weekly"), "hardshell_scan_timestamp 1\n")

    gateway.after_get = scan_pushes
    await restore_scan_metrics(gateway.url, reports, now=NOW)
    assert gateway.posts == []


@pytest.mark.asyncio
async def test_does_nothing_while_a_scan_holds_the_lock(gateway, reports):
    lock = os.open(reports, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert await restore_scan_metrics(gateway.url, reports, now=NOW) == []
        assert gateway.posts == []
    finally:
        os.close(lock)


@pytest.mark.asyncio
async def test_future_or_missing_report_is_skipped(gateway, tmp_path):
    write_report(tmp_path / "weekly-2026-12-06.json", SCANNED + timedelta(days=30))
    notes = await restore_scan_metrics(gateway.url, tmp_path, now=NOW)
    assert gateway.posts == []
    assert notes == [
        "Scan metrics not restored (daily): no report",
        "Scan metrics not restored (weekly): unusable weekly-2026-12-06.json",
    ]


@pytest.mark.asyncio
async def test_unreachable_gateway_and_missing_reports_dir_do_not_raise(gateway, tmp_path):
    notes = await restore_scan_metrics("http://127.0.0.1:1", tmp_path)
    assert notes == ["Scan metrics restore skipped (ConnectError)"]
    notes = await restore_scan_metrics(gateway.url, tmp_path / "absent")
    assert notes == ["Scan metrics restore skipped (FileNotFoundError)"]
    assert await restore_scan_metrics("file:///tmp", tmp_path) == []


def run_metrics_sh(url: str, report: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "HARDSHELL_PUSHGATEWAY_URL": url}
    return subprocess.run(
        [str(METRICS_SH), str(report), "weekly"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )


@needs_shell_tools
@pytest.mark.asyncio
@pytest.mark.parametrize("timestamp", [SCANNED, SCANNED.replace(tzinfo=None)])
async def test_restored_series_match_what_metrics_sh_pushed(gateway, tmp_path, timestamp):
    report = write_report(tmp_path / "weekly-2026-12-06.json", timestamp)
    run_metrics_sh(gateway.url, report)
    pushed = gateway.groups.pop("weekly")
    await restore_scan_metrics(gateway.url, tmp_path, now=NOW)
    assert sorted(health_lines(gateway.groups["weekly"])) == sorted(health_lines(pushed))


@needs_shell_tools
def test_metrics_sh_waits_for_the_restore_lock(gateway, tmp_path):
    report = write_report(tmp_path / "weekly-2026-12-06.json")
    lock = os.open(tmp_path, os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX)
    scan = threading.Thread(target=run_metrics_sh, args=(gateway.url, report))
    try:
        scan.start()
        scan.join(timeout=2)
        assert scan.is_alive() and gateway.posts == []
    finally:
        os.close(lock)
    scan.join(timeout=30)
    assert [mode for mode, _ in gateway.posts] == ["weekly"]
