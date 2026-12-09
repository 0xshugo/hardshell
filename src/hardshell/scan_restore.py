"""Put the last scan's health series back after the Pushgateway lost them.

The Pushgateway keeps nothing on disk, so a restart (host reboot) drops
``hardshell_scan_timestamp{mode}`` until the next scan of that mode. HardshellScanStale cannot
fire for an absent series, so a missed weekly scan would go unnoticed for up to a week. Every
``hardshell watch`` run restores the series from the newest report on disk:

- only when the series is absent, so an existing value is never replaced;
- the timestamp is the report's own, never now or the file mtime, so an old scan stays old;
- under the lock bin/metrics.sh takes to push, so a concurrent scan push is not overwritten.

Only ``hardshell_scan_timestamp`` and ``hardshell_scanner_ok`` are restored. Weekly reports are
over 100 MB and the watch unit is capped at 512 MB, so the report is read line by line and never
loaded whole.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

MODES = ("daily", "weekly")
_SCANNER_NAME = re.compile(r"[a-z0-9_-]{1,64}")
_MAX_FUTURE_SECONDS = 300


def read_scan_health(report: Path) -> tuple[int, dict[str, bool]] | None:
    """``(scan timestamp, {scanner: ok})`` of a ``scan -f json`` report, or None if unusable.

    Relies on the two-space indentation of ``render_json``: only a top-level key starts a line
    with exactly two spaces and a quote, and JSON strings cannot contain a raw newline.
    """
    timestamp: str | None = None
    statuses: dict = {}
    block: list[str] | None = None
    last = ""
    try:
        with report.open(encoding="utf-8") as handle:
            for raw in handle:
                line = raw.rstrip("\n")
                if block is not None:
                    block.append(line)
                    if line.rstrip(",") == "  }":
                        statuses = json.loads("\n".join(block).rstrip(","))
                        block = None
                elif line.startswith('  "timestamp": '):
                    timestamp = json.loads(line.split(": ", 1)[1].rstrip(","))
                elif line.startswith('  "scanner_status": {'):
                    if line.rstrip(",").endswith("{"):
                        block = ["{"]
                last = line or last
        if last != "}" or not isinstance(timestamp, str):
            return None  # truncated or not a report: metrics.sh could not have pushed it either
        # Same value as `date -d "$ts" +%s` in bin/metrics.sh (naive time = local time).
        epoch = int(datetime.fromisoformat(timestamp).timestamp())
        scanners = {
            name: (value.get("status") if isinstance(value, dict) else value) == "ok"
            for name, value in statuses.items()
            if _SCANNER_NAME.fullmatch(name)
        }
    except (OSError, ValueError, OverflowError, AttributeError):
        return None
    return epoch, scanners


def _exposition(timestamp: int, scanners: dict[str, bool]) -> str:
    lines = []
    if scanners:
        lines += [
            "# HELP hardshell_scanner_ok 1 if the scanner finished ok in the latest run, "
            "0 if it failed",
            "# TYPE hardshell_scanner_ok gauge",
            *(f'hardshell_scanner_ok{{scanner="{n}"}} {int(ok)}' for n, ok in scanners.items()),
        ]
    lines += [
        "# HELP hardshell_scan_timestamp Unix timestamp of last scan",
        "# TYPE hardshell_scan_timestamp gauge",
        f"hardshell_scan_timestamp {timestamp}",
    ]
    return "\n".join(lines) + "\n"


async def _missing_modes(client: httpx.AsyncClient, base: str) -> list[str]:
    response = await client.get(f"{base}/api/v1/metrics")
    response.raise_for_status()
    present = {
        group["labels"].get("mode")
        for group in response.json()["data"]
        if group["labels"].get("job") == "hardshell" and "hardshell_scan_timestamp" in group
    }
    return [mode for mode in MODES if mode not in present]


async def _restore_locked(
    client: httpx.AsyncClient, base: str, reports_dir: Path, now: float
) -> list[str]:
    notes = []
    # Asked again under the lock: a scan may have pushed since the first look.
    for mode in await _missing_modes(client, base):
        reports = sorted(reports_dir.glob(f"{mode}-????-??-??.json"))
        if not reports:
            notes.append(f"Scan metrics not restored ({mode}): no report")
            continue
        health = read_scan_health(reports[-1])
        if health is None or health[0] > now + _MAX_FUTURE_SECONDS:
            notes.append(f"Scan metrics not restored ({mode}): unusable {reports[-1].name}")
            continue
        response = await client.post(
            f"{base}/metrics/job/hardshell/mode/{mode}",
            content=_exposition(*health).encode("utf-8"),
            headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
        )
        response.raise_for_status()
        notes.append(f"Scan metrics restored ({mode}) from {reports[-1].name}")
    return notes


async def restore_scan_metrics(
    pushgateway_url: str,
    reports_dir: Path,
    *,
    timeout: float = 3.0,
    now: float | None = None,
) -> list[str]:
    """Best effort: restore absent scan series and return console notes. Never raises."""
    base = pushgateway_url.strip().rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return []
    now = time.time() if now is None else now
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            if not await _missing_modes(client, base):
                return []
            lock = os.open(reports_dir, os.O_RDONLY)
            try:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return []  # a scan is pushing right now; the next run looks again
                return await _restore_locked(client, base, reports_dir, now)
            finally:
                os.close(lock)
    except Exception as exc:  # restoring metrics must never change the watch result
        return [f"Scan metrics restore skipped ({type(exc).__name__})"]
