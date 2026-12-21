#!/usr/bin/env python3
"""RSI stage-0 score report (spec: docs/rsi/security-check-vps.md sections 1 and 8).

Read-only and stdlib only. Computes the section 1 scores that have a source today and writes
one JSON record (schema hardshell.rsi-score/v0) to stdout. With --out DIR it also writes
DIR/rsi-score-YYYYMMDD.json (JST date). A score without a source is
{"value": "unknown", "gap": "<why>"}; it is never zero and never "good".

Sources, all read-only:
  Prometheus   http://127.0.0.1:9099  (instant and range queries)
  Alertmanager http://127.0.0.1:9093  (GET /api/v2/status and /api/v2/alerts)
  Shared files /var/lib/hardshell-shared/{early-warning,daily-latest,weekly-latest,version}.json
  Own history  earlier DIR/rsi-score-YYYYMMDD.json records (only with --out DIR)

The daily and weekly reports are read one finding at a time (they are over 100 MB), using
hardshell.report_stream from this checkout.

Network access goes to 127.0.0.1 only, with a timeout, no proxy and no redirects. Nothing is
written to production paths. Exit status: 0 record produced (gaps included), 2 bad usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))  # also under python -I

from hardshell.report_stream import read_report  # noqa: E402

SCHEMA = "hardshell.rsi-score/v0"
DEFAULT_PROMETHEUS = "http://127.0.0.1:9099"
DEFAULT_ALERTMANAGER = "http://127.0.0.1:9093"
DEFAULT_SHARED_DIR = Path("/var/lib/hardshell-shared")
DEFAULT_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_SHARED_BYTES = 256 * 1024 * 1024  # the share-report cap (HARDSHELL_SHARE_MAX_BYTES)

RANGE_STEP_SECONDS = 300
WINDOWS = {"last_24h": timedelta(hours=24), "last_7d": timedelta(days=7)}
CHRONIC_SECONDS = {"over_24h": 24 * 3600, "over_72h": 72 * 3600}

# Thresholds of the existing alert rules (operations/monitoring/rules/hardshell-alerts.yml).
STALE_AFTER_SECONDS = {"watch": 5400, "daily": 93600, "weekly": 691200}
STALE_ALERTS = {"watch": "HardshellWatchStale", "scan": "HardshellScanStale"}
# share-report publishes after watch exits 0, 2 or 3 (operations/share/hardshell-share-report.sh),
# but exit 3 means AI was unavailable, so it is not an "ok" run.
WATCH_OK_EXIT_STATUS = (0, 2)

# Schedules (root cron, operations/monitoring/rules/hardshell-alerts.yml): daily 06:00 JST,
# weekly Sunday 07:00 JST.
# The watch timer waits 25 minutes after a run ends (hardshell-watch.timer.d/10-interval.conf),
# plus up to 2 minutes of random delay. Intervals here are measured run to run, so they also
# hold the run itself and are compared with 30 minutes, not with the 25-minute idle time.
SCAN_SCHEDULE = {"daily": {"hour": 6, "weekday": None}, "weekly": {"hour": 7, "weekday": 6}}
WATCH_SCHEDULE_SECONDS = 1800
# Runs can be a few minutes apart (manual runs), so a coarser step would miss some.
RUN_STEP_SECONDS = 60
# Jev was removed on 2026-12-15 (PR #148): it no longer exports a readiness series, so it is
# not scored and not an unscored gap.
AI_PROVIDERS = ("llm",)
FINDING_DROP_SHARE = 0.9
SHORT_EPISODE_SECONDS = 15 * 60
FLAGGED_STATUSES = ("actionable", "potentially_affected")
MAX_HISTORY_RECORDS = 60
MAX_RECORD_BYTES = 8 * 1024 * 1024
HISTORY_NAME = re.compile(r"rsi-score-\d{8}\.json")
REASON_CODE = re.compile(r"[a-z0-9_:.-]{1,64}")

CASE_STATUSES = ("actionable", "potentially_affected", "needs_evidence", "not_affected")
SHARED_FILES = ("version.json", "early-warning.json", "daily-latest.json", "weekly-latest.json")
STREAMED_FILES = ("daily-latest.json", "weekly-latest.json")
JST = timezone(timedelta(hours=9))

# Never write the report under these (read-only host rule, spec section 8 method rules).
PRODUCTION_PREFIXES = (
    "/var/lib/hardshell-shared",
    "/var/spool/hardshell-ops",
    "/home/shugo/hardshell",
    "/etc",
    "/usr",
    "/boot",
)

Fetch = Callable[[str, float], bytes]


class SourceError(Exception):
    """A source could not be read; becomes a gap in the record, never a zero."""


# --- time and record helpers -------------------------------------------------------------


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp is not a string")
    moment = datetime.fromisoformat(value)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def unknown(gap: str) -> dict[str, str]:
    return {"value": "unknown", "gap": gap}


def at_entry(moment: datetime, now: datetime) -> dict[str, Any]:
    return {"at": iso(moment), "age_seconds": int((now - moment).total_seconds())}


# --- network (127.0.0.1 only) --------------------------------------------------------------


def require_loopback(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or parts.hostname != "127.0.0.1":
        raise ValueError(f"only http://127.0.0.1 is allowed, got {parts.scheme}://{parts.hostname}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_fetch(url: str, timeout: float) -> bytes:
    """GET url and return the body. No proxy, no redirect, capped size."""
    require_loopback(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with opener.open(request, timeout=timeout) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise SourceError("response too large")
    return body


def get_json(fetch: Fetch, url: str, timeout: float) -> Any:
    require_loopback(url)
    try:
        raw = fetch(url, timeout)
    except SourceError:
        raise
    except Exception as exc:  # any transport failure is a gap
        raise SourceError(f"{type(exc).__name__}: {exc}") from exc
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise SourceError("response is not valid JSON") from exc


class Prometheus:
    def __init__(self, fetch: Fetch, base: str, timeout: float) -> None:
        self._fetch, self._base, self._timeout = fetch, base.rstrip("/"), timeout

    def _call(self, path: str, params: dict[str, Any]) -> Any:
        url = f"{self._base}{path}?{urllib.parse.urlencode(params)}"
        body = get_json(self._fetch, url, self._timeout)
        if not isinstance(body, dict) or body.get("status") != "success":
            error = body.get("errorType") if isinstance(body, dict) else None
            raise SourceError(f"prometheus returned an error ({error or 'unexpected body'})")
        return body["data"]

    def instant(self, query: str, at: datetime) -> list[dict[str, Any]]:
        data = self._call("/api/v1/query", {"query": query, "time": f"{at.timestamp():.3f}"})
        return data["result"]

    def range(self, query: str, start: datetime, end: datetime, step: int) -> list[dict[str, Any]]:
        params = {
            "query": query,
            "start": f"{start.timestamp():.3f}",
            "end": f"{end.timestamp():.3f}",
            "step": step,
        }
        return self._call("/api/v1/query_range", params)["result"]


# --- shared files --------------------------------------------------------------------------


@dataclass
class SharedFile:
    data: Any = None
    error: str | None = None
    modified: datetime | None = None
    size: int = 0


class FindingCounts:
    """Stands in for a report's ``findings`` array: per-scanner counts, not the findings."""

    def __init__(self) -> None:
        self.by_scanner: dict[str, int] = {}
        self.error: Exception | None = None

    def add(self, finding: Any) -> None:
        if self.error:
            return
        try:
            name = finding["scanner"]
            self.by_scanner[name] = self.by_scanner.get(name, 0) + 1
        except (KeyError, TypeError) as exc:  # only the finding counts become a gap
            self.error = exc


def load_report(path: Path) -> Any:
    """A scan report with its ``findings`` array replaced by :class:`FindingCounts`."""
    tallies: list[FindingCounts] = []

    def new_tally() -> FindingCounts:
        tallies.append(FindingCounts())
        return tallies[-1]

    header, tally = read_report(path, new_tally, FindingCounts.add)
    # read_report starts a new sink for each "findings" key and keeps a non-array in header.
    if header is not None and "findings" not in header and len(tallies) > 1:
        header["findings"] = tally
    return header


def load_shared(shared_dir: Path) -> dict[str, SharedFile]:
    loaded = {}
    for name in SHARED_FILES:
        path = shared_dir / name
        item = SharedFile()
        try:
            stat = path.stat()
            item.size, item.modified = stat.st_size, datetime.fromtimestamp(stat.st_mtime, UTC)
            if item.size > MAX_SHARED_BYTES:
                item.error = "file is larger than the read cap"
            elif name in STREAMED_FILES:
                item.data = load_report(path)
            else:
                with path.open("rb") as handle:
                    item.data = json.load(handle)
        except FileNotFoundError:
            item.error = "file is missing"
        except PermissionError:
            item.error = "permission denied"
        except (OSError, ValueError) as exc:
            item.error = f"unreadable ({type(exc).__name__})"
        loaded[name] = item
    return loaded


def shared_gap(item: SharedFile, name: str) -> str:
    return f"{name}: {item.error}"


# --- sections ------------------------------------------------------------------------------

SECTION_ERRORS = (SourceError, KeyError, TypeError, ValueError, IndexError, AttributeError)


def source_inventory(
    prom: Prometheus,
    fetch: Fetch,
    alertmanager: str,
    timeout: float,
    now: datetime,
    shared: dict[str, SharedFile],
) -> dict[str, Any]:
    inventory: dict[str, Any] = {}
    try:
        prom.instant("vector(1)", now)
        inventory["prometheus"] = {"status": "ok"}
    except SECTION_ERRORS as exc:
        inventory["prometheus"] = {"status": "gap", "gap": str(exc)}
    try:
        get_json(fetch, f"{alertmanager.rstrip('/')}/api/v2/status", timeout)
        inventory["alertmanager"] = {"status": "ok"}
    except SECTION_ERRORS as exc:
        inventory["alertmanager"] = {"status": "gap", "gap": str(exc)}
    for name, item in shared.items():
        if item.error:
            inventory[name] = {"status": "gap", "gap": item.error}
        else:
            inventory[name] = {
                "status": "ok",
                "bytes": item.size,
                "modified_at": iso(item.modified) if item.modified else None,
            }
    return inventory


def _episodes(timestamps: list[float], step: int) -> int:
    count, previous = 0, None
    for stamp in sorted(timestamps):
        if previous is None or stamp - previous > step * 1.5:
            count += 1
        previous = stamp
    return count


def summarize_alert_range(result: list[dict[str, Any]], step: int) -> dict[str, Any]:
    """Firing counts by alertname and severity from an ALERTS query_range result.

    series: distinct label sets that fired. episodes: unbroken firing runs. firing_seconds:
    samples times step, so accurate to one step.
    """
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for series in result:
        labels = series["metric"]
        key = (labels.get("alertname", "unknown"), labels.get("severity", "none"))
        stamps = [float(sample[0]) for sample in series["values"]]
        group = groups.setdefault(
            key,
            {
                "alertname": key[0],
                "severity": key[1],
                "series": 0,
                "episodes": 0,
                "firing_seconds": 0,
            },
        )
        group["series"] += 1
        group["episodes"] += _episodes(stamps, step)
        group["firing_seconds"] += len(stamps) * step
    by_alert = sorted(groups.values(), key=lambda g: (-g["firing_seconds"], g["alertname"]))
    return {
        "step_seconds": step,
        "total_series": sum(g["series"] for g in by_alert),
        "total_episodes": sum(g["episodes"] for g in by_alert),
        "firing_seconds": sum(g["firing_seconds"] for g in by_alert),
        "by_alert": by_alert,
    }


def alert_volume(prom: Prometheus, now: datetime) -> dict[str, Any]:
    volume: dict[str, Any] = {}
    for name, span in WINDOWS.items():
        try:
            result = prom.range('ALERTS{alertstate="firing"}', now - span, now, RANGE_STEP_SECONDS)
            volume[name] = summarize_alert_range(result, RANGE_STEP_SECONDS)
        except SECTION_ERRORS as exc:
            volume[name] = unknown(f"ALERTS range query failed: {exc}")
    return volume


def _alert_key(metric: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((k, v) for k, v in metric.items() if k not in ("__name__", "alertstate")))


def chronic_alerts(prom: Prometheus, now: datetime) -> dict[str, Any]:
    try:
        firing = prom.instant('ALERTS{alertstate="firing"}', now)
        active_at = {
            _alert_key(s["metric"]): float(s["value"][1])
            for s in prom.instant("ALERTS_FOR_STATE", now)
        }
        ages, unmatched = [], 0
        for series in firing:
            started = active_at.get(_alert_key(series["metric"]))
            if started is None:
                unmatched += 1
                continue
            labels = series["metric"]
            ages.append(
                (labels.get("alertname", "unknown"), labels.get("severity", "none"), started)
            )
    except SECTION_ERRORS as exc:
        return unknown(f"ALERTS / ALERTS_FOR_STATE query failed: {exc}")
    chronic = sorted(
        (
            {
                "alertname": name,
                "severity": severity,
                "firing_hours": round((now.timestamp() - started) / 3600, 1),
            }
            for name, severity, started in ages
            if now.timestamp() - started > CHRONIC_SECONDS["over_72h"]
        ),
        key=lambda a: -a["firing_hours"],
    )
    counts = {
        label: sum(1 for _, _, started in ages if now.timestamp() - started > limit)
        for label, limit in CHRONIC_SECONDS.items()
    }
    return {
        "firing_now": len(firing),
        **counts,
        "firing_without_active_at": unmatched,
        "chronic_over_72h": chronic,
    }


def alertmanager_snapshot(fetch: Fetch, base: str, timeout: float) -> dict[str, Any]:
    try:
        alerts = get_json(fetch, f"{base.rstrip('/')}/api/v2/alerts", timeout)
        counts: dict[str, int] = {}
        suppressed = 0
        for alert in alerts:
            severity = alert.get("labels", {}).get("severity", "none")
            counts[severity] = counts.get(severity, 0) + 1
            if alert.get("status", {}).get("state") != "active":
                suppressed += 1
        return {"total": len(alerts), "by_severity": counts, "suppressed": suppressed}
    except SECTION_ERRORS as exc:
        return unknown(f"Alertmanager alerts unavailable: {exc}")


def _stale_fires(volume: dict[str, Any], alertname: str) -> dict[str, Any]:
    fires = {}
    for window, summary in volume.items():
        if "gap" in summary:
            fires[window] = unknown(f"alert volume unavailable: {summary['gap']}")
        else:
            fires[window] = sum(
                g["episodes"] for g in summary["by_alert"] if g["alertname"] == alertname
            )
    return fires


def watch_health(
    prom: Prometheus,
    shared: dict[str, SharedFile],
    volume: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    health: dict[str, Any] = {}
    try:
        series = prom.instant("hardshell_watch_last_run_timestamp", now)
        if not series:
            raise SourceError("series hardshell_watch_last_run_timestamp is absent")
        moment = datetime.fromtimestamp(float(series[0]["value"][1]), UTC)
        entry = at_entry(moment, now)
        health["prometheus_last_run"] = entry
        health["stale"] = entry["age_seconds"] > STALE_AFTER_SECONDS["watch"]
    except SECTION_ERRORS as exc:
        gap = f"Prometheus: {exc}"
        health["prometheus_last_run"] = unknown(gap)
        health["stale"] = unknown(gap)
    health["stale_after_seconds"] = STALE_AFTER_SECONDS["watch"]

    version = shared["version.json"]
    try:
        if version.error:
            raise SourceError(shared_gap(version, "version.json"))
        watch = version.data["watch"]
        exit_status = watch.get("exit_status")
        health["last_run"] = {
            **at_entry(parse_time(watch["finished_at"]), now),
            "exit_status": exit_status,
            "service_result": watch.get("service_result"),
            "ok": exit_status in WATCH_OK_EXIT_STATUS,
        }
    except SECTION_ERRORS as exc:
        health["last_run"] = unknown(str(exc))

    early = shared["early-warning.json"]
    try:
        if early.error:
            raise SourceError(shared_gap(early, "early-warning.json"))
        health["last_success"] = {
            **at_entry(parse_time(early.data["generated_at"]), now),
            "basis": "early-warning.json generated_at; published only after a watch run "
            "that exited 0, 2 or 3",
        }
    except SECTION_ERRORS as exc:
        health["last_success"] = unknown(str(exc))
    health["stale_alert_fires"] = _stale_fires(volume, STALE_ALERTS["watch"])
    return health


def scan_health(
    mode: str,
    prom: Prometheus,
    shared: dict[str, SharedFile],
    volume: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    health: dict[str, Any] = {}
    try:
        series = prom.instant(f'hardshell_scan_timestamp{{mode="{mode}"}}', now)
        if not series:
            raise SourceError(f'series hardshell_scan_timestamp{{mode="{mode}"}} is absent')
        entry = at_entry(datetime.fromtimestamp(float(series[0]["value"][1]), UTC), now)
        health["prometheus_last_scan"] = entry
        health["stale"] = entry["age_seconds"] > STALE_AFTER_SECONDS[mode]
    except SECTION_ERRORS as exc:
        gap = f"Prometheus: {exc}"
        health["prometheus_last_scan"] = unknown(gap)
        health["stale"] = unknown(gap)
    health["stale_after_seconds"] = STALE_AFTER_SECONDS[mode]

    name = f"{mode}-latest.json"
    report = shared[name]
    try:
        if report.error:
            raise SourceError(shared_gap(report, name))
        status = report.data["status"]
        scanner_status = report.data.get("scanner_status") or {}
        failed = sorted(k for k, v in scanner_status.items() if v != "ok")
        health["last_report"] = {
            **at_entry(parse_time(report.data["timestamp"]), now),
            "status": status,
            "scanners": len(scanner_status),
            "scanners_not_ok": failed,
        }
        if status == "complete":
            health["last_success"] = {
                "at": health["last_report"]["at"],
                "age_seconds": health["last_report"]["age_seconds"],
            }
        else:
            health["last_success"] = unknown(
                "only the latest report is shared and it is not complete"
            )
    except SECTION_ERRORS as exc:
        health["last_report"] = unknown(str(exc))
        health["last_success"] = unknown(str(exc))
    health["stale_alert_fires"] = _stale_fires(volume, STALE_ALERTS["scan"])
    return health


def case_counts(shared: dict[str, SharedFile], now: datetime) -> dict[str, Any]:
    early = shared["early-warning.json"]
    try:
        if early.error:
            raise SourceError(shared_gap(early, "early-warning.json"))
        data = early.data
        cases = data["cases"]
        by_status = dict.fromkeys(CASE_STATUSES, 0)
        by_reason: dict[str, int] = {}
        case_status: dict[str, str] = {}
        for case in cases:
            status = case["status"]
            by_status[status] = by_status.get(status, 0) + 1
            reason = case.get("reason") or "none"
            by_reason[reason] = by_reason.get(reason, 0) + 1
            case_status[case["case_id"]] = status
        return {
            "generated_at": iso(parse_time(data["generated_at"])),
            "age_seconds": int((now - parse_time(data["generated_at"])).total_seconds()),
            "file_status": data.get("status"),
            "total": len(cases),
            "by_status": by_status,
            "by_reason": dict(sorted(by_reason.items())),
            "feed_gaps": len(data.get("feed_gaps") or []),
            "coverage_gaps": len(data.get("coverage_gaps") or []),
            "case_status": dict(sorted(case_status.items())),
        }
    except SECTION_ERRORS as exc:
        return unknown(str(exc))


def production_tree(shared: dict[str, SharedFile]) -> dict[str, Any]:
    version = shared["version.json"]
    try:
        if version.error:
            raise SourceError(shared_gap(version, "version.json"))
        return {
            "git_commit": version.data.get("git_commit"),
            "git_dirty": version.data.get("git_dirty"),
            "written_at": version.data.get("written_at"),
        }
    except SECTION_ERRORS as exc:
        return unknown(str(exc))


# --- accumulated records ---------------------------------------------------------------------


@dataclass
class History:
    """Earlier records from the --out directory, oldest first."""

    records: list[tuple[datetime, dict[str, Any]]]
    error: str | None = None
    unreadable: int = 0


def load_history(history_dir: Path | None, now: datetime) -> History:
    if history_dir is None:
        return History([], "no history: earlier records are read only with --out DIR")
    records: list[tuple[datetime, dict[str, Any]]] = []
    unreadable = 0
    try:
        if not history_dir.exists():
            return History([])
        names = sorted(p.name for p in history_dir.iterdir() if HISTORY_NAME.fullmatch(p.name))
    except OSError as exc:
        return History([], f"history directory unreadable ({type(exc).__name__})")
    for name in names[-MAX_HISTORY_RECORDS:]:
        try:
            path = history_dir / name
            if path.stat().st_size > MAX_RECORD_BYTES:
                raise ValueError("record too large")
            with path.open("rb") as handle:
                data = json.load(handle)
            if data["schema"] != SCHEMA or not isinstance(data["scores"], dict):
                raise ValueError("not a score record")
            moment = parse_time(data["generated_at"])
        except (OSError, KeyError, TypeError, ValueError):
            unreadable += 1
            continue
        if moment < now:
            records.append((moment, data))
    return History(sorted(records, key=lambda r: r[0]), unreadable=unreadable)


# --- scan delay and coverage -----------------------------------------------------------------


def _reason_code(value: Any) -> str:
    """Reasons are copied only when they look like a code, never as free text."""
    return value if isinstance(value, str) and REASON_CODE.fullmatch(value) else "other"


def _count_reasons(items: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        reason = _reason_code(item.get("reason") if isinstance(item, dict) else None)
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


def _report(shared: dict[str, SharedFile], mode: str) -> dict[str, Any]:
    name = f"{mode}-latest.json"
    item = shared[name]
    if item.error:
        raise SourceError(shared_gap(item, name))
    if not isinstance(item.data, dict):
        raise SourceError(f"{name}: not a JSON object")
    return item.data


def scheduled_slot(mode: str, moment: datetime) -> datetime:
    """The latest scheduled start (JST) at or before moment."""
    plan = SCAN_SCHEDULE[mode]
    local = moment.astimezone(JST)
    slot = local.replace(hour=plan["hour"], minute=0, second=0, microsecond=0)
    if plan["weekday"] is not None:
        slot -= timedelta(days=(slot.weekday() - plan["weekday"]) % 7)
    if slot > local:
        slot -= timedelta(days=1 if plan["weekday"] is None else 7)
    return slot.astimezone(UTC)


def report_delay(mode: str, shared: dict[str, SharedFile], now: datetime) -> dict[str, Any]:
    try:
        reported = parse_time(_report(shared, mode)["timestamp"]).replace(microsecond=0)
    except SECTION_ERRORS as exc:
        return unknown(str(exc))
    slot, due = scheduled_slot(mode, reported), scheduled_slot(mode, now)
    return {
        "schedule": "06:00 JST daily" if mode == "daily" else "Sunday 07:00 JST",
        "report_at": iso(reported),
        "scheduled_at": iso(slot),
        "delay_seconds": int((reported - slot).total_seconds()),
        "latest_due_at": iso(due),
        "latest_due_reported": reported >= due,
        "seconds_since_latest_due": int((now - due).total_seconds()),
    }


def _samples(series_list: list[dict[str, Any]]) -> dict[float, float]:
    return {float(t): float(v) for series in series_list for t, v in series["values"]}


def watch_runs(prom: Prometheus, start: datetime, now: datetime) -> dict[float, float]:
    """{run timestamp: last sample time that showed it}, from the pushed last-run gauge."""
    result = prom.range("hardshell_watch_last_run_timestamp", start, now, RUN_STEP_SECONDS)
    runs: dict[float, float] = {}
    for sample_time, run in sorted(_samples(result).items()):
        runs[run] = sample_time
    return runs


def watch_intervals(prom: Prometheus, now: datetime) -> dict[str, Any]:
    out: dict[str, Any] = {
        "schedule_seconds": WATCH_SCHEDULE_SECONDS,
        "schedule_basis": "start to start: 25 min timer idle time plus jitter and run time",
    }
    for window, span in WINDOWS.items():
        try:
            runs = sorted(watch_runs(prom, now - span, now))
            start = (now - span).timestamp()
            # An interval counts when it ends inside the window.
            intervals = [int(b - a) for a, b in zip(runs, runs[1:], strict=False) if b >= start]
            if not intervals:
                raise SourceError("fewer than two watch runs in the window")
            median = int(statistics.median(intervals))
            out[window] = {
                "runs": sum(1 for run in runs if run >= start),
                "median_interval_seconds": median,
                "max_interval_seconds": max(intervals),
                "median_minus_schedule_seconds": median - WATCH_SCHEDULE_SECONDS,
                "intervals_over_twice_schedule": sum(
                    1 for i in intervals if i > 2 * WATCH_SCHEDULE_SECONDS
                ),
            }
        except SECTION_ERRORS as exc:
            out[window] = unknown(f"watch run history: {exc}")
    return out


def scan_delay(prom: Prometheus, shared: dict[str, SharedFile], now: datetime) -> dict[str, Any]:
    return {
        "basis": "report timestamp minus the latest scheduled start before it, so it includes "
        "the scan run time; an off-schedule rerun counts against the previous slot",
        "daily": report_delay("daily", shared, now),
        "weekly": report_delay("weekly", shared, now),
        "watch": watch_intervals(prom, now),
    }


def report_coverage(mode: str, shared: dict[str, SharedFile]) -> dict[str, Any]:
    try:
        data = _report(shared, mode)
        status = data["scanner_status"]
        expected = sorted(set(status) | set(data.get("scanners_used") or []))
        if not expected:
            raise SourceError(f"{mode}-latest.json lists no scanners")
        ok = [name for name in expected if status.get(name) == "ok"]
        coverage: dict[str, Any] = {
            "report_at": iso(parse_time(data["timestamp"])),
            "expected": len(expected),
            "ok": len(ok),
            "ratio": round(len(ok) / len(expected), 4),
            "not_ok": {n: _reason_code(status.get(n, "missing")) for n in expected if n not in ok},
        }
        images = (data.get("scanner_evidence") or {}).get("trivy-image")
        if isinstance(images, dict) and "images_total" in images:
            coverage["images"] = {
                key: images.get(f"images_{key}")
                for key in ("total", "scanned", "skipped", "failed")
            }
            coverage["images"]["skipped_by_reason"] = _count_reasons(images.get("skipped") or [])
        return coverage
    except SECTION_ERRORS as exc:
        return unknown(str(exc))


def watch_coverage(shared: dict[str, SharedFile]) -> dict[str, Any]:
    early = shared["early-warning.json"]
    try:
        if early.error:
            raise SourceError(shared_gap(early, "early-warning.json"))
        coverage, feed = early.data["coverage_gaps"], early.data["feed_gaps"]
        if not isinstance(coverage, list) or not isinstance(feed, list):
            raise SourceError("early-warning.json gap lists are not lists")
        return {
            "generated_at": iso(parse_time(early.data["generated_at"])),
            "coverage_gaps": len(coverage),
            "coverage_gaps_by_reason": _count_reasons(coverage),
            "feed_gaps": len(feed),
            "feed_gaps_by_reason": _count_reasons(feed),
        }
    except SECTION_ERRORS as exc:
        return unknown(str(exc))


def scan_coverage(shared: dict[str, SharedFile]) -> dict[str, Any]:
    return {
        "basis": "scanners with scanner_status ok over scanners named in scanners_used or "
        "scanner_status of the latest report",
        "daily": report_coverage("daily", shared),
        "weekly": report_coverage("weekly", shared),
        "watch": watch_coverage(shared),
    }


# --- AI readiness ----------------------------------------------------------------------------


def ai_readiness_share(prom: Prometheus, now: datetime) -> dict[str, Any]:
    out: dict[str, Any] = {
        "basis": "hardshell_watch_ai_ready sampled per watch run; a run with AI disabled "
        "keeps the previous value in the Pushgateway",
    }
    for window, span in WINDOWS.items():
        try:
            runs = {
                run: seen
                for run, seen in watch_runs(prom, now - span, now).items()
                if run >= (now - span).timestamp()
            }
            if not runs:
                raise SourceError("no watch run in the window")
            result = prom.range("hardshell_watch_ai_ready", now - span, now, RUN_STEP_SECONDS)
            shares: dict[str, Any] = {}
            for provider in AI_PROVIDERS:
                ready = _samples([s for s in result if s["metric"].get("provider") == provider])
                values = [ready[seen] for seen in runs.values() if seen in ready]
                if not values:
                    shares[provider] = unknown(
                        f"no hardshell_watch_ai_ready{{provider={provider}}} sample for any run"
                    )
                    continue
                ready_runs = sum(1 for v in values if v == 1)
                shares[provider] = {
                    "runs": len(values),
                    "ready_runs": ready_runs,
                    "share": round(ready_runs / len(values), 4),
                    "runs_without_value": len(runs) - len(values),
                }
            out[window] = shares
        except SECTION_ERRORS as exc:
            out[window] = unknown(f"watch AI metrics: {exc}")
    return out


# --- scanner silent failure ------------------------------------------------------------------


def scanner_findings(shared: dict[str, SharedFile]) -> dict[str, Any]:
    """Per-scanner finding counts of the latest reports; stored for the next comparison."""
    out: dict[str, Any] = {}
    for mode in SCAN_SCHEDULE:
        try:
            data = _report(shared, mode)
            status = data["scanner_status"]
            counts = dict.fromkeys(set(status) | set(data.get("scanners_used") or []), 0)
            findings = data["findings"]
            if not isinstance(findings, FindingCounts):
                raise SourceError(f"{mode}-latest.json findings is not a list")
            if findings.error:
                raise findings.error
            counts.update(findings.by_scanner)
            out[mode] = {
                "report_at": iso(parse_time(data["timestamp"])),
                "scanners": {
                    name: {"status": _reason_code(status.get(name)), "findings": count}
                    for name, count in sorted(counts.items())
                },
            }
        except SECTION_ERRORS as exc:
            out[mode] = unknown(str(exc))
    return out


def _earlier_reports(history: History, mode: str, before: datetime) -> list[tuple[datetime, dict]]:
    """Stored counts of reports older than `before`, oldest first, one per report."""
    reports: dict[datetime, dict] = {}
    for _, record in history.records:
        try:
            entry = record["scores"]["scanner_findings"][mode]
            reported = parse_time(entry["report_at"])
            scanners = {
                name: (value["status"], int(value["findings"]))
                for name, value in entry["scanners"].items()
            }
        except SECTION_ERRORS:
            continue
        if reported < before:
            reports[reported] = scanners
    return sorted(reports.items())


def compare_scanner_counts(mode: str, current: dict[str, Any], history: History) -> dict[str, Any]:
    if "gap" in current:
        return unknown(current["gap"])
    if history.error:
        return unknown(history.error)
    earlier = _earlier_reports(history, mode, parse_time(current["report_at"]))
    if not earlier:
        return unknown(f"no earlier record stores per-scanner counts of an older {mode} report")
    compared, suspects = 0, []
    for name, value in current["scanners"].items():
        if value["status"] != "ok":
            continue
        # Baseline: the newest older report in which this scanner ran ok.
        baseline = next(
            ((at, s[name][1]) for at, s in reversed(earlier) if s.get(name, ("", 0))[0] == "ok"),
            None,
        )
        if baseline is None:
            continue
        compared += 1
        at, previous = baseline
        count = value["findings"]
        if previous > 0 and (count == 0 or (previous - count) / previous > FINDING_DROP_SHARE):
            suspects.append(
                {"scanner": name, "previous": previous, "current": count, "previous_at": iso(at)}
            )
    last_at, last = earlier[-1]
    return {
        "report_at": current["report_at"],
        "compared": compared,
        "suspects": suspects,
        "no_longer_reported": sorted(set(last) - set(current["scanners"])),
        "previous_report_at": iso(last_at),
    }


def silent_failure_check(counts: dict[str, Any], history: History) -> dict[str, Any]:
    return {
        "basis": "a scanner reported ok with 0 findings, or more than 90% fewer, than in the "
        "newest older report where it ran ok (and had findings)",
        **{mode: compare_scanner_counts(mode, counts[mode], history) for mode in SCAN_SCHEDULE},
    }


# --- case reversal ---------------------------------------------------------------------------


def case_reversal(
    cases: dict[str, Any], history: History, shared: dict[str, SharedFile], now: datetime
) -> dict[str, Any]:
    if "gap" in cases:
        return unknown(cases["gap"])
    if history.error:
        return unknown(history.error)
    # One hour of slack keeps the record made exactly seven days ago despite timer jitter.
    cutoff = now - WINDOWS["last_7d"] - timedelta(hours=1)
    snapshots: list[tuple[datetime, dict[str, str]]] = []
    for moment, record in history.records:
        if moment < cutoff:
            continue
        try:
            statuses = record["scores"]["cases"]["case_status"]
            snapshots.append((moment, {str(k): str(v) for k, v in statuses.items()}))
        except SECTION_ERRORS:
            continue
    if not snapshots:
        return unknown("no earlier record from the last 7 days stores case_status")
    snapshots.append((now, cases["case_status"]))

    sequences: dict[str, list[str]] = {}
    for _, statuses in snapshots:
        for case_id, status in statuses.items():
            sequences.setdefault(case_id, []).append(status)
    comparable = {k: v for k, v in sequences.items() if len(v) > 1}
    if not comparable:
        return unknown("no case appears in two records from the last 7 days")

    transitions: dict[tuple[str, str], int] = {}
    changed = 0
    for sequence in comparable.values():
        moves = [(a, b) for a, b in zip(sequence, sequence[1:], strict=False) if a != b]
        changed += bool(moves)
        for move in moves:
            transitions[move] = transitions.get(move, 0) + 1
    # Spec section 1.1 divides by every case ever flagged, including one seen only once.
    flagged = {k: v for k, v in sequences.items() if any(s in FLAGGED_STATUSES for s in v)}
    reversed_ids = [k for k, v in flagged.items() if v[-1] == "not_affected"]

    reasons = {
        case["case_id"]: case.get("reason") or "none"
        for case in shared["early-warning.json"].data["cases"]
    }
    by_reason: dict[str, int] = {}
    for case_id in reversed_ids:
        reason = reasons.get(case_id, "case_no_longer_present")
        by_reason[reason] = by_reason.get(reason, 0) + 1
    return {
        "window_start": iso(snapshots[0][0]),
        "records_used": len(snapshots) - 1,
        "records_unreadable": history.unreadable,
        "cases_compared": len(comparable),
        "cases_changed": changed,
        "changed_share": round(changed / len(comparable), 4),
        "transitions": [
            {"from": a, "to": b, "count": n} for (a, b), n in sorted(transitions.items())
        ],
        # Spec section 1.1: flagged cases that moved to not_affected.
        "flagged_cases": len(flagged),
        "reversed_to_not_affected": len(reversed_ids),
        "reversal_rate": round(len(reversed_ids) / len(flagged), 4)
        if flagged
        else unknown("no case was actionable or potentially_affected in the window"),
        "reversed_by_reason": dict(sorted(by_reason.items())),
    }


# --- alert false-alarm proxy -----------------------------------------------------------------


def short_episodes(result: list[dict[str, Any]], start: float, end: float) -> list[dict[str, Any]]:
    step = RUN_STEP_SECONDS
    totals: dict[str, dict[str, int]] = {}
    for series in result:
        name = series["metric"].get("alertname", "unknown")
        runs: list[list[float]] = []
        for stamp in sorted(float(sample[0]) for sample in series["values"]):
            if runs and stamp - runs[-1][1] <= step * 1.5:
                runs[-1][1] = stamp
            else:
                runs.append([stamp, stamp])
        for first, last in runs:
            total = totals.setdefault(name, {"episodes": 0, "resolved": 0, "short": 0})
            total["episodes"] += 1
            if end - last <= step * 1.5:  # still firing
                continue
            seconds = last - first + step
            # Began before the window: the length is unknown unless it is already long.
            if first - start < step and seconds <= SHORT_EPISODE_SECONDS:
                continue
            total["resolved"] += 1
            total["short"] += seconds <= SHORT_EPISODE_SECONDS
    return [
        {
            "alertname": name,
            "episodes": t["episodes"],
            "resolved": t["resolved"],
            "resolved_within_15m": t["short"],
            "share": round(t["short"] / t["resolved"], 4) if t["resolved"] else "unknown",
        }
        for name, t in sorted(totals.items())
    ]


def false_alarm_proxy(prom: Prometheus, now: datetime) -> dict[str, Any]:
    start = now - WINDOWS["last_7d"]
    try:
        result = prom.range('ALERTS{alertstate="firing"}', start, now, RUN_STEP_SECONDS)
        by_alert = short_episodes(result, start.timestamp(), now.timestamp())
    except SECTION_ERRORS as exc:
        return unknown(f"ALERTS range query failed: {exc}")
    resolved = sum(a["resolved"] for a in by_alert)
    short = sum(a["resolved_within_15m"] for a in by_alert)
    return {
        "basis": "proxy, not an owner label: firing episodes of the last 7 days that resolved "
        "within 15 minutes",
        "resolved_episodes": resolved,
        "resolved_within_15m": short,
        "share": round(short / resolved, 4)
        if resolved
        else unknown("no alert episode resolved in the window"),
        "by_alert": by_alert,
    }


UNSCORED = {
    "case_confirmation_rate": "needs the owner action (Orca item answer, playbook applied), which "
    "this script cannot read; status moves to actionable are in case_reversal_rate.transitions",
    "advisory_miss": "needs Orca or Linear text that cites an advisory id; not readable here",
    "kev_real_vs_stale": "needs which KEV ids were known earlier and whether the asset still runs; "
    "only the latest reports are shared and records do not store KEV ids or asset presence",
    "action_rate": "needs Orca item state and answers; there is no export file and this script "
    "does not call the Orca CLI (spec section 1.2 gap)",
    "ignored_deferred_autoclosed": "needs Orca item state and answers; there is no export file "
    "and this script does not call the Orca CLI (spec section 1.2 gap)",
    "time_to_acknowledge": "needs Orca or Linear comment timestamps; the owner ack is not "
    "readable here (Discord is not readable at all)",
    "noise_per_owner_decision": "needs Orca items and Discord counts; neither is readable here",
}
# Computed since they were listed under unscored; the keys stay so old readers still find them.
MOVED_FROM_UNSCORED = (
    "case_reversal_rate",
    "alert_false_alarm_rate",
    "scanner_silent_failure_cross_check",
    "scan_delay",
    "scan_coverage",
    "ai_readiness_share",
)


def unscored_section() -> dict[str, Any]:
    section: dict[str, Any] = {name: unknown(gap) for name, gap in UNSCORED.items()}
    for name in MOVED_FROM_UNSCORED:
        section[name] = {"value": "moved", "see": f"scores.{name}"}
    return section


def collect_gaps(node: Any, path: str = "") -> list[dict[str, str]]:
    """Every {"value": "unknown"/status gap} node in the record, with its dotted path."""
    gaps: list[dict[str, str]] = []
    if isinstance(node, dict):
        if "gap" in node and isinstance(node["gap"], str):
            gaps.append({"score": path, "gap": node["gap"]})
        else:
            for key, value in node.items():
                gaps.extend(collect_gaps(value, f"{path}.{key}" if path else key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            gaps.extend(collect_gaps(value, f"{path}[{index}]"))
    return gaps


def build_record(
    *,
    fetch: Fetch = http_fetch,
    shared_dir: Path = DEFAULT_SHARED_DIR,
    prometheus: str = DEFAULT_PROMETHEUS,
    alertmanager: str = DEFAULT_ALERTMANAGER,
    timeout: float = DEFAULT_TIMEOUT,
    now: datetime | None = None,
    history_dir: Path | None = None,
) -> dict[str, Any]:
    now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    for url in (prometheus, alertmanager):
        require_loopback(url)
    prom = Prometheus(fetch, prometheus, timeout)
    shared = load_shared(shared_dir)

    history = load_history(history_dir, now)

    volume = alert_volume(prom, now)
    cases = case_counts(shared, now)
    findings = scanner_findings(shared)
    scores: dict[str, Any] = {
        "source_inventory": source_inventory(prom, fetch, alertmanager, timeout, now, shared),
        "production_tree": production_tree(shared),
        "scan_health": {
            "watch": watch_health(prom, shared, volume, now),
            "daily": scan_health("daily", prom, shared, volume, now),
            "weekly": scan_health("weekly", prom, shared, volume, now),
        },
        "alert_volume": {
            **volume,
            "chronic": chronic_alerts(prom, now),
            "alertmanager_now": alertmanager_snapshot(fetch, alertmanager, timeout),
        },
        "cases": cases,
        "scan_delay": scan_delay(prom, shared, now),
        "scan_coverage": scan_coverage(shared),
        "ai_readiness_share": ai_readiness_share(prom, now),
        "scanner_findings": findings,
        "scanner_silent_failure_cross_check": silent_failure_check(findings, history),
        "case_reversal_rate": case_reversal(cases, history, shared, now),
        "alert_false_alarm_rate": false_alarm_proxy(prom, now),
        "unscored": unscored_section(),
    }
    return {
        "schema": SCHEMA,
        "period": {
            "start": iso(now - WINDOWS["last_7d"]),
            "end": iso(now),
            "windows": {
                name: f"{int(span.total_seconds() // 3600)}h" for name, span in WINDOWS.items()
            },
        },
        "generated_at": iso(now),
        "scores": scores,
        "gaps": collect_gaps(scores),
    }


# --- output ----------------------------------------------------------------------------------


def check_out_dir(out: str) -> Path:
    path = Path(out).expanduser().resolve()
    for prefix in PRODUCTION_PREFIXES:
        if path == Path(prefix) or path.is_relative_to(prefix):
            raise ValueError(f"refusing to write under production path {prefix}")
    return path


def write_record(record: dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = parse_time(record["generated_at"]).astimezone(JST).strftime("%Y%m%d")
    target = out_dir / f"rsi-score-{stamp}.json"
    temporary = out_dir / f".{target.name}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(temporary, target)
    return target


def main(argv: list[str] | None = None, *, fetch: Fetch = http_fetch) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", metavar="DIR", help="also write DIR/rsi-score-YYYYMMDD.json")
    parser.add_argument("--shared-dir", type=Path, default=DEFAULT_SHARED_DIR)
    parser.add_argument("--prometheus", default=DEFAULT_PROMETHEUS)
    parser.add_argument("--alertmanager", default=DEFAULT_ALERTMANAGER)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)
    try:
        out_dir = check_out_dir(args.out) if args.out else None
        for url in (args.prometheus, args.alertmanager):
            require_loopback(url)
        if not 0 < args.timeout <= 60:
            raise ValueError("--timeout must be between 0 and 60 seconds")
    except ValueError as exc:
        print(f"score_report: {exc}", file=sys.stderr)
        return 2
    record = build_record(
        fetch=fetch,
        shared_dir=args.shared_dir,
        prometheus=args.prometheus,
        alertmanager=args.alertmanager,
        timeout=args.timeout,
        history_dir=out_dir,
    )
    print(json.dumps(record, indent=2, ensure_ascii=False))
    if out_dir is not None:
        print(f"score_report: wrote {write_record(record, out_dir)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
