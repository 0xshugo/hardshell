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

Network access goes to 127.0.0.1 only, with a timeout, no proxy and no redirects. Nothing is
written to production paths. Exit status: 0 record produced (gaps included), 2 bad usage.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA = "hardshell.rsi-score/v0"
DEFAULT_PROMETHEUS = "http://127.0.0.1:9099"
DEFAULT_ALERTMANAGER = "http://127.0.0.1:9093"
DEFAULT_SHARED_DIR = Path("/var/lib/hardshell-shared")
DEFAULT_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_SHARED_BYTES = 256 * 1024 * 1024  # daily reports are ~20 MB; share-report caps at 128 MiB

RANGE_STEP_SECONDS = 300
WINDOWS = {"last_24h": timedelta(hours=24), "last_7d": timedelta(days=7)}
CHRONIC_SECONDS = {"over_24h": 24 * 3600, "over_72h": 72 * 3600}

# Thresholds of the existing alert rules (operations/monitoring/rules/hardshell-alerts.yml).
STALE_AFTER_SECONDS = {"watch": 5400, "daily": 93600, "weekly": 691200}
STALE_ALERTS = {"watch": "HardshellWatchStale", "scan": "HardshellScanStale"}
# share-report publishes after watch exits 0, 2 or 3 (operations/share/hardshell-share-report.sh),
# but exit 3 means AI was unavailable, so it is not an "ok" run.
WATCH_OK_EXIT_STATUS = (0, 2)

CASE_STATUSES = ("actionable", "potentially_affected", "needs_evidence", "not_affected")
SHARED_FILES = ("version.json", "early-warning.json", "daily-latest.json", "weekly-latest.json")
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


UNSCORED = {
    "case_reversal_rate": "needs case status across runs; early-warning.json is overwritten each "
    "run. This record stores case_status so the rate can be computed from accumulated records",
    "case_confirmation_rate": "needs case status across runs plus owner action; see "
    "case_reversal_rate and the Orca item gap",
    "advisory_miss": "needs Orca or Linear text that cites an advisory id; not readable here",
    "kev_real_vs_stale": "needs per-finding history; only the latest daily and weekly report "
    "are shared",
    "alert_false_alarm_rate": "needs Orca item outcome labels; there is no durable export "
    "(spec section 1.1 gap). Alert volume is recorded as a proxy input only",
    "action_rate": "needs Orca item state and answers; no durable export (spec section 1.2 gap)",
    "ignored_deferred_autoclosed": "needs Orca item state; no durable export "
    "(spec section 1.2 gap)",
    "time_to_acknowledge": "needs Orca or Linear comment timestamps; the owner ack is not "
    "readable here (Discord is not readable at all)",
    "noise_per_owner_decision": "needs Orca items and Discord counts; neither is readable here",
    "scanner_silent_failure_cross_check": "not implemented in v0; needs consecutive-run "
    "per-scanner finding counts, which the shared files do not retain",
    "scan_delay": "source exists (report timestamp, elapsed_seconds) but is not implemented in v0",
    "scan_coverage": "source exists (trivy-image counts, coverage_gaps) but is not "
    "implemented in v0",
    "ai_readiness_share": "source exists (early-warning.json ai_readiness) but is not "
    "implemented in v0",
}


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
) -> dict[str, Any]:
    now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    for url in (prometheus, alertmanager):
        require_loopback(url)
    prom = Prometheus(fetch, prometheus, timeout)
    shared = load_shared(shared_dir)

    volume = alert_volume(prom, now)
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
        "cases": case_counts(shared, now),
        "unscored": {name: unknown(gap) for name, gap in UNSCORED.items()},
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
    )
    print(json.dumps(record, indent=2, ensure_ascii=False))
    if out_dir is not None:
        print(f"score_report: wrote {write_record(record, out_dir)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
