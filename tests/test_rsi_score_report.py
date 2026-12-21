"""RSI stage-0 score report: scores, gaps, loopback-only network and output paths.

All HTTP is faked (no Prometheus or Alertmanager is contacted) and every file lives in
tmp_path. One test starts a throwaway server on 127.0.0.1 to exercise the real fetcher.
"""

from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
import sys
import threading
import tracemalloc
import urllib.error
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rsi" / "score_report.py"
_spec = importlib.util.spec_from_file_location("rsi_score_report", SCRIPT)
assert _spec and _spec.loader
sr = importlib.util.module_from_spec(_spec)
sys.modules["rsi_score_report"] = sr
_spec.loader.exec_module(sr)

NOW = datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC)
PROM = "http://127.0.0.1:9099"
AM = "http://127.0.0.1:9093"


def ts(delta: timedelta) -> float:
    return (NOW - delta).timestamp()


def iso(delta: timedelta) -> str:
    return (NOW - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def vector(*items: tuple[dict[str, str], float]) -> dict[str, Any]:
    result = [{"metric": m, "value": [NOW.timestamp(), str(v)]} for m, v in items]
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def matrix(*items: tuple[dict[str, str], list[float]]) -> dict[str, Any]:
    result = [{"metric": m, "values": [[s, "1"] for s in samples]} for m, samples in items]
    return {"status": "success", "data": {"resultType": "matrix", "result": result}}


def samples(start_ago: timedelta, count: int, step: int = 300) -> list[float]:
    first = ts(start_ago)
    return [first + i * step for i in range(count)]


CONTAINER_DOWN = {"alertname": "ContainerDown", "severity": "warning", "name": "app"}
WATCH_STALE = {"alertname": "HardshellWatchStale", "severity": "critical"}
CHRONIC = {"alertname": "DiskUsageHigh", "severity": "warning", "mountpoint": "/"}
RECENT = {"alertname": "ContainerDown", "severity": "warning", "name": "web"}
NO_START = {"alertname": "Orphan", "severity": "warning"}


class FakeHttp:
    """A fake Prometheus and Alertmanager. Records every URL it is asked for."""

    def __init__(self, *, prometheus: bool = True, alertmanager: bool = True) -> None:
        self.prometheus, self.alertmanager = prometheus, alertmanager
        self.urls: list[str] = []
        self.overrides: dict[str, Any] = {}

    def __call__(self, url: str, timeout: float) -> bytes:
        self.urls.append(url)
        assert timeout > 0
        parts = urlsplit(url)
        params = {k: v[0] for k, v in parse_qs(parts.query).items()}
        if parts.port == 9093:
            if not self.alertmanager:
                raise urllib.error.URLError("connection refused")
            return json.dumps(self._alertmanager(parts.path)).encode()
        if not self.prometheus:
            raise urllib.error.URLError("connection refused")
        key = params.get("query", "")
        if key in self.overrides:
            return json.dumps(self.overrides[key]).encode()
        if parts.path == "/api/v1/query_range":
            return json.dumps(self._range(params)).encode()
        return json.dumps(self._instant(key)).encode()

    @staticmethod
    def _alertmanager(path: str) -> Any:
        if path == "/api/v2/status":
            return {"cluster": {"status": "ready"}}
        return [
            {"labels": {"alertname": "A", "severity": "warning"}, "status": {"state": "active"}},
            {"labels": {"alertname": "B", "severity": "critical"}, "status": {"state": "active"}},
            {
                "labels": {"alertname": "C", "severity": "warning"},
                "status": {"state": "suppressed"},
            },
        ]

    @staticmethod
    def _range(params: dict[str, str]) -> dict[str, Any]:
        if params["query"] != 'ALERTS{alertstate="firing"}':
            return matrix()  # no watch history unless a test provides it
        span = float(params["end"]) - float(params["start"])
        # One alert fired in two separate runs (3 and 2 samples) over the last 24 hours.
        day = [
            (CONTAINER_DOWN, samples(timedelta(hours=10), 3) + samples(timedelta(hours=2), 2)),
        ]
        if span <= 24 * 3600 + 1:
            return matrix(*day)
        return matrix(*day, (WATCH_STALE, samples(timedelta(days=3), 4)))

    @staticmethod
    def _instant(query: str) -> dict[str, Any]:
        if query == "vector(1)":
            return vector(({}, 1))
        if query == "hardshell_watch_last_run_timestamp":
            return vector(({"job": "hardshell_watch"}, ts(timedelta(minutes=10))))
        if query == 'hardshell_scan_timestamp{mode="daily"}':
            return vector(({"mode": "daily"}, ts(timedelta(hours=20))))
        if query == 'hardshell_scan_timestamp{mode="weekly"}':
            return vector(({"mode": "weekly"}, ts(timedelta(days=9))))
        if query == 'ALERTS{alertstate="firing"}':
            return vector(
                ({"__name__": "ALERTS", "alertstate": "firing", **CHRONIC}, 1),
                ({"__name__": "ALERTS", "alertstate": "firing", **RECENT}, 1),
                ({"__name__": "ALERTS", "alertstate": "firing", **NO_START}, 1),
            )
        if query == "ALERTS_FOR_STATE":
            return vector(
                ({"__name__": "ALERTS_FOR_STATE", **CHRONIC}, ts(timedelta(hours=80))),
                ({"__name__": "ALERTS_FOR_STATE", **RECENT}, ts(timedelta(hours=2))),
            )
        raise AssertionError(f"unexpected query {query!r}")


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def make_shared(
    root: Path,
    *,
    watch_exit: int | None = 0,
    daily_status: str = "complete",
    omit: tuple[str, ...] = (),
) -> Path:
    shared = root / "shared"
    shared.mkdir()
    files = {
        "version.json": {
            "schema": "hardshell-shared-version/v1",
            "written_at": iso(timedelta(minutes=5)),
            "git_commit": "a" * 40,
            "git_dirty": False,
            "watch": {
                "finished_at": iso(timedelta(minutes=5)),
                "service_result": "success" if watch_exit == 0 else "exit-code",
                "exit_status": watch_exit,
            },
        },
        "early-warning.json": {
            "generated_at": iso(timedelta(hours=2)),
            "status": "needs_review",
            "feed_gaps": [],
            "coverage_gaps": [{"reason": "budget_exhausted"}],
            "ai_readiness": {"jev": {"api_key_sha256": "deadbeef", "request_nonce": "secret"}},
            "cases": [
                {"case_id": "c1", "status": "needs_evidence", "reason": "r1; r2"},
                {"case_id": "c2", "status": "needs_evidence", "reason": "r1; r2"},
                {"case_id": "c3", "status": "potentially_affected", "reason": "r3"},
                {"case_id": "c4", "status": "not_affected"},
            ],
        },
        "daily-latest.json": {
            # Real reports carry microseconds and a Z suffix.
            "timestamp": (NOW - timedelta(hours=18)).strftime("%Y-%m-%dT%H:%M:%S") + ".123456Z",
            "status": daily_status,
            "scanner_status": {"system": "ok", "trivy": "failed"},
            "findings": [],
        },
        "weekly-latest.json": {
            "timestamp": iso(timedelta(days=8)),
            "status": "complete",
            "scanner_status": {"system": "ok", "trivy": "ok", "lynis": "ok"},
            "findings": [],
        },
    }
    for name, data in files.items():
        if name not in omit:
            write_json(shared / name, data)
    return shared


def build(shared: Path, fetch: FakeHttp | None = None) -> dict[str, Any]:
    return sr.build_record(
        fetch=fetch or FakeHttp(), shared_dir=shared, prometheus=PROM, alertmanager=AM, now=NOW
    )


def gap_paths(record: dict[str, Any]) -> set[str]:
    return {g["score"] for g in record["gaps"]}


# --- the full record ---


def test_record_shape_and_source_inventory(tmp_path):
    record = build(make_shared(tmp_path))

    assert record["schema"] == "hardshell.rsi-score/v0"
    assert record["generated_at"] == "2026-12-05T00:00:00Z"
    assert record["period"]["end"] == "2026-12-05T00:00:00Z"
    assert record["period"]["start"] == "2026-11-28T00:00:00Z"
    assert set(record) == {"schema", "period", "generated_at", "scores", "gaps"}
    inventory = record["scores"]["source_inventory"]
    assert set(inventory) == {
        "prometheus",
        "alertmanager",
        "version.json",
        "early-warning.json",
        "daily-latest.json",
        "weekly-latest.json",
    }
    assert {v["status"] for v in inventory.values()} == {"ok"}
    assert record["scores"]["production_tree"]["git_commit"] == "a" * 40
    json.dumps(record)  # serializable


def test_scan_health_freshness_and_last_success(tmp_path):
    health = build(make_shared(tmp_path))["scores"]["scan_health"]

    watch = health["watch"]
    assert watch["prometheus_last_run"]["age_seconds"] == 600
    assert watch["stale"] is False and watch["stale_after_seconds"] == 5400
    assert watch["last_run"]["ok"] is True and watch["last_run"]["exit_status"] == 0
    assert watch["last_success"]["age_seconds"] == 2 * 3600
    assert watch["stale_alert_fires"] == {"last_24h": 0, "last_7d": 1}

    daily = health["daily"]
    assert daily["prometheus_last_scan"]["age_seconds"] == 20 * 3600
    assert daily["stale"] is False
    assert daily["last_report"]["status"] == "complete"
    assert daily["last_report"]["age_seconds"] == 18 * 3600 - 1  # 0.123 s after the hour
    assert daily["last_report"]["scanners_not_ok"] == ["trivy"]
    assert daily["last_success"]["age_seconds"] == 18 * 3600 - 1

    weekly = health["weekly"]
    assert weekly["stale"] is True  # 9 days > 691200 s
    assert weekly["last_report"]["age_seconds"] == 8 * 86400


def test_watch_exit_3_is_not_ok_and_not_published(tmp_path):
    record = build(make_shared(tmp_path, watch_exit=3))
    last_run = record["scores"]["scan_health"]["watch"]["last_run"]
    assert last_run["ok"] is False
    assert last_run["exit_status"] == 3
    assert last_run["service_result"] == "exit-code"


def test_incomplete_report_has_no_known_last_success(tmp_path):
    record = build(make_shared(tmp_path, daily_status="partial"))
    daily = record["scores"]["scan_health"]["daily"]
    assert daily["last_report"]["status"] == "partial"
    assert daily["last_success"]["value"] == "unknown"
    assert "not complete" in daily["last_success"]["gap"]


def test_alert_volume_by_alertname_and_severity(tmp_path):
    volume = build(make_shared(tmp_path))["scores"]["alert_volume"]

    day = volume["last_24h"]
    assert day["step_seconds"] == 300
    assert day["by_alert"] == [
        {
            "alertname": "ContainerDown",
            "severity": "warning",
            "series": 1,
            "episodes": 2,
            "firing_seconds": 5 * 300,
        }
    ]
    week = volume["last_7d"]
    # Sorted by firing time: ContainerDown 1500 s, then HardshellWatchStale 1200 s.
    assert [(a["alertname"], a["severity"]) for a in week["by_alert"]] == [
        ("ContainerDown", "warning"),
        ("HardshellWatchStale", "critical"),
    ]
    assert week["total_series"] == 2
    assert week["total_episodes"] == 3


def test_chronic_alerts_use_alerts_for_state(tmp_path):
    chronic = build(make_shared(tmp_path))["scores"]["alert_volume"]["chronic"]
    assert chronic["firing_now"] == 3
    assert chronic["over_24h"] == 1
    assert chronic["over_72h"] == 1
    assert chronic["firing_without_active_at"] == 1
    assert chronic["chronic_over_72h"] == [
        {"alertname": "DiskUsageHigh", "severity": "warning", "firing_hours": 80.0}
    ]


def test_alertmanager_snapshot(tmp_path):
    snapshot = build(make_shared(tmp_path))["scores"]["alert_volume"]["alertmanager_now"]
    assert snapshot == {"total": 3, "by_severity": {"warning": 2, "critical": 1}, "suppressed": 1}


def test_case_counts_and_history_snapshot(tmp_path):
    cases = build(make_shared(tmp_path))["scores"]["cases"]
    assert cases["total"] == 4
    assert cases["by_status"] == {
        "actionable": 0,
        "potentially_affected": 1,
        "needs_evidence": 2,
        "not_affected": 1,
    }
    assert cases["by_reason"] == {"none": 1, "r1; r2": 2, "r3": 1}
    assert cases["case_status"] == {
        "c1": "needs_evidence",
        "c2": "needs_evidence",
        "c3": "potentially_affected",
        "c4": "not_affected",
    }
    assert cases["age_seconds"] == 2 * 3600
    assert cases["coverage_gaps"] == 1 and cases["feed_gaps"] == 0


def test_unscored_items_are_unknown_with_a_reason(tmp_path):
    record = build(make_shared(tmp_path))
    unscored = record["scores"]["unscored"]
    assert {"case_reversal_rate", "time_to_acknowledge", "alert_false_alarm_rate"} <= set(unscored)
    for name, value in unscored.items():
        if name in sr.MOVED_FROM_UNSCORED:
            continue
        assert set(value) == {"value", "gap"}
        assert value["value"] == "unknown" and value["gap"]
    assert "unscored.time_to_acknowledge" in gap_paths(record)
    assert not [g for g in record["gaps"] if g["score"].startswith("source_inventory")]


def test_no_credentials_from_early_warning_reach_the_record(tmp_path):
    text = json.dumps(build(make_shared(tmp_path)))
    for secret in ("deadbeef", "api_key_sha256", "request_nonce", "secret"):
        assert secret not in text


# --- gaps ---


def test_prometheus_down_gives_gaps_not_zeros(tmp_path):
    record = build(make_shared(tmp_path), FakeHttp(prometheus=False))
    scores = record["scores"]

    assert scores["source_inventory"]["prometheus"]["status"] == "gap"
    assert scores["source_inventory"]["alertmanager"]["status"] == "ok"
    for window in ("last_24h", "last_7d"):
        assert scores["alert_volume"][window]["value"] == "unknown"
    assert scores["alert_volume"]["chronic"]["value"] == "unknown"
    watch = scores["scan_health"]["watch"]
    assert watch["prometheus_last_run"]["value"] == "unknown"
    assert watch["stale"]["value"] == "unknown"
    assert watch["stale_alert_fires"]["last_7d"]["value"] == "unknown"
    # Shared files still give numbers.
    assert watch["last_success"]["age_seconds"] == 2 * 3600
    assert scores["cases"]["total"] == 4
    assert "alert_volume.last_24h" in gap_paths(record)


def test_alertmanager_down_only_affects_alertmanager_parts(tmp_path):
    record = build(make_shared(tmp_path), FakeHttp(alertmanager=False))
    scores = record["scores"]
    assert scores["source_inventory"]["alertmanager"]["status"] == "gap"
    assert scores["alert_volume"]["alertmanager_now"]["value"] == "unknown"
    assert scores["alert_volume"]["last_24h"]["total_series"] == 1


def test_missing_shared_files_are_gaps(tmp_path):
    omitted = ("version.json", "early-warning.json", "daily-latest.json", "weekly-latest.json")
    record = build(make_shared(tmp_path, omit=omitted))
    scores = record["scores"]

    for name in omitted:
        assert scores["source_inventory"][name] == {"status": "gap", "gap": "file is missing"}
    assert scores["cases"]["value"] == "unknown"
    assert scores["production_tree"]["value"] == "unknown"
    assert scores["scan_health"]["watch"]["last_run"]["value"] == "unknown"
    assert scores["scan_health"]["watch"]["last_success"]["value"] == "unknown"
    assert scores["scan_health"]["daily"]["last_report"]["value"] == "unknown"
    assert scores["scan_health"]["weekly"]["last_success"]["value"] == "unknown"
    # Prometheus-backed numbers survive.
    assert scores["scan_health"]["daily"]["prometheus_last_scan"]["age_seconds"] == 20 * 3600
    assert "cases" in gap_paths(record)


def test_corrupt_shared_file_is_a_gap(tmp_path):
    shared = make_shared(tmp_path)
    (shared / "early-warning.json").write_text("{not json", encoding="utf-8")
    record = build(shared)
    assert record["scores"]["source_inventory"]["early-warning.json"]["status"] == "gap"
    assert record["scores"]["cases"]["value"] == "unknown"
    assert "unreadable" in record["scores"]["cases"]["gap"]


def test_malformed_early_warning_is_a_gap(tmp_path):
    shared = make_shared(tmp_path)
    write_json(shared / "early-warning.json", {"generated_at": iso(timedelta(hours=1))})
    assert build(shared)["scores"]["cases"]["value"] == "unknown"


def test_absent_series_is_a_gap_not_stale(tmp_path):
    http = FakeHttp()
    http.overrides["hardshell_watch_last_run_timestamp"] = vector()
    watch = build(make_shared(tmp_path), http)["scores"]["scan_health"]["watch"]
    assert watch["prometheus_last_run"]["value"] == "unknown"
    assert "absent" in watch["prometheus_last_run"]["gap"]
    assert watch["stale"]["value"] == "unknown"


def test_prometheus_error_status_is_a_gap(tmp_path):
    http = FakeHttp()
    http.overrides['ALERTS{alertstate="firing"}'] = {"status": "error", "errorType": "timeout"}
    record = build(make_shared(tmp_path), http)
    assert record["scores"]["alert_volume"]["chronic"]["value"] == "unknown"
    assert "timeout" in record["scores"]["alert_volume"]["chronic"]["gap"]


def test_unexpected_response_shape_is_a_gap(tmp_path):
    http = FakeHttp()
    http.overrides["ALERTS_FOR_STATE"] = {"status": "success", "data": {"result": [{"x": 1}]}}
    record = build(make_shared(tmp_path), http)
    assert record["scores"]["alert_volume"]["chronic"]["value"] == "unknown"


# --- helpers ---


def test_episodes_split_on_gaps_larger_than_one_and_a_half_steps():
    step = 300
    assert sr._episodes([], step) == 0
    assert sr._episodes([0, 300, 600], step) == 1
    assert sr._episodes([0, 300, 750], step) == 1
    assert sr._episodes([0, 300, 800], step) == 2
    assert sr._episodes([900, 0, 300], step) == 2


def test_collect_gaps_walks_nested_and_listed_nodes():
    tree = {"a": {"b": sr.unknown("why")}, "c": [{"gap": "listed"}], "d": {"e": 1}}
    assert sr.collect_gaps(tree) == [
        {"score": "a.b", "gap": "why"},
        {"score": "c[0]", "gap": "listed"},
    ]


# --- network: loopback only ---


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5:9099",
        "http://localhost:9099",
        "http://[::1]:9099",
        "https://127.0.0.1:9099",
        "http://127.0.0.1.evil.example:9099",
        "http://user@evil.example:9099",
        "file:///etc/passwd",
    ],
)
def test_non_loopback_urls_are_refused_before_any_request(tmp_path, url):
    http = FakeHttp()
    with pytest.raises(ValueError, match="127.0.0.1"):
        sr.build_record(
            fetch=http,
            shared_dir=make_shared(tmp_path),
            prometheus=url,
            alertmanager=AM,
            now=NOW,
        )
    assert http.urls == []


def test_every_request_goes_to_loopback_with_a_timeout(tmp_path):
    http = FakeHttp()
    build(make_shared(tmp_path), http)
    assert http.urls
    assert {urlsplit(u).hostname for u in http.urls} == {"127.0.0.1"}
    assert {urlsplit(u).port for u in http.urls} == {9099, 9093}


def test_all_prometheus_requests_are_get_queries_without_side_effects(tmp_path):
    http = FakeHttp()
    build(make_shared(tmp_path), http)
    prom_paths = {urlsplit(u).path for u in http.urls if ":9099" in u}
    assert prom_paths == {"/api/v1/query", "/api/v1/query_range"}
    am_paths = {urlsplit(u).path for u in http.urls if ":9093" in u}
    assert am_paths == {"/api/v2/status", "/api/v2/alerts"}


def test_http_fetch_reads_loopback_and_refuses_redirects():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.end_headers()
                return
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        assert json.loads(sr.http_fetch(f"{base}/x", 2.0)) == {"ok": True}
        with pytest.raises(urllib.error.HTTPError):
            sr.http_fetch(f"{base}/redirect", 2.0)
    finally:
        server.shutdown()
        server.server_close()


def test_http_fetch_refuses_a_non_loopback_host_without_connecting():
    with pytest.raises(ValueError):
        sr.http_fetch("http://192.0.2.1/", 0.1)


def test_unreachable_loopback_port_is_a_gap_not_a_crash(tmp_path):
    record = sr.build_record(
        shared_dir=make_shared(tmp_path),
        prometheus="http://127.0.0.1:1",
        alertmanager="http://127.0.0.1:1",
        timeout=0.5,
        now=NOW,
    )
    assert record["scores"]["source_inventory"]["prometheus"]["status"] == "gap"
    assert record["scores"]["source_inventory"]["alertmanager"]["status"] == "gap"


# --- CLI and output ---


def run_main(capsys, fetch, *argv: str) -> tuple[int, str, str]:
    code = sr.main(list(argv), fetch=fetch)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_main_prints_one_record_and_writes_nothing_without_out(tmp_path, capsys):
    shared = make_shared(tmp_path)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    code, out, _ = run_main(capsys, FakeHttp(), "--shared-dir", str(shared))
    assert code == 0
    record = json.loads(out)
    assert record["schema"] == "hardshell.rsi-score/v0"
    assert sorted(p.name for p in tmp_path.rglob("*")) == before


def test_main_out_writes_a_dated_private_file_equal_to_stdout(tmp_path, capsys):
    shared = make_shared(tmp_path)
    out_dir = tmp_path / "records" / "nested"
    code, out, err = run_main(
        capsys, FakeHttp(), "--shared-dir", str(shared), "--out", str(out_dir)
    )
    assert code == 0
    files = list(out_dir.iterdir())
    assert len(files) == 1
    assert files[0].name.startswith("rsi-score-") and files[0].name.endswith(".json")
    assert len(files[0].name) == len("rsi-score-YYYYMMDD.json")
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert json.loads(files[0].read_text()) == json.loads(out)
    assert str(files[0]) in err


def test_record_file_is_named_by_the_jst_date(tmp_path):
    late_utc = datetime(2026, 12, 5, 16, 30, tzinfo=UTC)  # 2026-12-06 01:30 JST
    record = sr.build_record(
        fetch=FakeHttp(),
        shared_dir=make_shared(tmp_path),
        prometheus=PROM,
        alertmanager=AM,
        now=late_utc,
    )
    path = sr.write_record(record, tmp_path / "out")
    assert path.name == "rsi-score-20261206.json"


def test_rerun_on_the_same_day_replaces_the_file_atomically(tmp_path):
    record = build(make_shared(tmp_path))
    out = tmp_path / "out"
    first = sr.write_record(record, out)
    second = sr.write_record(record, out)
    assert first == second
    assert [p.name for p in out.iterdir()] == [first.name]


@pytest.mark.parametrize(
    "target",
    [
        "/var/lib/hardshell-shared",
        "/var/lib/hardshell-shared/sub",
        "/home/shugo/hardshell/reports",
        "/etc/hardshell",
        "/var/spool/hardshell-ops/results",
    ],
)
def test_main_refuses_production_output_paths(tmp_path, capsys, target):
    http = FakeHttp()
    code, out, err = run_main(
        capsys, http, "--shared-dir", str(make_shared(tmp_path)), "--out", target
    )
    assert code == 2
    assert out == "" and "production path" in err
    assert http.urls == []


def test_main_refuses_a_symlink_into_a_production_path(tmp_path, capsys):
    link = tmp_path / "link"
    link.symlink_to("/etc")
    code, _, err = run_main(
        capsys, FakeHttp(), "--shared-dir", str(make_shared(tmp_path)), "--out", str(link)
    )
    assert code == 2 and "production path" in err


def test_main_rejects_non_loopback_and_bad_timeout(tmp_path, capsys):
    shared = str(make_shared(tmp_path))
    http = FakeHttp()
    for argv in (
        ("--prometheus", "http://10.1.2.3:9099"),
        ("--alertmanager", "http://example.com:9093"),
        ("--timeout", "0"),
        ("--timeout", "600"),
    ):
        code, out, _ = run_main(capsys, http, "--shared-dir", shared, *argv)
        assert code == 2 and out == ""
    assert http.urls == []


def test_script_has_no_third_party_or_write_imports():
    source = SCRIPT.read_text()
    for banned in ("import requests", "import httpx", "import subprocess", "import socket"):
        assert banned not in source


# --- scan delay ---


def valued(*items: tuple[dict[str, str], list[tuple[float, float]]]) -> dict[str, Any]:
    result = [{"metric": m, "values": [[at, str(v)] for at, v in pairs]} for m, pairs in items]
    return {"status": "success", "data": {"resultType": "matrix", "result": result}}


def with_watch_runs(http: FakeHttp, ages: list[int], ready: dict[str, list[int]]) -> FakeHttp:
    """Watch runs `ages` seconds before NOW (oldest first), each seen 60 s after it ran."""
    runs = [NOW.timestamp() - age for age in ages]
    seen = [run + 60 for run in runs]
    http.overrides["hardshell_watch_last_run_timestamp"] = valued(
        ({"job": "hardshell_watch"}, list(zip(seen, runs, strict=True)))
    )
    http.overrides["hardshell_watch_ai_ready"] = valued(
        *(
            ({"provider": name}, list(zip(seen[len(seen) - len(vs) :], vs, strict=True)))
            for name, vs in ready.items()
        )
    )
    return http


class RangeOnly(FakeHttp):
    """Overrides apply to range queries only, so the instant queries keep working."""

    def __call__(self, url: str, timeout: float) -> bytes:
        overrides = self.overrides
        if urlsplit(url).path != "/api/v1/query_range":
            self.overrides = {}
        try:
            return super().__call__(url, timeout)
        finally:
            self.overrides = overrides


def test_scheduled_slot_is_the_latest_jst_start():
    # NOW is Saturday 2026-12-05 09:00 JST.
    assert sr.scheduled_slot("daily", NOW) == datetime(2026, 12, 4, 21, 0, tzinfo=UTC)
    assert sr.scheduled_slot("weekly", NOW) == datetime(2026, 11, 28, 22, 0, tzinfo=UTC)
    just_before = datetime(2026, 12, 5, 20, 59, tzinfo=UTC)  # Sunday 05:59 JST
    assert sr.scheduled_slot("daily", just_before) == datetime(2026, 12, 4, 21, 0, tzinfo=UTC)
    sunday_0630 = datetime(2026, 12, 5, 21, 30, tzinfo=UTC)
    assert sr.scheduled_slot("weekly", sunday_0630) == datetime(2026, 11, 28, 22, 0, tzinfo=UTC)


def test_scan_delay_from_report_timestamps(tmp_path):
    delay = build(make_shared(tmp_path))["scores"]["scan_delay"]
    # The daily report is 18 h before NOW: 15:00 JST on 12-04, 9 h after the 06:00 slot.
    assert delay["daily"]["scheduled_at"] == "2026-12-03T21:00:00Z"
    assert delay["daily"]["delay_seconds"] == 9 * 3600
    assert delay["daily"]["latest_due_at"] == "2026-12-04T21:00:00Z"
    assert delay["daily"]["latest_due_reported"] is False
    assert delay["daily"]["seconds_since_latest_due"] == 3 * 3600
    # The weekly report is 8 days old: Friday 09:00 JST, 5 days after Sunday 07:00.
    assert delay["weekly"]["delay_seconds"] == 5 * 86400 + 2 * 3600
    assert delay["weekly"]["latest_due_reported"] is False


def test_watch_interval_against_the_30_minute_schedule(tmp_path):
    http = with_watch_runs(RangeOnly(), [90000, 20000, 5600, 3800, 2000, 200], {})
    watch = build(make_shared(tmp_path), http)["scores"]["scan_delay"]["watch"]
    assert watch["schedule_seconds"] == 1800
    day = watch["last_24h"]
    assert day["runs"] == 5  # the run 25 h ago only opens the first interval
    assert day["max_interval_seconds"] == 70000
    assert day["median_interval_seconds"] == 1800
    assert day["median_minus_schedule_seconds"] == 0
    assert day["intervals_over_twice_schedule"] == 2


def test_scan_delay_missing_inputs_are_gaps(tmp_path):
    record = build(make_shared(tmp_path, omit=("daily-latest.json",)))
    delay = record["scores"]["scan_delay"]
    assert delay["daily"]["value"] == "unknown" and "missing" in delay["daily"]["gap"]
    assert delay["watch"]["last_24h"]["value"] == "unknown"
    assert "delay_seconds" in delay["weekly"]
    assert {"scan_delay.daily", "scan_delay.watch.last_24h"} <= gap_paths(record)


# --- scan coverage ---


def test_scan_coverage_counts_ok_scanners_and_watch_gaps(tmp_path):
    shared = make_shared(tmp_path)
    write_json(
        shared / "weekly-latest.json",
        {
            "timestamp": iso(timedelta(days=1)),
            "status": "partial",
            "scanners_used": ["system", "trivy-image", "lynis"],
            "scanner_status": {"system": "ok", "trivy-image": "ok", "nuclei": "unavailable"},
            "scanner_evidence": {
                "trivy-image": {
                    "images_total": 4,
                    "images_scanned": 2,
                    "images_skipped": 2,
                    "images_failed": 0,
                    "skipped": [
                        {"image_ref": "registry/private:1", "reason": "budget_exhausted"},
                        {"image_ref": "registry/private:2", "reason": "timeout"},
                    ],
                }
            },
            "findings": [],
        },
    )
    record = build(shared)
    coverage = record["scores"]["scan_coverage"]
    assert coverage["daily"]["expected"] == 2 and coverage["daily"]["ok"] == 1
    assert coverage["daily"]["ratio"] == 0.5
    assert coverage["daily"]["not_ok"] == {"trivy": "failed"}
    weekly = coverage["weekly"]
    assert (weekly["expected"], weekly["ok"]) == (4, 2)
    assert weekly["not_ok"] == {"lynis": "missing", "nuclei": "unavailable"}
    assert weekly["images"] == {
        "total": 4,
        "scanned": 2,
        "skipped": 2,
        "failed": 0,
        "skipped_by_reason": {"budget_exhausted": 1, "timeout": 1},
    }
    assert coverage["watch"]["coverage_gaps"] == 1
    assert coverage["watch"]["coverage_gaps_by_reason"] == {"budget_exhausted": 1}
    assert coverage["watch"]["feed_gaps"] == 0
    assert "registry/private" not in json.dumps(record)


def test_scan_coverage_missing_inputs_are_gaps(tmp_path):
    shared = make_shared(tmp_path, omit=("daily-latest.json",))
    write_json(shared / "weekly-latest.json", {"timestamp": iso(timedelta(days=1))})
    write_json(shared / "early-warning.json", {"generated_at": iso(timedelta(hours=1))})
    record = build(shared)
    for part in ("daily", "weekly", "watch"):
        assert record["scores"]["scan_coverage"][part]["value"] == "unknown"
        assert f"scan_coverage.{part}" in gap_paths(record)


# --- AI readiness ---


def test_ai_readiness_share_per_provider_and_window(tmp_path):
    http = with_watch_runs(
        RangeOnly(),
        [200000, 7200, 5400, 3600, 1800],
        {"llm": [1, 0, 1, 1]},
    )
    share = build(make_shared(tmp_path), http)["scores"]["ai_readiness_share"]
    assert share["last_24h"]["llm"] == {
        "runs": 4,
        "ready_runs": 3,
        "share": 0.75,
        "runs_without_value": 0,
    }
    assert "jev" not in share["last_24h"] and "jev" not in share["last_7d"]  # retired provider
    assert share["last_7d"]["llm"]["runs"] == 4
    assert share["last_7d"]["llm"]["runs_without_value"] == 1


def test_ai_readiness_missing_metrics_are_gaps(tmp_path):
    shared = make_shared(tmp_path)
    none = build(shared)
    assert none["scores"]["ai_readiness_share"]["last_24h"]["value"] == "unknown"

    http = with_watch_runs(RangeOnly(), [3600, 1800], {"llm": [1, 1]})
    one = build(shared, http)["scores"]["ai_readiness_share"]
    assert "jev" not in one["last_24h"]
    assert one["last_24h"]["llm"]["share"] == 1.0

    down = build(shared, FakeHttp(prometheus=False))["scores"]["ai_readiness_share"]
    assert down["last_7d"]["value"] == "unknown"


# --- accumulated records: scanner counts and case reversal ---


def put_record(
    out: Path,
    age: timedelta,
    *,
    counts: dict[str, tuple[str, int]] | None = None,
    report_age: timedelta | None = None,
    case_status: dict[str, str] | None = None,
) -> None:
    out.mkdir(exist_ok=True)
    scores: dict[str, Any] = {}
    if counts is not None:
        scores["scanner_findings"] = {
            "daily": {
                "report_at": iso(report_age if report_age is not None else age),
                "scanners": {k: {"status": s, "findings": n} for k, (s, n) in counts.items()},
            }
        }
    if case_status is not None:
        scores["cases"] = {"case_status": case_status}
    stamp = (NOW - age).astimezone(sr.JST).strftime("%Y%m%d")
    write_json(
        out / f"rsi-score-{stamp}.json",
        {"schema": sr.SCHEMA, "generated_at": iso(age), "scores": scores},
    )


def build_with_history(shared: Path, out: Path) -> dict[str, Any]:
    return sr.build_record(
        fetch=FakeHttp(),
        shared_dir=shared,
        prometheus=PROM,
        alertmanager=AM,
        now=NOW,
        history_dir=out,
    )


def daily_report(shared: Path, status: dict[str, str], counts: dict[str, int]) -> None:
    findings = [{"scanner": name, "id": "x"} for name, n in counts.items() for _ in range(n)]
    write_json(
        shared / "daily-latest.json",
        {
            "timestamp": iso(timedelta(hours=3)),
            "status": "complete",
            "scanners_used": list(status),
            "scanner_status": status,
            "findings": findings,
        },
    )


def test_scanner_finding_counts_are_stored_in_the_record(tmp_path):
    shared = make_shared(tmp_path)
    daily_report(shared, {"system": "ok", "ssl": "ok"}, {"system": 3})
    stored = build(shared)["scores"]["scanner_findings"]["daily"]
    assert stored["scanners"] == {
        "ssl": {"status": "ok", "findings": 0},
        "system": {"status": "ok", "findings": 3},
    }


def test_silent_failure_flags_ok_scanners_that_dropped(tmp_path):
    shared, out = make_shared(tmp_path), tmp_path / "out"
    names = ["zeroed", "dropped", "ninety", "steady", "was_zero", "broken"]
    status = dict.fromkeys(names, "ok") | {"broken": "failed"}
    daily_report(shared, status, {"dropped": 9, "ninety": 10, "steady": 100})
    previous = {name: ("ok", 100) for name in names} | {"was_zero": ("ok", 0), "gone": ("ok", 5)}
    put_record(out, timedelta(days=2), counts=previous)
    # A rerun that stored the current report is not a baseline for itself.
    put_record(out, timedelta(hours=1), counts={"zeroed": ("ok", 0)}, report_age=timedelta(hours=3))
    check = build_with_history(shared, out)["scores"]["scanner_silent_failure_cross_check"]
    daily = check["daily"]
    assert [(s["scanner"], s["previous"], s["current"]) for s in daily["suspects"]] == [
        ("dropped", 100, 9),
        ("zeroed", 100, 0),
    ]
    assert daily["compared"] == 5  # the failed scanner is not compared
    assert daily["no_longer_reported"] == ["gone"]
    assert check["weekly"]["value"] == "unknown"  # no stored weekly counts


def test_silent_failure_baseline_skips_a_failed_run(tmp_path):
    shared, out = make_shared(tmp_path), tmp_path / "out"
    daily_report(shared, {"trivy": "ok"}, {})
    put_record(out, timedelta(days=2), counts={"trivy": ("ok", 50)})
    put_record(out, timedelta(days=1), counts={"trivy": ("failed", 0)})
    check = build_with_history(shared, out)["scores"]["scanner_silent_failure_cross_check"]
    assert check["daily"]["suspects"][0]["previous"] == 50


def test_history_scores_without_history_are_gaps(tmp_path):
    shared = make_shared(tmp_path)
    for record in (build(shared), build_with_history(shared, tmp_path / "absent")):
        scores = record["scores"]
        assert scores["scanner_silent_failure_cross_check"]["daily"]["value"] == "unknown"
        assert scores["case_reversal_rate"]["value"] == "unknown"
        assert "case_reversal_rate" in gap_paths(record)


def test_old_and_corrupt_records_are_tolerated(tmp_path):
    shared, out = make_shared(tmp_path), tmp_path / "out"
    put_record(out, timedelta(days=1))  # a v0 record without the new fields
    (out / "rsi-score-20261201.json").write_text("{not json", encoding="utf-8")
    write_json(out / "rsi-score-20261202.json", ["not", "a", "record"])
    scores = build_with_history(shared, out)["scores"]
    assert scores["scanner_silent_failure_cross_check"]["daily"]["value"] == "unknown"
    assert scores["case_reversal_rate"]["value"] == "unknown"


def test_case_reversal_from_accumulated_case_status(tmp_path):
    shared, out = make_shared(tmp_path), tmp_path / "out"
    # Current: c1, c2 needs_evidence; c3 potentially_affected; c4 not_affected.
    put_record(out, timedelta(days=9), case_status={"c1": "actionable"})  # outside the window
    put_record(
        out,
        timedelta(days=7, seconds=30),
        case_status={"c1": "needs_evidence", "c3": "needs_evidence", "c4": "actionable"},
    )
    put_record(
        out,
        timedelta(days=1),
        case_status={"c1": "needs_evidence", "c3": "potentially_affected", "c4": "actionable"},
    )
    score = build_with_history(shared, out)["scores"]["case_reversal_rate"]
    assert score["records_used"] == 2
    assert score["cases_compared"] == 3  # c2 is new
    assert score["cases_changed"] == 2
    assert score["changed_share"] == 0.6667
    assert score["transitions"] == [
        {"from": "actionable", "to": "not_affected", "count": 1},
        {"from": "needs_evidence", "to": "potentially_affected", "count": 1},
    ]
    assert score["flagged_cases"] == 2
    assert score["reversed_to_not_affected"] == 1
    assert score["reversal_rate"] == 0.5
    assert score["reversed_by_reason"] == {"none": 1}


def test_case_reversal_denominator_includes_cases_seen_once(tmp_path):
    shared, out = make_shared(tmp_path), tmp_path / "out"
    # c4 was actionable and is now not_affected; "gone" and the current c3 are seen only once.
    put_record(out, timedelta(days=1), case_status={"c4": "actionable", "gone": "actionable"})
    score = build_with_history(shared, out)["scores"]["case_reversal_rate"]
    assert score["cases_compared"] == 1
    assert score["flagged_cases"] == 3
    assert score["reversed_to_not_affected"] == 1
    assert score["reversal_rate"] == 0.3333


def test_case_reversal_without_current_cases_is_a_gap(tmp_path):
    out = tmp_path / "out"
    put_record(out, timedelta(days=1), case_status={"c1": "actionable"})
    shared = make_shared(tmp_path, omit=("early-warning.json",))
    score = build_with_history(shared, out)["scores"]["case_reversal_rate"]
    assert score["value"] == "unknown" and "early-warning.json" in score["gap"]


def test_main_out_compares_against_its_own_earlier_records(tmp_path, capsys):
    shared, out = make_shared(tmp_path), tmp_path / "records"
    out.mkdir()
    write_json(
        out / "rsi-score-20200101.json",
        {
            "schema": sr.SCHEMA,
            "generated_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
            "scores": {"cases": {"case_status": {"c3": "needs_evidence"}}},
        },
    )
    code, text, _ = run_main(capsys, FakeHttp(), "--shared-dir", str(shared), "--out", str(out))
    assert code == 0
    assert json.loads(text)["scores"]["case_reversal_rate"]["cases_changed"] == 1


# --- alert false-alarm proxy ---


def test_short_resolved_episodes_by_alert_name(tmp_path):
    def run(start_ago: timedelta, count: int) -> list[float]:
        return samples(start_ago, count, step=60)

    http = RangeOnly()
    http.overrides['ALERTS{alertstate="firing"}'] = matrix(
        # 15 minutes (short), 16 minutes (long), and one still firing.
        ({"alertname": "Flap"}, run(timedelta(days=2), 15) + run(timedelta(days=1), 16)),
        ({"alertname": "Flap", "name": "b"}, run(timedelta(minutes=5), 6)),
        # Already firing at the window start: the length is unknown, so not counted.
        ({"alertname": "Old"}, run(timedelta(days=7), 3)),
    )
    score = build(make_shared(tmp_path), http)["scores"]["alert_false_alarm_rate"]
    assert score["by_alert"] == [
        {"alertname": "Flap", "episodes": 3, "resolved": 2, "resolved_within_15m": 1, "share": 0.5},
        {
            "alertname": "Old",
            "episodes": 1,
            "resolved": 0,
            "resolved_within_15m": 0,
            "share": "unknown",
        },
    ]
    assert score["resolved_episodes"] == 2 and score["share"] == 0.5
    assert "proxy" in score["basis"]


def test_false_alarm_proxy_gaps(tmp_path):
    shared = make_shared(tmp_path)
    down = build(shared, FakeHttp(prometheus=False))
    assert down["scores"]["alert_false_alarm_rate"]["value"] == "unknown"
    assert "alert_false_alarm_rate" in gap_paths(down)

    http = RangeOnly()
    http.overrides['ALERTS{alertstate="firing"}'] = matrix()
    quiet = build(shared, http)["scores"]["alert_false_alarm_rate"]
    assert quiet["share"]["value"] == "unknown"  # no episodes is not a zero rate


def test_moved_scores_keep_their_unscored_keys(tmp_path):
    record = build(make_shared(tmp_path))
    unscored = record["scores"]["unscored"]
    assert len(unscored) == 13
    for name in sr.MOVED_FROM_UNSCORED:
        assert unscored[name] == {"value": "moved", "see": f"scores.{name}"}
        assert name in record["scores"]
        assert f"unscored.{name}" not in gap_paths(record)


# --- large reports are read one finding at a time --------------------------------------------


def weekly_with(tmp_path: Path, **report: Any) -> Path:
    shared = make_shared(tmp_path)
    base = {"timestamp": iso(timedelta(days=1)), "status": "complete"}
    write_json(shared / "weekly-latest.json", {**base, "scanner_status": {"trivy": "ok"}, **report})
    return shared


def test_findings_are_counted_per_scanner_without_loading_the_report(tmp_path):
    findings = [
        {"scanner": "trivy" if i % 4 else "system", "description": "x" * 2000, "n": i}
        for i in range(8000)
    ]
    shared = weekly_with(tmp_path, findings=findings)
    path = shared / "weekly-latest.json"
    assert path.stat().st_size > 15 * 1024 * 1024

    tracemalloc.start()
    try:
        loaded = sr.load_shared(shared)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 4 * 1024 * 1024
    scanners = sr.scanner_findings(loaded)["weekly"]["scanners"]
    assert scanners["trivy"] == {"status": "ok", "findings": 6000}
    assert scanners["system"]["findings"] == 2000


@pytest.mark.parametrize(
    ("report", "gap"),
    [
        ({}, "'findings'"),
        ({"findings": {"x": 1}}, "weekly-latest.json findings is not a list"),
        ({"findings": [{"scanner": "trivy"}, {"id": "no-scanner"}]}, "'scanner'"),
    ],
)
def test_bad_findings_are_a_gap_in_the_counts_only(tmp_path, report, gap):
    loaded = sr.load_shared(weekly_with(tmp_path, **report))
    assert sr.scanner_findings(loaded)["weekly"] == {"value": "unknown", "gap": gap}
    assert sr.report_coverage("weekly", loaded)["ok"] == 1


def test_truncated_report_is_unreadable_not_partly_counted(tmp_path):
    shared = weekly_with(tmp_path, findings=[{"scanner": "trivy"}] * 3)
    path = shared / "weekly-latest.json"
    path.write_text(path.read_text()[:-20])
    item = sr.load_shared(shared)["weekly-latest.json"]
    assert item.data is None
    assert item.error.startswith("unreadable (")


def test_script_finds_the_report_reader_in_isolated_mode(tmp_path):
    # The bot's precheck runs it as `python3 -I <checkout>/scripts/rsi/score_report.py`.
    res = subprocess.run(
        [sys.executable, "-I", "-S", str(SCRIPT), "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr


def test_retired_jev_is_not_an_unscored_gap(tmp_path):
    http = with_watch_runs(RangeOnly(), [3600, 1800], {"llm": [1, 1]})
    record = build(make_shared(tmp_path), http)
    assert not [p for p in gap_paths(record) if ".jev" in p]
