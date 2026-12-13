"""Tests for hardshell-watch Pushgateway metrics and bin/metrics.sh."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import httpx
import pytest

from hardshell.watch_metrics import format_watch_metrics, push_watch_metrics


def test_format_watch_metrics_counts_cases_gaps_and_discord():
    report = {
        "generated_at": "2026-11-21T01:10:38+00:00",
        "cases": [
            {"status": "actionable"},
            {"status": "potentially_affected"},
            {"status": "potentially_affected"},
            {"status": "needs_evidence"},
        ],
        "feed_gaps": [{"source": "php.net", "reason": "acquisition_failed"}],
        "coverage_gaps": [{"asset_id": "a"}, {"asset_id": "b"}],
        "notification": {"status": "failed", "consecutive_failures": 0},
    }
    text = format_watch_metrics(report, now=1795223438.0)
    assert 'hardshell_watch_cases_total{status="actionable"} 1' in text
    assert 'hardshell_watch_cases_total{status="potentially_affected"} 2' in text
    assert 'hardshell_watch_cases_total{status="needs_evidence"} 1' in text
    assert "hardshell_watch_feed_gaps_total 1" in text
    assert "hardshell_watch_coverage_gaps_total 2" in text
    assert "hardshell_watch_discord_failures 1" in text
    assert "hardshell_watch_last_run_timestamp 1795223438" in text


@pytest.mark.asyncio
async def test_push_watch_metrics_posts_and_handles_errors(monkeypatch):
    posted = []

    def handler(request: httpx.Request) -> httpx.Response:
        posted.append((str(request.url), request.content.decode()))
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    orig_client = httpx.AsyncClient

    class FakeClient(orig_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    ok = await push_watch_metrics(
        {"generated_at": "2026-11-21T01:10:38+00:00", "cases": []},
        "http://127.0.0.1:9091",
    )
    assert ok is True
    assert posted[0][0] == "http://127.0.0.1:9091/metrics/job/hardshell_watch"
    assert "hardshell_watch_cases_total" in posted[0][1]

    assert await push_watch_metrics({}, "file:///etc/passwd") is False


def test_metrics_sh_uses_07_threshold_for_high_epss(tmp_path):
    report = tmp_path / "daily.json"
    report.write_text(
        json.dumps(
            {
                "timestamp": "2026-11-21T06:00:00+09:00",
                "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "total": 2},
                "findings": [
                    {"scanner": "trivy", "epss_score": 0.75, "in_cisa_kev": False},
                    {"scanner": "trivy", "epss_score": 0.35, "in_cisa_kev": False},
                ],
            }
        )
    )
    out_file = tmp_path / "pushed.txt"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl = fake_bin / "curl"
    curl.write_text(f"#!/bin/sh\ncat > {out_file}\n")
    curl.chmod(0o700)

    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    script = Path(__file__).resolve().parents[1] / "bin" / "metrics.sh"
    res = subprocess.run(["bash", str(script), str(report), "daily"], env=env, capture_output=True)
    assert res.returncode == 0, res.stderr.decode()
    pushed = out_file.read_text()
    assert "hardshell_epss_high_count 1" in pushed
    assert "hardshell_epss_elevated_count 2" in pushed


# --- AI readiness and exit status (HardshellAIUnavailable) -----------------------------------


def test_ai_ready_is_one_or_zero_per_provider():
    report = {
        "ai_readiness": {
            "jev": {"status": "unavailable", "reason": "funding_authentication_required"},
            "llm": {"status": "ready", "model": "qwen3:1.7b"},
        }
    }
    lines = format_watch_metrics(report, now=0).splitlines()
    assert "# TYPE hardshell_watch_ai_ready gauge" in lines
    assert 'hardshell_watch_ai_ready{provider="jev"} 0' in lines
    assert 'hardshell_watch_ai_ready{provider="llm"} 1' in lines


def test_ai_ready_is_absent_when_ai_was_not_run():
    for report in ({}, {"cases": []}, {"ai_readiness": {}}, {"ai_readiness": "bad"}):
        assert "hardshell_watch_ai_ready" not in format_watch_metrics(report, now=0)


def test_ai_ready_labels_and_values_are_sanitized():
    report = {"ai_readiness": {'x"}\ny': {"status": "ready"}, "jev": "not-a-dict"}}
    text = format_watch_metrics(report, now=0)
    assert 'hardshell_watch_ai_ready{provider="x___y"} 1' in text.splitlines()
    assert 'provider="jev"' not in text


@pytest.mark.parametrize("status", [0, 2, 3])
def test_exit_status_metric(status):
    lines = format_watch_metrics({}, now=0, exit_status=status).splitlines()
    assert "# TYPE hardshell_watch_exit_status gauge" in lines
    assert f"hardshell_watch_exit_status {status}" in lines


@pytest.mark.parametrize("status", [None, -1, True, "3"])
def test_exit_status_metric_is_omitted_when_unknown(status):
    assert "hardshell_watch_exit_status" not in format_watch_metrics({}, now=0, exit_status=status)


@pytest.mark.asyncio
async def test_push_includes_exit_status_and_ai_ready(monkeypatch):
    posted = []

    def handler(request: httpx.Request) -> httpx.Response:
        posted.append(request.content.decode())
        return httpx.Response(200)

    orig_client = httpx.AsyncClient

    class FakeClient(orig_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    report = {"ai_readiness": {"jev": {"status": "unavailable", "reason": "price_quote_expired"}}}
    assert await push_watch_metrics(report, "http://127.0.0.1:9091", exit_status=3) is True
    assert "hardshell_watch_exit_status 3" in posted[0].splitlines()
    assert 'hardshell_watch_ai_ready{provider="jev"} 0' in posted[0].splitlines()


def test_metrics_sh_pushes_scanner_ok_per_scanner(tmp_path):
    report = tmp_path / "daily.json"
    report.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-07T06:01:00+09:00",
                "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
                "findings": [],
                "scanner_status": {
                    "system": "ok",
                    "trivy": "failed",
                    "lynis": "unavailable",
                    "agent-registry": {"status": "timeout"},
                    "tool-mcp": {"status": "ok"},
                },
            }
        )
    )
    out_file = tmp_path / "pushed.txt"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl = fake_bin / "curl"
    curl.write_text(f"#!/bin/sh\ncat > {out_file}\n")
    curl.chmod(0o700)
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    script = Path(__file__).resolve().parents[1] / "bin" / "metrics.sh"
    res = subprocess.run(["bash", str(script), str(report), "daily"], env=env, capture_output=True)
    assert res.returncode == 0, res.stderr.decode()
    pushed = out_file.read_text()
    assert "# TYPE hardshell_scanner_ok gauge" in pushed
    assert 'hardshell_scanner_ok{scanner="system"} 1' in pushed
    assert 'hardshell_scanner_ok{scanner="trivy"} 0' in pushed
    assert 'hardshell_scanner_ok{scanner="lynis"} 0' in pushed
    assert 'hardshell_scanner_ok{scanner="agent-registry"} 0' in pushed
    assert 'hardshell_scanner_ok{scanner="tool-mcp"} 1' in pushed


def test_metrics_sh_omits_scanner_ok_for_reports_without_scanner_status(tmp_path):
    report = tmp_path / "legacy.json"
    report.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-07T06:01:00+09:00",
                "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
                "findings": [],
            }
        )
    )
    out_file = tmp_path / "pushed.txt"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl = fake_bin / "curl"
    curl.write_text(f"#!/bin/sh\ncat > {out_file}\n")
    curl.chmod(0o700)
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    script = Path(__file__).resolve().parents[1] / "bin" / "metrics.sh"
    res = subprocess.run(["bash", str(script), str(report), "daily"], env=env, capture_output=True)
    assert res.returncode == 0, res.stderr.decode()
    assert "hardshell_scanner_ok" not in out_file.read_text()


def test_ai_unavailable_carries_the_reason_for_every_provider():
    report = {
        "ai_readiness": {
            "jev": {"status": "unavailable", "reason": "organization_binding_missing_or_mismatch"},
            "llm": {"status": "ready"},
        }
    }
    lines = format_watch_metrics(report, now=0).splitlines()
    assert "# TYPE hardshell_watch_ai_unavailable gauge" in lines
    assert (
        'hardshell_watch_ai_unavailable{provider="jev",'
        'reason="organization_binding_missing_or_mismatch"} 1'
    ) in lines
    # Pushes are POSTs, so a recovered provider must overwrite its old reason series.
    assert 'hardshell_watch_ai_unavailable{provider="llm",reason="none"} 0' in lines
    assert "hardshell_watch_ai_unavailable" not in format_watch_metrics({}, now=0)


def test_ai_unavailable_reason_is_sanitized():
    report = {"ai_readiness": {"jev": {"status": "unavailable", "reason": 'x"} 9\nboom'}}}
    text = format_watch_metrics(report, now=0)
    assert 'hardshell_watch_ai_unavailable{provider="jev",reason="x___9_boom"} 1' in text
