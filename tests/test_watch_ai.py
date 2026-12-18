import json

import pytest


def _watch_offline(tmp_path, monkeypatch):
    import hardshell.early_warning as warning
    import hardshell.scan_restore as scan_restore
    from hardshell.intel import vendor

    async def no_restore(url, reports_dir):
        return [f"restore {url} {reports_dir.name}"]

    # These tests set a Pushgateway URL: never reach a real one from here.
    monkeypatch.setattr(scan_restore, "restore_scan_metrics", no_restore)

    async def intel(**kwargs):
        return {"advisories": [], "gaps": []}

    monkeypatch.setattr(vendor, "fetch_php", intel)
    monkeypatch.setattr(vendor, "fetch_nginx", intel)
    monkeypatch.setattr(warning, "collect_inventory", lambda: {"assets": [], "gaps": []})
    monkeypatch.setattr(warning, "collect_php", lambda: {"assets": [], "gaps": []})
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    return tmp_path / "report.json"


def test_watch_without_ai_pushes_exit_status_and_no_ai_ready(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.watch_metrics as watch_metrics
    from hardshell.cli import app

    output = _watch_offline(tmp_path, monkeypatch)
    pushed = []

    async def fake_push(report, url, **kwargs):
        pushed.append((report, kwargs))
        return True

    monkeypatch.setattr(watch_metrics, "push_watch_metrics", fake_push)
    monkeypatch.setenv("HARDSHELL_PUSHGATEWAY_URL", "http://127.0.0.1:9091")
    result = CliRunner().invoke(app, ["watch", "-o", str(output)])
    assert result.exit_code in (0, 2)  # 2: the offline fixture has coverage or feed gaps
    ((report, kwargs),) = pushed
    assert kwargs == {"exit_status": result.exit_code}
    assert "hardshell_watch_ai_ready" not in watch_metrics.format_watch_metrics(report)


@pytest.mark.parametrize(
    ("result", "ai", "expected"),
    [
        ({"cases": [], "feed_gaps": []}, False, 0),
        ({"cases": [], "feed_gaps": [{"source": "php.net"}]}, False, 2),
        # AI off: unavailable readiness left in a report must not matter.
        (
            {"cases": [], "feed_gaps": [], "ai_readiness": {"haiku": {"status": "unavailable"}}},
            False,
            0,
        ),
        ({"cases": [], "feed_gaps": [], "ai_readiness": {"haiku": {"status": "ready"}}}, True, 0),
        (
            {
                "cases": [],
                "feed_gaps": [],
                "ai_readiness": {
                    "haiku": {"status": "ready"},
                    "llm": {"status": "unavailable", "reason": "local_model_unavailable"},
                },
            },
            True,
            3,
        ),
        # A failed AI call is exit 3 even when both providers were ready.
        (
            {
                "cases": [{"ai_review": {"haiku": "failed"}}],
                "feed_gaps": [],
                "ai_readiness": {"haiku": {"status": "ready"}, "llm": {"status": "ready"}},
            },
            True,
            3,
        ),
        # AI down wins over feed gaps: the outage must stay visible (gaps have own metrics).
        (
            {
                "cases": [],
                "feed_gaps": [{"source": "x"}],
                "ai_readiness": {"haiku": {"status": "unavailable", "reason": "r"}},
            },
            True,
            3,
        ),
    ],
)
def test_watch_exit_status(result, ai, expected):
    from hardshell.cli import watch_exit_status

    assert watch_exit_status(result, ai=ai)[0] == expected


def test_watch_pushes_ai_ready_and_exit_status_before_exiting_3(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.watch_metrics as watch_metrics
    from hardshell.cli import app

    output = _watch_offline(tmp_path, monkeypatch)
    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path))
    monkeypatch.delenv("HARDSHELL_LLM_URL", raising=False)
    monkeypatch.delenv("HARDSHELL_LLM_MODEL", raising=False)
    pushed = []

    async def fake_push(report, url, **kwargs):
        pushed.append((url, report, kwargs))
        return True

    monkeypatch.setattr(watch_metrics, "push_watch_metrics", fake_push)
    monkeypatch.setenv("HARDSHELL_PUSHGATEWAY_URL", "http://127.0.0.1:9091")
    result = CliRunner().invoke(app, ["watch", "--ai", "-o", str(output)])
    assert result.exit_code == 3
    ((url, report, kwargs),) = pushed
    assert url == "http://127.0.0.1:9091"
    assert kwargs == {"exit_status": 3}
    assert "restore http://127.0.0.1:9091 reports" in result.output
    assert report["ai_readiness"]["llm"]["status"] == "unavailable"
    text = watch_metrics.format_watch_metrics(report, exit_status=3)
    assert 'hardshell_watch_ai_ready{provider="llm"} 0' in text
    assert "hardshell_watch_exit_status 3" in text
    # Detection output is complete even though AI was down.
    assert json.loads(output.read_text())["status"]


def test_watch_never_reports_a_jev_provider(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from hardshell.cli import app

    output = _watch_offline(tmp_path, monkeypatch)
    state = tmp_path / "build" / "state" / "ai"
    state.mkdir(parents=True)
    # An old policy file may still carry a jev entry; it must be ignored, not called.
    (state / "policy.json").write_text(json.dumps({"providers": {"jev": {"enabled": True}}}))
    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path))
    monkeypatch.setenv("TYPESAFE_API_KEY", "unused")
    result = CliRunner().invoke(app, ["watch", "--ai", "-o", str(output)])
    assert result.exit_code == 3  # the local LLM is not configured here
    assert set(json.loads(output.read_text())["ai_readiness"]) == {"llm"}
