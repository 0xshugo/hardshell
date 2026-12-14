import hashlib
import json

import httpx
import pytest

from hardshell.analysis.budget import BudgetDeniedError, BudgetLedger
from hardshell.analysis.funding import cache_identity, check_funding
from tests.test_request_budgets import clock, payload, policy


def transport(
    *, balance=10, expires="2026-12-01T00:00:00Z", status=200, calls=None, retry_after="3600"
):
    def handle(request):
        calls.append(request)
        if request.url.host == "api.typesafe.ai":
            assert request.url.path == "/v1/models"
            return httpx.Response(200, json={"models": [{"name": "jev-latest"}]})
        assert request.url.host == "console.typesafe.ai"
        if request.url.path.endswith(".js"):
            assert "cookie" not in request.headers
            return httpx.Response(200, text='"' + "a" * 40 + '","getBillingOverviewResult"')
        if request.method == "GET":
            return httpx.Response(200, text='<script src="/billing.js"></script>')
        assert request.content == b"[]"
        if status != 200:
            return httpx.Response(status, headers={"Retry-After": retry_after})
        billing = {
            "balance": balance,
            "credits": [{"remaining": balance, "expiresAt": expires}],
        }
        return httpx.Response(
            200, text="1:" + json.dumps({"ok": True, "data": {"billing": billing}})
        )

    return httpx.MockTransport(handle)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "balance,expires,status,reason",
    [
        (0, "2026-12-01T00:00:00Z", 200, "provider_funds_insufficient"),
        (10, "2026-10-21T00:00:00Z", 200, "provider_funds_insufficient"),
        (10, "2026-10-22T01:00:00Z", 200, "provider_funds_expiring"),
        (10, "2026-12-01T00:00:00Z", 403, "funding_authentication_required"),
        (10, "2026-12-01T00:00:00Z", 429, "funding_rate_limited"),
    ],
)
async def test_insufficient_expired_or_unavailable_funds_never_admit(
    tmp_path, balance, expires, status, reason
):
    calls = []
    ledger = BudgetLedger(tmp_path, policy(), clock=clock)
    async with httpx.AsyncClient(
        transport=transport(balance=balance, expires=expires, status=status, calls=calls)
    ) as client:
        result = await check_funding(
            ledger, api_key="test-key", cookie="test-session", client=client
        )
        assert result["reason"] == reason
        with pytest.raises(BudgetDeniedError, match="provider_funds_unverified"):
            ledger.admit("jev", "jev-1.13.0", payload(), "endpoint")
        count = len(calls)
        restarted = BudgetLedger(tmp_path, policy(), clock=clock)
        assert (
            await check_funding(
                restarted,
                api_key="test-key",
                cookie="test-session",
                client=client,
                for_request=True,
            )
        )["reason"] == reason
        assert len(calls) == count
    assert ledger.totals() == []


@pytest.mark.asyncio
async def test_live_balance_is_rechecked_before_new_paid_request_and_expired_proof_blocks(tmp_path):
    at = [clock()]
    calls = []
    ledger = BudgetLedger(tmp_path, policy(), clock=lambda: at[0])
    async with httpx.AsyncClient(transport=transport(calls=calls)) as client:
        result = await check_funding(
            ledger, api_key="test-key", cookie="test-session", client=client
        )
        assert result["usable_nano_usd"] == 10_000_000_000
        ledger.finish(
            ledger.admit("jev", "jev-1.13.0", payload(), "endpoint"),
            {"usage": {"input_tokens": 10}},
        )
        at[0] += 6
        with pytest.raises(BudgetDeniedError, match="provider_funds_unverified"):
            ledger.admit("jev", "jev-1.13.0", payload(1), "endpoint")
        await check_funding(
            ledger, api_key="test-key", cookie="test-session", client=client, for_request=True
        )
        assert len(calls) == 6  # First discovery 4, subsequent model+balance check 2.
        ledger.admit("jev", "jev-1.13.0", payload(1), "endpoint")
    assert ledger.totals()[0]["calls"] == 2
    assert "test-key" not in ledger.path.read_bytes().decode(errors="ignore")
    assert "test-session" not in ledger.path.read_bytes().decode(errors="ignore")


@pytest.mark.asyncio
async def test_missing_credentials_and_policy_boolean_cannot_authorize_paid_requests(tmp_path):
    calls = []
    config = policy()
    config["providers"]["jev"]["provider_budget_confirmed"] = True
    ledger = BudgetLedger(tmp_path, config, clock=clock)
    async with httpx.AsyncClient(transport=transport(calls=calls)) as client:
        assert (await check_funding(ledger, client=client))["status"] == "unavailable"
    with pytest.raises(BudgetDeniedError, match="provider_funds_unverified"):
        ledger.admit("jev", "jev-1.13.0", payload(), "endpoint")
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status,elapsed", [(403, 86400 * 30), (429, 7201)])
async def test_expired_session_stops_until_credentials_change_and_retry_after_is_honored(
    tmp_path, status, elapsed
):
    at = [clock()]
    calls = []
    ledger = BudgetLedger(tmp_path, policy(), clock=lambda: at[0])
    async with httpx.AsyncClient(
        transport=transport(status=status, calls=calls, retry_after="10800")
    ) as client:
        await check_funding(ledger, api_key="test-key", cookie="test-session", client=client)
        count = len(calls)
        at[0] += elapsed
        await check_funding(ledger, api_key="test-key", cookie="test-session", client=client)
        assert len(calls) == count


def test_watch_writes_budget_failure_and_keeps_detection_report(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.early_warning as warning
    from hardshell.cli import app
    from hardshell.intel import vendor

    async def intel(**kwargs):
        return {"advisories": [], "gaps": []}

    monkeypatch.setattr(vendor, "fetch_php", intel)
    monkeypatch.setattr(vendor, "fetch_nginx", intel)
    monkeypatch.setattr(warning, "collect_inventory", lambda: {"assets": [], "gaps": []})
    monkeypatch.setattr(warning, "collect_php", lambda: {"assets": [], "gaps": []})
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    _jev_enabled_home(tmp_path, monkeypatch)
    output = tmp_path / "report.json"
    result = CliRunner().invoke(app, ["watch", "--ai", "-o", str(output)])
    assert result.exit_code == 3
    report = json.loads(output.read_text())
    assert report["ai_readiness"]["jev"]["reason"] == "provider_funding_credentials_missing"
    assert "cases" in report


def _jev_enabled_home(tmp_path, monkeypatch, config=None):
    """Guardian state under tmp_path with a policy that enables Jev (off by default)."""
    state = tmp_path / "build" / "state" / "ai"
    state.mkdir(parents=True)
    (state / "policy.json").write_text(json.dumps(config or policy()))
    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path))


def test_watch_neither_checks_nor_reports_a_disabled_jev(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.analysis.funding as funding
    from hardshell.cli import app

    output = _watch_offline(tmp_path, monkeypatch)
    config = policy()
    config["providers"]["jev"]["enabled"] = False
    _jev_enabled_home(tmp_path, monkeypatch, config)

    async def forbidden(*args, **kwargs):
        raise AssertionError("funding check ran for a disabled provider")

    monkeypatch.setattr(funding, "check_funding", forbidden)
    result = CliRunner().invoke(app, ["watch", "--ai", "-o", str(output)])
    assert result.exit_code == 3  # the local LLM is not configured here
    assert set(json.loads(output.read_text())["ai_readiness"]) == {"llm"}
    assert "AI unavailable (jev)" not in result.output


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


def test_watch_pushes_ai_ready_and_exit_status_before_exiting_3(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.watch_metrics as watch_metrics
    from hardshell.cli import app

    output = _watch_offline(tmp_path, monkeypatch)
    _jev_enabled_home(tmp_path, monkeypatch)
    pushed = []

    async def fake_push(report, url, **kwargs):
        pushed.append((url, report, kwargs))
        return True

    monkeypatch.setattr(watch_metrics, "push_watch_metrics", fake_push)
    monkeypatch.setenv("HARDSHELL_PUSHGATEWAY_URL", "http://127.0.0.1:9091")
    result = CliRunner().invoke(app, ["watch", "--ai", "-o", str(output)])
    assert result.exit_code == 3
    assert "AI unavailable (jev): provider_funding_credentials_missing" in result.output
    ((url, report, kwargs),) = pushed
    assert url == "http://127.0.0.1:9091"
    assert kwargs == {"exit_status": 3}
    assert "restore http://127.0.0.1:9091 reports" in result.output
    assert report["ai_readiness"]["jev"]["status"] == "unavailable"
    text = watch_metrics.format_watch_metrics(report, exit_status=3)
    assert 'hardshell_watch_ai_ready{provider="jev"} 0' in text
    assert "hardshell_watch_exit_status 3" in text
    # Detection output is complete even though AI was down.
    assert json.loads(output.read_text())["status"]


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
            {"cases": [], "feed_gaps": [], "ai_readiness": {"jev": {"status": "unavailable"}}},
            False,
            0,
        ),
        ({"cases": [], "feed_gaps": [], "ai_readiness": {"jev": {"status": "ready"}}}, True, 0),
        (
            {
                "cases": [],
                "feed_gaps": [],
                "ai_readiness": {
                    "jev": {"status": "ready"},
                    "llm": {"status": "unavailable", "reason": "local_model_unavailable"},
                },
            },
            True,
            3,
        ),
        # A failed AI call is exit 3 even when both providers were ready.
        (
            {
                "cases": [{"ai_review": {"jev": "failed"}}],
                "feed_gaps": [],
                "ai_readiness": {"jev": {"status": "ready"}, "llm": {"status": "ready"}},
            },
            True,
            3,
        ),
        # AI down wins over feed gaps: the outage must stay visible (gaps have own metrics).
        (
            {
                "cases": [],
                "feed_gaps": [{"source": "x"}],
                "ai_readiness": {"jev": {"status": "unavailable", "reason": "r"}},
            },
            True,
            3,
        ),
    ],
)
def test_watch_exit_status(result, ai, expected):
    from hardshell.cli import watch_exit_status

    assert watch_exit_status(result, ai=ai)[0] == expected


def test_cache_identity_is_stable_per_install_and_not_a_plain_hash(tmp_path):
    first = BudgetLedger(tmp_path / "one", policy(), clock=clock)
    other = BudgetLedger(tmp_path / "two", policy(), clock=clock)
    identity = cache_identity(first, "test-key", "test-session")
    restarted = BudgetLedger(tmp_path / "one", policy(), clock=clock)
    assert cache_identity(restarted, "test-key", "test-session") == identity
    assert cache_identity(other, "test-key", "test-session") != identity
    assert cache_identity(first, "test-key", "new-session") != identity
    assert cache_identity(first, "new-key", "test-session") != identity
    assert identity != hashlib.sha256(b"test-key\0test-session").hexdigest()
