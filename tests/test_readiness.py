import httpx
import pytest

from hardshell.analysis.budget import BudgetLedger
from hardshell.analysis.readiness import local_readiness
from hardshell.analysis.triage import triage_batch
from tests.test_request_budgets import clock, funded_ledger, payload, policy
from tests.test_triage_gating import READY, Fakes, client_for, ledger, llm, nginx_case


def test_budget_health_is_readonly_and_detects_exhaustion_and_quote_expiry(tmp_path):
    ledger = funded_ledger(tmp_path, policy(calls=1), clock=clock)
    assert ledger.readiness("jev")["status"] == "ready"
    assert ledger.totals() == []
    ticket = ledger.admit("jev", "jev-1.13.0", payload(), "endpoint")
    ledger.finish(ticket)
    assert ledger.readiness("jev")["reason"] == "daily_budget_exhausted"
    ledger.clock = lambda: clock() + 31 * 86400
    assert ledger.readiness("jev")["reason"] == "price_quote_expired"


@pytest.mark.asyncio
@pytest.mark.parametrize("present", [True, False])
async def test_local_health_has_no_inference_or_budget_reservation(tmp_path, present):
    ledger = BudgetLedger(tmp_path, policy(), clock=clock)

    def handle(request):
        assert request.method == "GET" and request.url.path == "/v1/models"
        return httpx.Response(200, json={"data": [{"id": "local-test" if present else "other"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        result = await local_readiness(
            ledger, "http://127.0.0.1:11436/v1", "local-test", client=client
        )
    assert result["status"] == ("ready" if present else "unavailable")
    assert ledger.totals() == []


def spent_llm_ledger(tmp_path, period="daily"):
    config = policy()
    config["providers"]["llm"][period]["calls"] = 0
    return BudgetLedger(tmp_path, config, clock=clock)


async def llm_health(ledger, status):
    def handle(request):
        return httpx.Response(status, json={"data": [{"id": "local-test"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        return await local_readiness(
            ledger, "http://127.0.0.1:11436/v1", "local-test", client=client
        )


@pytest.mark.asyncio
async def test_a_spent_cap_with_a_working_model_reports_the_cap(tmp_path):
    result = await llm_health(spent_llm_ledger(tmp_path), 200)
    assert result == {"status": "unavailable", "reason": "daily_budget_exhausted"}


@pytest.mark.asyncio
async def test_a_model_fault_is_not_hidden_by_a_spent_cap(tmp_path):
    result = await llm_health(spent_llm_ledger(tmp_path), 500)
    assert result == {
        "status": "unavailable",
        "reason": "local_model_unavailable",
        "budget_reason": "daily_budget_exhausted",  # cached answers still replay
    }


def test_monthly_cap_is_the_reason_when_both_caps_are_spent(tmp_path):
    config = policy()
    config["providers"]["llm"]["daily"]["calls"] = 0
    config["providers"]["llm"]["monthly"]["calls"] = 0
    ledger = BudgetLedger(tmp_path, config, clock=clock)
    assert ledger.readiness("llm")["reason"] == "monthly_budget_exhausted"


@pytest.mark.asyncio
async def test_model_fault_during_a_spent_cap_still_replays_cached_answers(tmp_path):
    budget, fakes = ledger(tmp_path), Fakes()
    faulty = {
        "jev": {"status": "ready"},
        "llm": {
            "status": "unavailable",
            "reason": "local_model_unavailable",
            "budget_reason": "daily_budget_exhausted",
        },
    }
    async with client_for(fakes) as client:
        common = {"budget": budget, "jev_key": "k", "client": client, **llm()}
        await triage_batch([nginx_case(1)], readiness=READY, **common)
        sent, cases = len(fakes.log), [nginx_case(1)]
        await triage_batch(cases, readiness=faulty, **common)
    assert len(fakes.log) == sent
    assert cases[0]["ai_review"]["llm"]["status"] == "advice_ready"
