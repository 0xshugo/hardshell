"""Optional Claude Haiku fallback: off by default, uncertain cases only, evidence only.

Everything runs against httpx.MockTransport fakes with a made-up key: no API is ever called.
"""

import copy
import json
from pathlib import Path

import httpx
import pytest

from hardshell.analysis.triage import model_state, new_stats, triage_batch
from hardshell.watch_metrics import format_watch_metrics
from tests.test_request_budgets import clock, funded_ledger, policy
from tests.test_triage_gating import LLM_URL, Fakes, client_for, nginx_case

KEY = "test-key"
EXAMPLE = Path(__file__).parent.parent / "operations" / "ai-policy.example.json"
READY = {"llm": {"status": "ready"}, "haiku": {"status": "ready"}}
LLM_DOWN = {
    "llm": {"status": "unavailable", "reason": "local_model_unavailable"},
    "haiku": {"status": "ready"},
}


def haiku_config(**over):
    config = policy()
    config["providers"]["jev"]["enabled"] = False
    config["providers"]["haiku"] = json.loads(EXAMPLE.read_text())["providers"]["haiku"]
    config["providers"]["haiku"].update({"enabled": True, **over})
    return config


def ledger(tmp_path, config=None):
    return funded_ledger(tmp_path / "ai", config or haiku_config(), clock=clock)


def answer(advisory, *, stop="end_turn", steps=("verify_vendor_patch",), usage=(900, 120)):
    plan = json.dumps({"advisory_id": advisory, "steps": list(steps)})
    return {
        "model": "claude-haiku-5-5",
        "stop_reason": stop,
        "content": [
            {"type": "thinking", "thinking": "", "signature": "s"},
            {"type": "text", "text": plan},
        ],
        "usage": {"input_tokens": usage[0], "output_tokens": usage[1]},
    }


class Claude(Fakes):
    """Fakes plus the Messages API; ``local`` is an exception or response for the local LLM."""

    def __init__(self, *, local=None, reply=None, **answer_args):
        super().__init__()
        self.local, self.reply, self.answer_args, self.sent = local, reply, answer_args, []

    def __call__(self, request):
        if request.url.host == "api.anthropic.com":
            self.sent.append(request)
            state = json.loads(json.loads(request.content)["messages"][0]["content"])["evidence"]
            self.log.append(("haiku", state["advisory_id"]))
            if self.reply is not None:
                return self.reply
            return httpx.Response(200, json=answer(state["advisory_id"], **self.answer_args))
        if self.local is not None and request.url.host == "127.0.0.1":
            self.log.append(("llm", "fail"))
            if isinstance(self.local, Exception):
                raise self.local
            return self.local
        return super().__call__(request)


async def run(cases, fakes, budget, readiness=LLM_DOWN, key=KEY):
    async with client_for(fakes) as client:
        return await triage_batch(
            cases,
            readiness=readiness,
            budget=budget,
            haiku_key=key,
            llm_url=LLM_URL,
            llm_model="local-test",
            client=client,
        )


def test_example_policy_ships_jev_and_haiku_off():
    providers = json.loads(EXAMPLE.read_text())["providers"]
    assert providers["jev"]["enabled"] is False and providers["haiku"]["enabled"] is False
    assert providers["haiku"]["model"] == "claude-haiku-5-5"


@pytest.mark.asyncio
async def test_request_shape_and_advice(tmp_path):
    case = nginx_case(exposure="public", asset_id="private-server")
    before, fakes = copy.deepcopy(case), Claude()
    budget = ledger(tmp_path)
    report = await run([case], fakes, budget)
    (request,) = fakes.sent
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["x-api-key"] == KEY
    assert request.headers["anthropic-version"] == "2026-10-21"
    body = json.loads(request.content)
    assert set(body) == {"model", "max_tokens", "output_config", "system", "messages"}
    assert body["model"] == "claude-haiku-5-5" and body["max_tokens"] == 1024
    assert body["output_config"]["effort"] == "low"
    schema = body["output_config"]["format"]["schema"]
    assert (
        schema["additionalProperties"] is False and "maxItems" not in schema["properties"]["steps"]
    )
    # Only the validated model_state fields leave the host.
    (message,) = body["messages"]
    assert json.loads(message["content"]) == {"evidence": model_state(before)}
    wire = request.content.decode()
    assert "private-server" not in wire and "sha256" not in wire and "case001" not in wire

    advice = case.pop("ai_review")
    assert case == before
    assert advice["haiku"]["steps"] == ["verify_vendor_patch"]
    assert advice["pipeline_status"] == "advice_ready" and advice["executable"] is False
    assert report["stats"]["haiku_calls"] == 1 and report["deferred"] == []
    assert KEY not in json.dumps(advice)
    assert KEY not in budget.path.read_bytes().decode(errors="ignore")
    text = format_watch_metrics({"cases": [], "ai_triage": report}, now=0).splitlines()
    assert 'hardshell_watch_ai_run_events{provider="haiku",event="call"} 1' in text
    assert 'hardshell_watch_ai_rules_cases{choice="uncertain"} 1' in text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "local",
    [httpx.ReadTimeout("slow"), httpx.ConnectError("down"), httpx.Response(500)],
    ids=["timeout", "refused", "500"],
)
async def test_used_when_the_local_call_fails(tmp_path, local):
    fakes, cases = Claude(local=local), [nginx_case()]
    await run(cases, fakes, ledger(tmp_path), READY)
    assert fakes.hosts() == ["llm", "haiku"]
    assert cases[0]["ai_review"]["llm"] == "failed"
    assert cases[0]["ai_review"]["pipeline_status"] == "advice_ready"


@pytest.mark.asyncio
async def test_not_used_when_the_local_llm_answers_or_answers_badly(tmp_path):
    fakes = Claude()
    await run([nginx_case()], fakes, ledger(tmp_path / "a"), READY)
    assert fakes.hosts() == ["llm"]
    fakes = Claude(local=httpx.Response(200, json={"choices": []}))
    await run([nginx_case()], fakes, ledger(tmp_path / "b"), READY)
    assert fakes.hosts() == ["llm"]


@pytest.mark.asyncio
async def test_not_used_for_a_case_the_table_decides(tmp_path):
    fakes = Claude()
    case = nginx_case(exposure="public", reason="distro_backport_unverified")
    await run([case], fakes, ledger(tmp_path))
    assert fakes.log == [] and case["ai_review"]["rules"]["choice"] == "review"


@pytest.mark.asyncio
async def test_off_unless_both_the_policy_and_the_key_say_so(tmp_path):
    for name, config, key in (
        ("disabled", haiku_config(enabled=False), KEY),
        ("truthy", haiku_config(enabled="true"), KEY),
        ("no-key", haiku_config(), None),
    ):
        fakes, cases = Claude(), [nginx_case()]
        report = await run(cases, fakes, ledger(tmp_path / name, config), key=key)
        assert fakes.log == [], name
        assert report["deferred"] == [{"case_id": "case001", "reason": "ai_pipeline_unavailable"}]


@pytest.mark.asyncio
async def test_one_call_per_run_then_cached(tmp_path):
    budget, fakes, cases = ledger(tmp_path), Claude(), [nginx_case(1), nginx_case(2)]
    first = await run(cases, fakes, budget)
    assert fakes.hosts() == ["haiku"]
    assert first["deferred"] == [{"case_id": "case002", "reason": "run_call_limit"}]
    second = await run(cases, fakes, budget)
    assert fakes.hosts() == ["haiku", "haiku"]
    assert second["stats"]["haiku_cache_hits"] == 1
    third = await run(cases, fakes, budget)
    assert len(fakes.log) == 2 and third["stats"]["haiku_cache_hits"] == 2


@pytest.mark.asyncio
async def test_cached_answer_stays_reachable_after_a_local_timeout(tmp_path):
    budget, fakes = ledger(tmp_path), Claude(local=httpx.ReadTimeout("slow"))
    cases = [nginx_case()]
    await run(cases, fakes, budget, READY)
    again = [nginx_case()]
    await run(again, fakes, budget, READY)
    assert fakes.hosts() == ["llm", "haiku"]  # neither is called twice
    assert again[0]["ai_review"]["llm"]["reason"] == "previous_attempt_requires_review"
    assert again[0]["ai_review"]["haiku"]["status"] == "advice_ready"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"daily": {"calls": 0, "input_tokens": 0, "output_tokens": 0, "usd": "0"}}, "daily"),
        ({"monthly": {"calls": 0, "input_tokens": 0, "output_tokens": 0, "usd": "0"}}, "monthly"),
        (
            {"daily": {"calls": 9, "input_tokens": 9999, "output_tokens": 9999, "usd": "0"}},
            "daily",
        ),
        ({"price_valid_until": "2026-01-01T00:00:00Z"}, "price_quote_expired"),
        ({"model": "claude-opus-5-5"}, "budget_not_configured"),
    ],
)
async def test_budget_policy_stops_the_call(tmp_path, over, reason):
    fakes, cases = Claude(), [nginx_case()]
    budget = ledger(tmp_path, haiku_config(**over))
    await run(cases, fakes, budget)
    assert fakes.log == []
    deferred = cases[0]["ai_review"]["haiku"]["reason"]
    assert deferred == (f"{reason}_budget_exhausted" if reason in ("daily", "monthly") else reason)


def test_readiness_prices_one_call(tmp_path):
    assert ledger(tmp_path).readiness("haiku")["status"] == "ready"
    spent = haiku_config(daily={"calls": 1, "input_tokens": 1, "output_tokens": 1, "usd": "0.05"})
    assert ledger(tmp_path / "b", spent).readiness("haiku")["status"] == "unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fake", "reason"),
    [
        (Claude(stop="refusal"), "refusal"),
        (Claude(stop="max_tokens"), "parse_error"),
        (Claude(steps=()), "parse_error"),
        (Claude(steps=("run_shell",)), "parse_error"),
        (Claude(reply=httpx.Response(200, json=answer("CVE-2000-99999"))), "parse_error"),
        (Claude(reply=httpx.Response(401)), "http_error"),
        (Claude(reply=httpx.Response(529)), "http_error"),
    ],
    ids=["refusal", "truncated", "empty", "unknown-step", "wrong-advisory", "401", "529"],
)
async def test_bad_answers_are_failures_and_change_nothing(tmp_path, fake, reason):
    case = nginx_case()
    before, stats = copy.deepcopy(case), new_stats()
    report = await run([case], fake, ledger(tmp_path))
    stats = report["stats"]
    advice = case.pop("ai_review")
    assert case == before
    assert advice["haiku"] == "failed" and advice["failure_reasons"]["haiku"] == reason
    assert stats["haiku_failed"] == 1 and "pipeline_status" not in advice


@pytest.mark.asyncio
async def test_usage_above_the_reservation_blocks_the_provider(tmp_path):
    budget, fakes = ledger(tmp_path), Claude(usage=(900, 5000))
    cases = [nginx_case()]
    await run(cases, fakes, budget)
    assert cases[0]["ai_review"]["haiku"] == {
        "status": "deferred",
        "reason": "usage_contract_violation",
    }
    assert budget.readiness("haiku")["reason"] == "usage_contract_violation"
