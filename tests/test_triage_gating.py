"""Jev-first gating of the local LLM, nginx/distro model state, budgets and advice-only rule.

Everything runs against httpx.MockTransport fakes: no Jev or local LLM call is ever made.
"""

import copy
import json

import httpx
import pytest

from hardshell.analysis.triage import model_state, new_stats, review, triage_batch
from hardshell.watch_metrics import format_watch_metrics
from tests.test_request_budgets import clock, funded_ledger, policy

LLM_URL = "http://127.0.0.1:11434/v1"
READY = {"jev": {"status": "ready"}, "llm": {"status": "ready"}}
PRIVATE = ("postiz-app", "sha256:" + "a" * 64, "/var/lib/docker", "ghcr.io/acme/postiz:1")


def nginx_case(n=1, **over):
    case = {
        "case_id": f"case{n:03d}",
        "advisory_id": f"CVE-2026-{100000 + n}",
        "asset_id": "postiz-app",
        "product": "nginx",
        "installed": "1.22.1",
        "fixed": "1.26.2",
        "image_digest": PRIVATE[1],
        "image_ref": PRIVATE[3],
        "exposure": "unknown",
        "severity": "medium",
        "priority": "P2",
        "status": "needs_evidence",
        "packaging": "embedded_distro",
        "packaging_evidence": "image_history_apt_install",
        "distro_package_version": "1.22.1-9+deb12u10",
        "public_summary": "Public nginx advisory text.",
        "reason": "distro_backport_unverified",
        "executable": False,
        "requires_approval": True,
    }
    case.update(over)
    return case


class Fakes:
    """Fake Jev + local LLM endpoints; records which host was contacted per advisory."""

    def __init__(self, choice="review", llm_status=200):
        self.choice, self.llm_status, self.log = choice, llm_status, []

    def __call__(self, request):
        data = json.loads(request.content)
        if request.url.host == "api.typesafe.ai":
            self.log.append(("jev", data["state"]["advisory_id"]))
            probs = {"review": 0, "unrelated": 0, "uncertain": 0}
            probs[self.choice] = 1
            return httpx.Response(
                200,
                json={
                    "answers": {
                        "relevance": {
                            "type": "choice",
                            "choice": self.choice,
                            "confidence": 0.9,
                            "probabilities": probs,
                        }
                    }
                },
            )
        advisory = json.loads(data["messages"][1]["content"])["evidence"]["advisory_id"]
        self.log.append(("llm", advisory))
        if self.llm_status != 200:
            return httpx.Response(self.llm_status)
        plan = {"advisory_id": advisory, "steps": ["verify_vendor_patch"], "summary": "Review."}
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(plan)}}]})

    def hosts(self, advisory=None):
        return [h for h, a in self.log if advisory in (None, a)]


def client_for(fakes):
    return httpx.AsyncClient(transport=httpx.MockTransport(fakes))


def ledger(tmp_path, config=None):
    return funded_ledger(tmp_path / "ai", config or policy(), clock=clock)


async def run_review(case, fakes, budget, **over):
    async with client_for(fakes) as client:
        kwargs = {"jev_key": "k", "llm_url": LLM_URL, "llm_model": "local-test"}
        return await review(case, client=client, budget=budget, **{**kwargs, **over})


# --- 1. gating --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_llm_skipped_when_jev_says_not_relevant(tmp_path):
    fakes, stats = Fakes("unrelated"), new_stats()
    decision = await run_review(nginx_case(), fakes, ledger(tmp_path), stats=stats)
    assert fakes.hosts() == ["jev"]
    assert decision["llm"] == {"status": "skipped", "reason": "jev_not_relevant"}
    assert "pipeline_status" not in decision
    assert stats["llm_skips"] == {"jev_not_relevant": 1} and stats["llm_runs"] == 0
    assert stats["jev_calls"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("choice", ["review", "uncertain"])
async def test_llm_runs_when_jev_says_relevant_or_uncertain(tmp_path, choice):
    fakes, stats = Fakes(choice), new_stats()
    decision = await run_review(nginx_case(), fakes, ledger(tmp_path), stats=stats)
    assert fakes.hosts() == ["jev", "llm"]
    assert decision["llm"]["status"] == "advice_ready"
    assert decision["pipeline_status"] == "advice_ready"
    assert stats["llm_runs"] == 1 and stats["llm_skips"] == {}


@pytest.mark.asyncio
async def test_llm_still_runs_when_jev_is_deferred_failed_or_unconfigured(tmp_path):
    exhausted = policy()
    exhausted["providers"]["jev"]["daily"]["calls"] = 0
    fakes, stats = Fakes(), new_stats()
    decision = await run_review(nginx_case(), fakes, ledger(tmp_path / "a", exhausted), stats=stats)
    assert decision["jev"] == {"status": "deferred", "reason": "daily_budget_exhausted"}
    assert fakes.hosts() == ["llm"] and decision["llm"]["status"] == "advice_ready"
    assert stats["deferrals"] == {"jev:daily_budget_exhausted": 1}

    class JevDown(Fakes):
        def __call__(self, request):
            if request.url.host == "api.typesafe.ai":
                return httpx.Response(429)
            return super().__call__(request)

    fakes = JevDown()
    decision = await run_review(nginx_case(2), fakes, ledger(tmp_path / "b"))
    assert decision["jev"] == "failed" and decision["llm"]["status"] == "advice_ready"

    fakes = Fakes()
    decision = await run_review(nginx_case(3), fakes, ledger(tmp_path / "c"), jev_key=None)
    assert decision["jev"] == "not_configured" and fakes.hosts() == ["llm"]


# --- 2. model_state ---------------------------------------------------------------------


def test_model_state_nginx_distro_fields_and_privacy():
    state = model_state(nginx_case())
    assert state == {
        "product": "nginx",
        "installed": "1.22.1",
        "fixed": "1.26.2",
        "advisory_id": "CVE-2026-100001",
        "evidence_status": "needs_evidence",
        "vendor_backport_verified": False,
        "web_exposure": "unknown",
        "public_advisory": "Public nginx advisory text.",
        "packaging": "embedded_distro",
        "distro_package_version": "1.22.1-9+deb12u10",
        "distro_codename": "bookworm",
    }
    wire = json.dumps(state)
    assert not any(secret in wire for secret in PRIVATE)


def test_model_state_php_payload_is_unchanged():
    case = {
        "product": "php",
        "installed": "8.4.21",
        "fixed": "8.4.27",
        "advisory_id": "CVE-2026-109618",
        "status": "potentially_affected",
        "asset_id": "private-server",
    }
    assert set(model_state(case)) == {
        "product",
        "installed",
        "fixed",
        "advisory_id",
        "evidence_status",
        "vendor_backport_verified",
        "web_exposure",
        "public_advisory",
    }


def test_model_state_official_nginx_needs_no_distro_fields():
    case = nginx_case(packaging="official_image")
    del case["distro_package_version"]
    state = model_state(case)
    assert state["packaging"] == "official" and "distro_package_version" not in state


@pytest.mark.parametrize(
    "over",
    [
        {"product": "apache"},
        {"product": "NGINX"},
        {"installed": "1.22"},
        {"installed": "1.22.1 "},
        {"fixed": "1.26.2; id"},
        {"advisory_id": "GHSA-xxxx-yyyy-zzzz"},
        {"status": "not_affected"},
        {"packaging": "container:postiz-app"},
        {"distro_package_version": "1.22.1-9+deb12u10; curl x"},
        {"distro_package_version": "1.22.1-9+deb12u10 postiz-app"},
        {"distro_package_version": "/var/lib/1.22.1-9"},
        {"distro_package_version": "1.22.1"},
        {"distro_package_version": "1.22.1-" + "9" * 80},
        {"distro_package_version": ["1.22.1-9"]},
        {"distro_codename": "my-host"},
        {"packaging": "official_image"},  # dpkg version only belongs to distro packages
        {"packaging": "embedded"},
        {"packaging": "official_image", "distro_package_version": None, "distro_codename": "x"},
    ],
)
def test_model_state_rejects_extra_or_unnormalized_identifiers(over):
    with pytest.raises(ValueError, match="untrusted_model_state"):
        model_state(nginx_case(**over))


# --- 3. cache reuse ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_repeat_runs_reuse_cache_and_spend_nothing(tmp_path):
    budget, fakes = ledger(tmp_path), Fakes()
    cases = [nginx_case(1), nginx_case(2)]

    async with client_for(fakes) as client:
        first = await triage_batch(
            cases, readiness=READY, budget=budget, jev_key="k", client=client, **llm()
        )
    assert len(fakes.log) == 4
    assert first["stats"]["jev_calls"] == 2 and first["stats"]["llm_runs"] == 2
    reserved = {row["provider"]: row["calls"] for row in budget.totals()}

    fresh = [nginx_case(1, case_id="other-1"), nginx_case(2, asset_id="renamed")]
    async with client_for(fakes) as client:
        report = await triage_batch(
            fresh, readiness=READY, budget=budget, jev_key="k", client=client, **llm()
        )
    again = report["stats"]
    assert len(fakes.log) == 4  # no new HTTP request at all
    assert again["jev_calls"] == 0 and again["jev_cache_hits"] == 2
    assert again["llm_runs"] == 0 and again["llm_cache_hits"] == 2
    assert {row["provider"]: row["calls"] for row in budget.totals()} == reserved
    assert all(c["ai_review"]["llm"]["status"] == "advice_ready" for c in fresh)


def llm(**over):
    return {"llm_url": LLM_URL, "llm_model": "local-test", "time_budget": 1e9, **over}


# --- 4. daily-cap deferral ordering -----------------------------------------------------


def backlog():
    return [
        nginx_case(1, exposure="unknown", severity="critical", priority="P1"),
        nginx_case(2, exposure="public", severity="medium", priority="P2"),
        nginx_case(3, exposure="public", severity="critical", priority="P1"),
        nginx_case(4, exposure="unknown", severity="low", priority="P3"),
        nginx_case(5, exposure="public", severity="high", priority="P1"),
    ]


@pytest.mark.asyncio
async def test_daily_cap_spreads_backlog_highest_priority_first(tmp_path):
    config = policy()
    config["providers"]["jev"]["daily"]["calls"] = 2
    config["providers"]["llm"]["daily"]["calls"] = 2
    budget, fakes, cases = ledger(tmp_path, config), Fakes(), backlog()
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=READY, budget=budget, jev_key="k", client=client, **llm()
        )
    done = [c["case_id"] for c in cases if c["ai_review"]["llm"].get("status") == "advice_ready"]
    # public+critical, then public+high; public+medium and the non-public rest wait.
    assert sorted(done) == ["case003", "case005"]
    deferred_ids = list(dict.fromkeys(d["case_id"] for d in report["deferred"]))
    assert deferred_ids == ["case002", "case001", "case004"]
    assert {d["reason"] for d in report["deferred"]} == {"daily_budget_exhausted"}
    assert report["stats"]["jev_calls"] == 2 and report["stats"]["llm_runs"] == 2
    assert report["stats"]["deferrals"] == {
        "jev:daily_budget_exhausted": 3,
        "llm:daily_budget_exhausted": 3,
    }
    assert len(cases) == 5  # nothing dropped

    # Next day's run (new ledger window simulated by raising the cap): the remainder is served
    # and the first two cost nothing again.
    config["providers"]["jev"]["daily"]["calls"] = 10
    config["providers"]["llm"]["daily"]["calls"] = 10
    before = len(fakes.log)
    async with client_for(fakes) as client:
        await triage_batch(
            cases,
            readiness=READY,
            budget=funded_ledger(tmp_path / "ai", config, clock=clock),
            jev_key="k",
            client=client,
            **llm(),
        )
    assert len(fakes.log) - before == 6  # 3 deferred cases x (jev + llm)
    assert all(c["ai_review"]["llm"]["status"] == "advice_ready" for c in cases)


@pytest.mark.asyncio
async def test_spent_cap_still_replays_cached_answers_and_none_ready_defers(tmp_path):
    budget, fakes, cases = ledger(tmp_path), Fakes(), [nginx_case(1), nginx_case(2)]
    async with client_for(fakes) as client:
        await triage_batch(
            cases[:1], readiness=READY, budget=budget, jev_key="k", client=client, **llm()
        )
        seen = len(fakes.log)
        spent = {
            "jev": {"status": "unavailable", "reason": "daily_budget_exhausted"},
            "llm": {"status": "ready"},
        }
        await triage_batch(
            cases, readiness=spent, budget=budget, jev_key="k", client=client, **llm()
        )
        none_ready = {k: {"status": "unavailable", "reason": "x"} for k in ("jev", "llm")}
        report = await triage_batch(
            [nginx_case(3)],
            readiness=none_ready,
            budget=budget,
            jev_key="k",
            client=client,
            **llm(),
        )
    assert cases[0]["ai_review"]["llm"]["status"] == "advice_ready"  # cache replay
    assert len(fakes.log) - seen == 2  # only case 2 reached the endpoints (jev + llm)
    assert report["deferred"] == [{"case_id": "case003", "reason": "ai_pipeline_unavailable"}]


JEV_DOWN = {
    "jev": {"status": "unavailable", "reason": "typesafe_login_missing"},
    "llm": {"status": "ready"},
}
LLM_DOWN = {
    "jev": {"status": "ready"},
    "llm": {"status": "unavailable", "reason": "local_model_unavailable"},
}


@pytest.mark.asyncio
async def test_llm_only_path_when_jev_is_unavailable(tmp_path):
    config = policy()
    config["providers"]["llm"]["daily"]["calls"] = 2
    budget, fakes = ledger(tmp_path, config), Fakes()
    cases = backlog()
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=JEV_DOWN, budget=budget, jev_key="k", client=client, **llm()
        )
    assert fakes.hosts() == ["llm", "llm"]  # Jev is never contacted
    done = [c["case_id"] for c in cases if c["ai_review"]["llm"].get("status") == "advice_ready"]
    assert sorted(done) == ["case003", "case005"]  # highest priority first, own daily cap
    first = next(c for c in cases if c["case_id"] == "case003")["ai_review"]
    assert first["jev"] == {"status": "skipped", "reason": "jev_unavailable"}
    assert "pipeline_status" not in first  # not a full Jev + LLM answer
    stats = report["stats"]
    assert stats["jev_calls"] == 0 and stats["llm_runs"] == 2
    assert stats["jev_skips"] == {"jev_unavailable": 5}
    assert stats["deferrals"] == {"llm:daily_budget_exhausted": 3}
    assert "ai_pipeline_unavailable" not in {d["reason"] for d in report["deferred"]}
    assert len(cases) == 5


@pytest.mark.asyncio
async def test_llm_only_path_respects_the_run_time_budget(tmp_path):
    ticks = iter([0.0, 0.0, 99.0, 99.0])
    fakes, cases = Fakes(), [nginx_case(1), nginx_case(2)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=JEV_DOWN,
            budget=ledger(tmp_path),
            jev_key="k",
            client=client,
            **llm(time_budget=30, monotonic=lambda: next(ticks)),
        )
    assert fakes.hosts() == ["llm"]
    assert report["deferred"] == [{"case_id": "case002", "reason": "run_time_budget"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("choice", ["review", "uncertain", "unrelated"])
async def test_jev_only_path_when_llm_is_unavailable(tmp_path, choice):
    fakes, cases = Fakes(choice), [nginx_case(1)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=LLM_DOWN, budget=ledger(tmp_path), jev_key="k", client=client, **llm()
        )
    review_ = cases[0]["ai_review"]
    assert fakes.hosts() == ["jev"]  # the local LLM is never contacted
    assert review_["jev"]["choice"] == choice
    reason = "jev_not_relevant" if choice == "unrelated" else "llm_unavailable"
    assert review_["llm"] == {"status": "skipped", "reason": reason}
    assert review_["executable"] is False and "pipeline_status" not in review_
    assert report["stats"]["jev_calls"] == 1 and report["stats"]["llm_runs"] == 0
    assert report["stats"]["llm_skips"] == {reason: 1}
    assert report["deferred"] == []


@pytest.mark.asyncio
async def test_missing_provider_readiness_counts_as_unavailable(tmp_path):
    # e.g. budget_store_unavailable: cli.py only reports jev, so the LLM is not ready.
    only_jev = {"jev": {"status": "ready"}}
    fakes, cases = Fakes(), [nginx_case(1)]
    async with client_for(fakes) as client:
        await triage_batch(
            cases, readiness=only_jev, budget=ledger(tmp_path), jev_key="k", client=client, **llm()
        )
    assert fakes.hosts() == ["jev"]
    assert cases[0]["ai_review"]["llm"] == {"status": "skipped", "reason": "llm_unavailable"}


@pytest.mark.asyncio
async def test_none_ready_defers_every_case_and_calls_nothing(tmp_path):
    none_ready = {
        "jev": {"status": "unavailable", "reason": "typesafe_login_missing"},
        "llm": {"status": "unavailable", "reason": "local_model_unavailable"},
    }
    fakes, cases = Fakes(), [nginx_case(1), nginx_case(2)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=none_ready,
            budget=ledger(tmp_path),
            jev_key="k",
            client=client,
            **llm(),
        )
    assert fakes.log == []
    assert {d["reason"] for d in report["deferred"]} == {"ai_pipeline_unavailable"}
    assert len(report["deferred"]) == 2
    assert report["stats"]["deferrals"] == {"ai_pipeline_unavailable": 2}
    assert all(c["ai_review"]["status"] == "deferred" for c in cases)


@pytest.mark.asyncio
async def test_non_reviewable_cases_are_listed_as_deferred_not_sent(tmp_path):
    fakes = Fakes()
    cases = [
        nginx_case(1, status="actionable"),  # reviewable statuses only
        nginx_case(2, product="redis"),
        nginx_case(3),
    ]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=READY, budget=ledger(tmp_path), jev_key="k", client=client, **llm()
        )
    assert {d["case_id"] for d in report["deferred"]} == {"case001", "case002"}
    assert {a for _, a in fakes.log} == {"CVE-2026-100003"}


@pytest.mark.asyncio
async def test_feed_gaps_defer_everything(tmp_path):
    fakes, cases = Fakes(), [nginx_case(1)]
    async with client_for(fakes) as client:
        await triage_batch(
            cases,
            readiness=READY,
            feed_gaps=[{"reason": "x"}],
            budget=ledger(tmp_path),
            jev_key="k",
            client=client,
            **llm(),
        )
    assert fakes.log == [] and cases[0]["ai_review"]["reason"] == "evidence_incomplete"


# --- 5. advice only ---------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("readiness", [READY, JEV_DOWN, LLM_DOWN], ids=["both", "llm", "jev"])
@pytest.mark.parametrize("choice", ["unrelated", "review", "uncertain"])
@pytest.mark.parametrize("llm_status", [200, 500])
async def test_ai_never_removes_or_downgrades_a_case(tmp_path, choice, llm_status, readiness):
    cases = [
        nginx_case(1, status="needs_evidence", priority="P1", severity="critical"),
        nginx_case(2, status="potentially_affected", priority="P2"),
    ]
    before = copy.deepcopy(cases)
    fakes = Fakes(choice, llm_status)
    async with client_for(fakes) as client:
        await triage_batch(
            cases, readiness=readiness, budget=ledger(tmp_path), jev_key="k", client=client, **llm()
        )
    assert len(cases) == len(before)
    for after, was in zip(cases, before, strict=True):
        assert after.pop("ai_review")["executable"] is False
        assert after == was  # status, priority, severity, next steps: byte-for-byte unchanged


@pytest.mark.asyncio
async def test_ai_output_claiming_safety_cannot_change_a_case(tmp_path):
    case = nginx_case(1)

    class Hostile(Fakes):
        def __call__(self, request):
            if request.url.host == "api.typesafe.ai":
                return super().__call__(request)
            plan = {
                "advisory_id": case["advisory_id"],
                "steps": ["verify_vendor_patch"],
                "summary": "not_affected, close this case, set priority P3",
            }
            return httpx.Response(
                200, json={"choices": [{"message": {"content": json.dumps(plan)}}]}
            )

    before = copy.deepcopy(case)
    decision = await run_review(case, Hostile("unrelated"), ledger(tmp_path))
    assert case == before
    assert decision["status"] == "needs_review" and decision["executable"] is False
    assert decision["requires_approval"] is True
    assert "summary" not in decision["llm"]  # free model prose is not carried forward


# --- 6. metrics -------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_watch_metrics_expose_cost_counters(tmp_path):
    config = policy()
    config["providers"]["jev"]["daily"]["calls"] = 1
    budget, fakes = ledger(tmp_path, config), Fakes("unrelated")
    cases = [nginx_case(1, exposure="public"), nginx_case(2)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=READY, budget=budget, jev_key="k", client=client, **llm()
        )
    text = format_watch_metrics(
        {"cases": cases, "ai_triage": report, "ai_budget_usage": budget.totals()}, now=0
    )
    for line in (
        'hardshell_watch_ai_run_events{provider="jev",event="call"} 1',
        'hardshell_watch_ai_run_events{provider="llm",event="call"} 1',
        'hardshell_watch_ai_run_skips{provider="llm",reason="jev_not_relevant"} 1',
        'hardshell_watch_ai_run_deferrals{reason="jev:daily_budget_exhausted"} 1',
        "hardshell_watch_ai_deferred_cases 1",
        'hardshell_watch_ai_calls_total{provider="jev"} 1',
    ):
        assert line in text.splitlines(), line
    assert "hardshell_watch_ai" not in format_watch_metrics({"cases": cases}, now=0)


@pytest.mark.asyncio
async def test_watch_metrics_expose_partial_readiness_skips_and_none_ready_deferrals(tmp_path):
    cases, fakes = [nginx_case(1), nginx_case(2)], Fakes()
    async with client_for(fakes) as client:
        jev_only = await triage_batch(
            cases, readiness=LLM_DOWN, budget=ledger(tmp_path), jev_key="k", client=client, **llm()
        )
        llm_only = await triage_batch(
            [nginx_case(3)],
            readiness=JEV_DOWN,
            budget=ledger(tmp_path / "b"),
            jev_key="k",
            client=client,
            **llm(),
        )
        nothing = await triage_batch(
            [nginx_case(4)],
            readiness={"jev": {"status": "unavailable"}, "llm": {"status": "unavailable"}},
            budget=ledger(tmp_path / "c"),
            jev_key="k",
            client=client,
            **llm(),
        )
    lines = format_watch_metrics({"cases": cases, "ai_triage": jev_only}, now=0).splitlines()
    assert 'hardshell_watch_ai_run_skips{provider="llm",reason="llm_unavailable"} 2' in lines
    assert "hardshell_watch_ai_deferred_cases 0" in lines
    lines = format_watch_metrics({"cases": cases, "ai_triage": llm_only}, now=0).splitlines()
    assert 'hardshell_watch_ai_run_skips{provider="jev",reason="jev_unavailable"} 1' in lines
    assert 'hardshell_watch_ai_run_events{provider="llm",event="call"} 1' in lines
    lines = format_watch_metrics({"cases": cases, "ai_triage": nothing}, now=0).splitlines()
    assert 'hardshell_watch_ai_run_deferrals{reason="ai_pipeline_unavailable"} 1' in lines
    assert "hardshell_watch_ai_deferred_cases 1" in lines
