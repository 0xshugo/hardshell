"""Model gating for uncertain cases, nginx/distro model state, budgets and advice-only rule.

Everything runs against httpx.MockTransport fakes: no Jev or local LLM call is ever made.
``nginx_case`` carries a reason the deterministic table does not know, so it reaches the
models (the table itself is tested in test_advice_rules.py). ``policy()`` enables Jev.
"""

import asyncio
import copy
import json

import httpx
import pytest

from hardshell.analysis.triage import (
    model_state,
    new_stats,
    provider_limits,
    review,
    triage_batch,
    watch_deadline,
)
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
        "reason": "new_evidence_shape",  # no table row: uncertain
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


def ledger(tmp_path, config=None, per_run=10):
    """Funded ledger; most tests want many LLM calls per run, ``per_run=None`` keeps the default."""
    config = config or policy()
    if per_run:
        config["providers"]["llm"].setdefault("max_calls_per_run", per_run)
    return funded_ledger(tmp_path / "ai", config, clock=clock)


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
        "public_advisory": "Public nginx advisory text.",
        "packaging": "embedded_distro",
        "distro_package_version": "1.22.1-9+deb12u10",
        "distro_codename": "bookworm",
    }
    wire = json.dumps(state)
    assert not any(secret in wire for secret in PRIVATE)


def test_model_state_omits_fields_the_evidence_does_not_give():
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
        "public_advisory",
    }


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({"exposure": "public"}, {"web_exposure": "public"}),
        ({"exposure": "local"}, {"web_exposure": "local"}),
        (
            {"exposure": "local", "exposure_context": {"summary": "local_bind_behind_tunnel"}},
            {"web_exposure": "local_bind_behind_tunnel"},
        ),
        (
            {"exposure": "local", "exposure_context": {"summary": "public_listener"}},
            {"web_exposure": "public_listener"},
        ),
        # A summary outside the fixed vocabulary is never forwarded.
        ({"exposure_context": {"summary": "host-7.example.internal"}}, {}),
        ({"reason": "distro_backport_unverified"}, {"vendor_backport": "unverified"}),
        (
            {
                "reason": "distro_package_unfixed; local_bind_reachable_via_tunnel",
                "distro_evidence": {
                    "trivy_image": [{"package": "nginx", "installed": "x", "fixed": None}]
                },
            },
            {"vendor_backport": "unfixed_no_fix"},
        ),
        (
            {
                "reason": "distro_package_unfixed",
                "distro_evidence": {"trivy_image": [{"fixed": "1.22.1-9+deb12u12"}]},
            },
            {"vendor_backport": "unfixed_fix_available"},
        ),
        ({"reason": "distro_package_unfixed"}, {}),  # no distro rows: unknown
    ],
)
def test_model_state_sends_real_evidence_from_a_fixed_vocabulary(over, expected):
    state = model_state(nginx_case(**over))
    got = {k: v for k, v in state.items() if k in ("web_exposure", "vendor_backport")}
    assert got == expected
    wire = json.dumps(state)
    assert "host-7" not in wire and "deb12u12" not in wire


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
        {"exposure": "host-7.example.internal"},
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
    return {"llm_url": LLM_URL, "llm_model": "local-test", **over}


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
            budget=ledger(tmp_path, config),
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
    assert first["pipeline_status"] == "advice_ready"  # the LLM's steps are the advice
    stats = report["stats"]
    assert stats["jev_calls"] == 0 and stats["llm_runs"] == 2
    assert stats["jev_skips"] == {"jev_unavailable": 5}
    assert stats["deferrals"] == {"llm:daily_budget_exhausted": 3}
    assert "ai_pipeline_unavailable" not in {d["reason"] for d in report["deferred"]}
    assert len(cases) == 5


@pytest.mark.asyncio
async def test_llm_only_path_makes_one_uncached_call_per_run(tmp_path):
    fakes, cases = Fakes(), [nginx_case(1), nginx_case(2), nginx_case(3)]
    budget = ledger(tmp_path, per_run=None)
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases, readiness=JEV_DOWN, budget=budget, jev_key="k", client=client, **llm()
        )
        assert fakes.hosts() == ["llm"]  # max_calls_per_run defaults to 1
        assert report["stats"]["llm_runs"] == 1
        assert report["stats"]["deferrals"] == {"llm:run_call_limit": 2}
        assert {d["reason"] for d in report["deferred"]} == {"run_call_limit"}
        # Denied cases released their reservation: nothing sent, nothing counted, no cache poison.
        assert budget.totals()[0]["calls"] == 1
        # The next run replays the answered case for free and takes one more case.
        again = await triage_batch(
            cases, readiness=JEV_DOWN, budget=budget, jev_key="k", client=client, **llm()
        )
    assert fakes.hosts() == ["llm", "llm"]
    assert again["stats"]["llm_cache_hits"] == 1 and again["stats"]["llm_runs"] == 1
    done = [c["case_id"] for c in cases if c["ai_review"]["llm"].get("status") == "advice_ready"]
    assert sorted(done) == ["case001", "case002"]
    assert len(cases) == 3


@pytest.mark.asyncio
async def test_llm_calls_per_run_follow_the_policy(tmp_path):
    config = policy()
    config["providers"]["llm"]["max_calls_per_run"] = 2
    fakes, cases = Fakes(), [nginx_case(n) for n in (1, 2, 3)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=JEV_DOWN,
            budget=ledger(tmp_path, config),
            jev_key="k",
            client=client,
            **llm(),
        )
    assert fakes.hosts() == ["llm", "llm"]
    assert report["deferred"] == [{"case_id": "case003", "reason": "run_call_limit"}]


@pytest.mark.asyncio
async def test_a_call_starts_only_if_its_full_timeout_fits_the_remaining_budget(tmp_path):
    config = policy()
    llm_policy = config["providers"]["llm"]
    llm_policy.update(timeout_seconds=40, run_budget_seconds=100, max_calls_per_run=5)
    now = [0.0]

    class Slow(Fakes):  # every LLM call "takes" 35 s on the injected clock
        def __call__(self, request):
            now[0] += 35
            return super().__call__(request)

    fakes, cases = Slow(), [nginx_case(n) for n in (1, 2, 3, 4)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=JEV_DOWN,
            budget=ledger(tmp_path, config),
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            **llm(),
        )
    # 100 s budget, 40 s timeout: 100 -> 65 -> 30. The third call would need 40 s, 30 are left.
    assert fakes.hosts() == ["llm", "llm"]
    assert [d["reason"] for d in report["deferred"]] == ["run_time_budget"] * 2
    assert report["stats"]["deferrals"] == {"llm:run_time_budget": 2}


@pytest.mark.asyncio
async def test_each_provider_has_its_own_run_budget(tmp_path):
    now = [0.0]

    class SlowLlm(Fakes):
        def __call__(self, request):
            now[0] += 90 if request.url.host != "api.typesafe.ai" else 1
            return super().__call__(request)

    fakes, cases = SlowLlm("review"), [nginx_case(1), nginx_case(2)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=READY,
            budget=ledger(tmp_path, per_run=None),
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            **llm(),
        )
    # The 90 s LLM call does not use up Jev's allowance: Jev still answers both cases.
    assert fakes.hosts() == ["jev", "llm", "jev"]
    assert report["stats"]["jev_calls"] == 2 and report["stats"]["llm_runs"] == 1
    assert report["deferred"] == [{"case_id": "case002", "reason": "run_call_limit"}]


@pytest.mark.asyncio
async def test_no_call_starts_unless_it_fits_before_the_watch_deadline(tmp_path):
    # Process started 100 s ago; default deadline 210 s, margin 15 s: LLM (90 s) needs
    # 100 + 90 + 15 = 205 <= 210 (fits), Jev (10 s) is fine too.
    now = [100.0]
    fakes, cases = Fakes("review"), [nginx_case(1)]
    async with client_for(fakes) as client:
        await triage_batch(
            cases,
            readiness=READY,
            budget=ledger(tmp_path),
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            watch_started=0.0,
            **llm(),
        )
    assert fakes.hosts() == ["jev", "llm"]

    # 106 s elapsed: the LLM no longer fits (211 > 210) but Jev does (131 <= 210).
    now = [106.0]
    fakes, cases = Fakes("review"), [nginx_case(2)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=READY,
            budget=ledger(tmp_path / "b"),
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            watch_started=0.0,
            **llm(),
        )
    assert fakes.hosts() == ["jev"]
    assert report["deferred"] == [{"case_id": "case002", "reason": "watch_deadline"}]
    assert report["stats"]["deferrals"] == {"llm:watch_deadline": 1}
    assert cases[0]["ai_review"]["jev"]["choice"] == "review"  # Jev answer kept as advice
    assert cases[0]["ai_review"]["executable"] is False

    # 196 s elapsed: not even Jev fits (196 + 10 + 15 > 210). Nothing is called, nothing is
    # counted against the daily cap, and no case is dropped.
    now = [196.0]
    budget, fakes, cases = ledger(tmp_path / "c"), Fakes(), [nginx_case(3), nginx_case(4)]
    async with client_for(fakes) as client:
        report = await triage_batch(
            cases,
            readiness=READY,
            budget=budget,
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            watch_started=0.0,
            **llm(),
        )
    assert fakes.log == [] and len(cases) == 2
    assert {d["reason"] for d in report["deferred"]} == {"watch_deadline"}
    assert budget.totals() == [] or all(t["calls"] == 0 for t in budget.totals())


@pytest.mark.asyncio
async def test_watch_deadline_is_configurable_and_validated(tmp_path):
    config = policy()
    config["watch_deadline_seconds"] = 400
    now = [250.0]
    fakes = Fakes("review")
    async with client_for(fakes) as client:
        await triage_batch(
            [nginx_case(1)],
            readiness=JEV_DOWN,
            budget=ledger(tmp_path, config),
            jev_key="k",
            client=client,
            monotonic=lambda: now[0],
            watch_started=0.0,
            **llm(),
        )
    assert fakes.hosts() == ["llm"]  # 250 + 90 + 15 <= 400
    for bad in ("400", -1, 0, float("nan"), True, 1e9, None):
        assert watch_deadline({"watch_deadline_seconds": bad}) == 210.0
    assert (
        watch_deadline(None) == 210.0 and watch_deadline({"watch_deadline_seconds": 300}) == 300.0
    )


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({}, (90.0, 90.0, 1)),
        ({"timeout_seconds": 120}, (120.0, 120.0, 1)),
        ({"timeout_seconds": 60, "max_calls_per_run": 3}, (60.0, 180.0, 3)),
        ({"timeout_seconds": 90, "run_budget_seconds": 20}, (90.0, 90.0, 1)),  # never < timeout
        ({"timeout_seconds": "90", "max_calls_per_run": True}, (90.0, 90.0, 1)),
        ({"timeout_seconds": 0, "max_calls_per_run": 0}, (90.0, 90.0, 1)),
        ({"timeout_seconds": float("nan"), "run_budget_seconds": 1e9}, (90.0, 90.0, 1)),
    ],
)
def test_llm_limits_default_and_validate(config, expected):
    limits = provider_limits({"providers": {"llm": config}}, "llm")
    assert tuple(limits.values()) == expected
    assert tuple(provider_limits(None, "llm").values()) == (90.0, 90.0, 1)
    assert tuple(provider_limits({"providers": {"jev": {}}}, "jev").values()) == (10.0, 30.0, None)


@pytest.mark.asyncio
async def test_llm_timeout_outlasts_the_observed_model_latency(tmp_path):
    seen = []

    class Recorder(Fakes):
        def __call__(self, request):
            seen.append(request.extensions["timeout"])
            return super().__call__(request)

    async with client_for(Recorder("review")) as client:
        await review(
            nginx_case(1),
            client=client,
            budget=ledger(tmp_path),
            llm_url=LLM_URL,
            llm_model="local-test",
        )
    llm_timeout = seen[0]["read"]
    assert llm_timeout == 90 and llm_timeout > 60  # qwen3:1.7b on 1 CPU: up to ~60 s per call


# --- failure reasons ----------------------------------------------------------------------


class Failing(Fakes):
    def __init__(self, error=None, **kwargs):
        super().__init__(**kwargs)
        self.error = error

    def __call__(self, request):
        if request.url.host == "api.typesafe.ai" or self.error is None:
            return super().__call__(request)
        self.log.append(("llm", "fail"))
        if isinstance(self.error, Exception):
            raise self.error
        return self.error


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (httpx.ReadTimeout("slow"), "timeout"),
        (httpx.ConnectTimeout("slow"), "timeout"),
        (httpx.ConnectError("down"), "http_error"),
        (httpx.Response(500), "http_error"),
        (httpx.Response(200, content=b"not json"), "parse_error"),
        (httpx.Response(200, json={"choices": []}), "parse_error"),
        (httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]}), "parse_error"),
    ],
)
async def test_failed_llm_call_records_a_reason(tmp_path, error, reason):
    stats = new_stats()
    decision = await run_review(
        nginx_case(1), Failing(error, choice="review"), ledger(tmp_path), stats=stats
    )
    assert decision["llm"] == "failed"
    assert decision["failure_reasons"] == {"llm": reason}
    assert stats["llm_failed"] == 1 and stats["llm_fail_reasons"] == {reason: 1}
    assert decision["executable"] is False and "pipeline_status" not in decision
    text = format_watch_metrics({"cases": [], "ai_triage": {"stats": stats, "deferred": []}}, now=0)
    line = f'hardshell_watch_ai_run_failures{{provider="llm",reason="{reason}"}} 1'
    assert line in text.splitlines()
    assert 'hardshell_watch_ai_run_events{provider="llm",event="failed"} 1' in text.splitlines()


@pytest.mark.asyncio
async def test_deadline_cuts_a_call_that_never_answers(tmp_path):
    config = policy()
    config["providers"]["llm"]["timeout_seconds"] = 1

    class Hang(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            if request.url.host == "api.typesafe.ai":
                return httpx.Response(500)
            await asyncio.sleep(30)

    stats = new_stats()
    async with httpx.AsyncClient(transport=Hang()) as client:
        decision = await review(
            nginx_case(1),
            client=client,
            budget=ledger(tmp_path, config),
            llm_url=LLM_URL,
            llm_model="local-test",
            stats=stats,
        )
    assert decision["llm"] == "failed" and decision["failure_reasons"]["llm"] == "timeout"
    assert stats["llm_fail_reasons"] == {"timeout": 1}


@pytest.mark.asyncio
async def test_jev_failure_reason_is_recorded_too(tmp_path):
    class JevSlow(Fakes):
        def __call__(self, request):
            if request.url.host == "api.typesafe.ai":
                raise httpx.ReadTimeout("slow")
            return super().__call__(request)

    stats = new_stats()
    decision = await run_review(nginx_case(1), JevSlow(), ledger(tmp_path), stats=stats)
    assert decision["jev"] == "failed" and decision["llm"]["status"] == "advice_ready"
    assert decision["failure_reasons"] == {"jev": "timeout"}
    assert stats["jev_fail_reasons"] == {"timeout": 1}


@pytest.mark.asyncio
async def test_a_timed_out_case_is_not_retried_but_the_next_case_gets_the_call(tmp_path):
    budget, cases = ledger(tmp_path, per_run=None), [nginx_case(1), nginx_case(2)]
    timeouts = Failing(httpx.ReadTimeout("slow"))
    async with client_for(timeouts) as client:
        first = await triage_batch(
            cases, readiness=JEV_DOWN, budget=budget, jev_key="k", client=client, **llm()
        )
    assert cases[0]["ai_review"]["llm"] == "failed" and first["stats"]["llm_runs"] == 1
    assert first["deferred"] == [{"case_id": "case002", "reason": "run_call_limit"}]
    fakes = Fakes()
    async with client_for(fakes) as client:
        second = await triage_batch(
            cases, readiness=JEV_DOWN, budget=budget, jev_key="k", client=client, **llm()
        )
    # No automatic retry of the failed attempt; the single call goes to the next case.
    assert cases[0]["ai_review"]["llm"] == {
        "status": "deferred",
        "reason": "previous_attempt_requires_review",
    }
    assert cases[1]["ai_review"]["llm"]["status"] == "advice_ready"
    assert second["stats"]["llm_runs"] == 1 and fakes.hosts() == ["llm"]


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


# --- Jev outage: stored answers are replayed, so the LLM is not re-run ---------------------


async def batch(cases, budget, fakes, readiness):
    async with client_for(fakes) as client:
        return await triage_batch(
            cases, readiness=readiness, budget=budget, jev_key="k", client=client, **llm()
        )


@pytest.mark.asyncio
async def test_jev_outage_and_recovery_replay_judged_cases_without_new_calls(tmp_path):
    budget, fakes = ledger(tmp_path), Fakes()
    before, during, after = backlog(), backlog(), backlog()
    await batch(before, budget, fakes, READY)
    sent = len(fakes.log)
    assert sent == 10  # five cases, Jev + LLM each

    # An expired price quote is one of the reasons Jev goes unavailable: replay ignores it.
    valid_until = budget.policy["providers"]["jev"]["price_valid_until"]
    budget.policy["providers"]["jev"]["price_valid_until"] = "2000-01-01T00:00:00Z"
    report = await batch(during, budget, fakes, JEV_DOWN)
    assert len(fakes.log) == sent
    assert [c["ai_review"] for c in during] == [c["ai_review"] for c in before]
    stats = report["stats"]
    assert stats["jev_cache_hits"] == 5 and stats["llm_cache_hits"] == 5
    assert stats["jev_calls"] == stats["llm_runs"] == 0 and stats["jev_skips"] == {}

    budget.policy["providers"]["jev"]["price_valid_until"] = valid_until
    await batch(after, budget, fakes, READY)
    assert len(fakes.log) == sent  # recovery costs nothing either


@pytest.mark.asyncio
async def test_jev_outage_only_new_evidence_is_judged_without_jev(tmp_path):
    budget, fakes = ledger(tmp_path), Fakes()
    await batch([nginx_case(1)], budget, fakes, READY)
    cases = [nginx_case(1), nginx_case(2)]
    report = await batch(cases, budget, fakes, JEV_DOWN)
    assert cases[0]["ai_review"]["jev"]["choice"] == "review"
    assert cases[1]["ai_review"]["jev"] == {"status": "skipped", "reason": "jev_unavailable"}
    assert fakes.hosts("CVE-2026-100001") == ["jev", "llm"]
    assert fakes.hosts("CVE-2026-100002") == ["llm"]
    assert report["stats"]["jev_skips"] == {"jev_unavailable": 1}


@pytest.mark.asyncio
async def test_jev_outage_keeps_a_replayed_not_relevant_answer(tmp_path):
    budget, fakes, cases = ledger(tmp_path), Fakes("unrelated"), [nginx_case(1)]
    await batch([nginx_case(1)], budget, fakes, READY)
    await batch(cases, budget, fakes, JEV_DOWN)
    assert fakes.hosts() == ["jev"]
    assert cases[0]["ai_review"]["llm"] == {"status": "skipped", "reason": "jev_not_relevant"}


@pytest.mark.asyncio
async def test_jev_outage_keeps_the_llm_key_of_a_failed_jev_attempt(tmp_path):
    class JevError(Fakes):
        def __call__(self, request):
            if request.url.host == "api.typesafe.ai":
                return httpx.Response(500)
            return super().__call__(request)

    budget, fakes = ledger(tmp_path), JevError()
    await batch([nginx_case(1)], budget, fakes, READY)  # Jev attempt fails, LLM judges
    await batch([nginx_case(1)], budget, fakes, READY)  # LLM judges the "deferred" variant
    sent = len(fakes.log)
    cases = [nginx_case(1)]
    await batch(cases, budget, fakes, JEV_DOWN)
    assert cases[0]["ai_review"]["jev"] == {
        "status": "deferred",
        "reason": "previous_attempt_requires_review",
    }
    assert len(fakes.log) == sent
