"""Advice on early-warning cases; advice only.

Pipeline: the deterministic table (``rules.py``) answers every case it has a row for. Only
``uncertain`` cases go to a model: the local LLM, and, when that is unavailable or times
out, optionally Claude Haiku (off by default, bring your own key). Jev is kept but off by
default; when a policy enables it, it filters the uncertain cases before the local LLM.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import time
from urllib.parse import urlparse

import httpx

from hardshell.analysis import rules
from hardshell.analysis.budget import HAIKU_MAX_TOKENS, HAIKU_MODEL, BudgetDeniedError

STEPS = {
    "verify_vendor_patch",
    "prepare_image_update",
    "request_service_approval",
    "verify_runtime_after_update",
    "collect_runtime_evidence",
}


PRODUCTS = ("php", "nginx")
PACKAGINGS = {
    "official_image": "official",
    "embedded": "embedded",
    "embedded_distro": "embedded_distro",
}
EVIDENCE_STATUSES = {"actionable", "potentially_affected", "needs_evidence"}
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
# dpkg version of a Debian/Ubuntu package, e.g. 1.22.1-9+deb12u10 (as early_warning accepts).
DPKG_RE = re.compile(r"(?:[0-9]+:)?[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.+~]{1,40}")
DEB_CODENAMES = {"deb11": "bullseye", "deb12": "bookworm", "deb13": "trixie"}
CODENAMES = set(DEB_CODENAMES.values()) | {"focal", "jammy", "noble"}
TRIAGE_PROVIDERS = ("jev", "llm", "haiku")
HAIKU_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2026-10-21"


def policy_enabled(policy, provider):
    """True only for an explicit ``providers.<provider>.enabled: true``; default is off."""
    providers = (policy or {}).get("providers")
    config = providers.get(provider) if isinstance(providers, dict) else None
    return isinstance(config, dict) and config.get("enabled") is True


def model_state(case):
    # Only normalized product/version/packaging, fixed-vocabulary exposure and vendor patch
    # state, and public advisory IDs/text leave the host.
    # Never pass host/container identities, digests, paths, scanner prose, secrets or logs:
    # the state is rebuilt from allowlisted, regex-validated fields only.
    product = case.get("product")
    installed, fixed = case.get("installed", ""), case.get("fixed")
    if (
        product not in PRODUCTS
        or not isinstance(installed, str)
        or not VERSION_RE.fullmatch(installed)
        or not isinstance(case.get("advisory_id"), str)
        or not CVE_RE.fullmatch(case["advisory_id"])
        or (fixed is not None and not (isinstance(fixed, str) and VERSION_RE.fullmatch(fixed)))
        or case.get("status") not in EVIDENCE_STATUSES
        or case.get("exposure", "unknown") not in ("public", "local", "unknown")
    ):
        raise ValueError("untrusted_model_state")
    state = {
        "product": product,
        "installed": installed,
        "fixed": fixed,
        "advisory_id": case["advisory_id"],
        "evidence_status": case["status"],
        "public_advisory": str(case.get("public_summary", ""))[:2000],
    }
    # Sent only when the evidence says something: an absent field means unknown.
    for key, value in (
        ("web_exposure", rules.web_exposure(case)),
        ("vendor_backport", rules.vendor_backport(case)),
    ):
        if value is not None:
            state[key] = value
    if product == "php":
        return state
    packaging = PACKAGINGS.get(case.get("packaging", "official_image"))
    dpkg = case.get("distro_package_version")
    codename = case.get("distro_codename")
    if packaging is None or (
        packaging != "embedded_distro" and (dpkg is not None or codename is not None)
    ):
        raise ValueError("untrusted_model_state")
    if dpkg is not None:
        if not (isinstance(dpkg, str) and len(dpkg) <= 64 and DPKG_RE.fullmatch(dpkg)):
            raise ValueError("untrusted_model_state")
        if codename is None:
            codename = next((v for k, v in DEB_CODENAMES.items() if "+" + k in dpkg), None)
    if codename is not None and codename not in CODENAMES:
        raise ValueError("untrusted_model_state")
    state["packaging"] = packaging
    if dpkg is not None:
        state["distro_package_version"] = dpkg
    if codename is not None:
        state["distro_codename"] = codename
    return state


def new_stats():
    """Counters behind the cost KPIs; every key is a bounded, code-like label."""
    return {
        "jev_calls": 0,
        "jev_cache_hits": 0,
        "jev_failed": 0,
        "jev_skips": {},
        "llm_runs": 0,
        "llm_cache_hits": 0,
        "llm_failed": 0,
        "llm_skips": {},
        "haiku_calls": 0,
        "haiku_cache_hits": 0,
        "haiku_failed": 0,
        "haiku_skips": {},
        "rules_review": 0,
        "rules_uncertain": 0,
        "jev_fail_reasons": {},
        "llm_fail_reasons": {},
        "haiku_fail_reasons": {},
        "deferrals": {},
    }


# Per-provider limits for one watch run; ``ai-policy.json`` may override them under
# ``providers.<name>`` (``timeout_seconds``, ``run_budget_seconds``, ``max_calls_per_run``).
# Jev answers in about a second, so its budget allows a few calls. The local LLM
# (qwen3:1.7b on 1 CPU) needs up to ~60 s per call: its timeout has to clear that with room to
# spare, and it gets one call per run so the whole AI phase stays far below TimeoutStartSec.
# Haiku only stands in for a local call that could not answer, so it also gets one per run.
DEFAULT_LIMITS = {
    "jev": {"timeout_seconds": 10.0, "run_budget_seconds": 30.0, "max_calls_per_run": None},
    "llm": {"timeout_seconds": 90.0, "run_budget_seconds": None, "max_calls_per_run": 1},
    "haiku": {"timeout_seconds": 20.0, "run_budget_seconds": None, "max_calls_per_run": 1},
}
MAX_TIMEOUT_SECONDS = 180.0
MAX_RUN_BUDGET_SECONDS = 600.0
MAX_CALLS_PER_RUN = 10
# The watch unit is killed at TimeoutStartSec (240 s on hosts that have not installed the
# newer unit) and nothing is shared. ``watch_deadline_seconds`` (top level of ai-policy.json)
# is measured from process start; a call starts only if elapsed + its full timeout + margin
# fits, whatever the per-provider budgets say.
DEFAULT_WATCH_DEADLINE_SECONDS = 210.0
WATCH_DEADLINE_MARGIN_SECONDS = 15.0


def _number(value, low, high, default):
    ok = type(value) in (int, float) and math.isfinite(value) and low <= value <= high
    return float(value) if ok else default


def watch_deadline(policy):
    """Validated ``watch_deadline_seconds``; bad values fall back to the default."""
    value = (policy or {}).get("watch_deadline_seconds")
    return _number(value, 30, 3600, DEFAULT_WATCH_DEADLINE_SECONDS)


def provider_limits(policy, provider):
    """Validated ``timeout_seconds``, ``run_budget_seconds`` and ``max_calls_per_run``.

    A malformed or out-of-range value falls back to the default instead of disabling the
    provider. The run budget is never smaller than one call's timeout (that would make every
    call "not fit"); unset, it is ``timeout x max_calls_per_run`` for a capped provider.
    """
    default = DEFAULT_LIMITS[provider]
    config = ((policy or {}).get("providers") or {}).get(provider)
    config = config if isinstance(config, dict) else {}
    timeout = _number(
        config.get("timeout_seconds"), 1, MAX_TIMEOUT_SECONDS, default["timeout_seconds"]
    )
    calls = config.get("max_calls_per_run", default["max_calls_per_run"])
    if not (type(calls) is int and 1 <= calls <= MAX_CALLS_PER_RUN):
        calls = default["max_calls_per_run"]
    fallback = default["run_budget_seconds"] or timeout * (calls or 1)
    run_budget = _number(config.get("run_budget_seconds"), 1, MAX_RUN_BUDGET_SECONDS, fallback)
    return {
        "timeout_seconds": timeout,
        "run_budget_seconds": max(run_budget, timeout),
        "max_calls_per_run": calls,
    }


class RunLimits:
    """Per-run, per-provider call and time allowance, checked before a call is sent.

    Time is the wall-clock spent in that provider's own calls, so a slow LLM never eats Jev's
    allowance (or the reverse). A call may start only if its full timeout fits in what is
    left; cached replays never reach it and cost nothing.
    """

    def __init__(self, policy=None, monotonic=time.monotonic, watch_started=None):
        self.monotonic = monotonic
        # Without a process start the watch clock starts here (tests, direct callers).
        self.watch_started = monotonic() if watch_started is None else watch_started
        self.watch_deadline = watch_deadline(policy)
        self.limits = {p: provider_limits(policy, p) for p in TRIAGE_PROVIDERS}
        self.spent = dict.fromkeys(TRIAGE_PROVIDERS, 0.0)
        self.calls = dict.fromkeys(TRIAGE_PROVIDERS, 0)

    def timeout(self, provider):
        return self.limits[provider]["timeout_seconds"]

    def gate(self, provider):
        """Denial code, or None when one more call of ``provider`` may start."""
        limit = self.limits[provider]
        elapsed = self.monotonic() - self.watch_started
        if elapsed + limit["timeout_seconds"] + WATCH_DEADLINE_MARGIN_SECONDS > self.watch_deadline:
            return "watch_deadline"
        if limit["max_calls_per_run"] and self.calls[provider] >= limit["max_calls_per_run"]:
            return "run_call_limit"
        if limit["run_budget_seconds"] - self.spent[provider] < limit["timeout_seconds"]:
            return "run_time_budget"
        return None


class ModelRefusalError(ValueError):
    """The provider declined the request (``stop_reason: refusal``)."""


def failure_reason(exc):
    """Bounded label for a failed call: timeout, http_error, refusal or parse_error."""
    if isinstance(exc, ModelRefusalError):
        return "refusal"
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return "timeout"
    if isinstance(exc, httpx.HTTPError):
        return "http_error"
    return "parse_error"


def _record_failure(decision, stats, provider, exc):
    """Keep ``ai_review[provider] == "failed"`` and say why in ``failure_reasons``."""
    reason = failure_reason(exc)
    decision.setdefault("failure_reasons", {})[provider] = reason
    _bump(stats, provider + "_failed")
    _count(stats, provider + "_fail_reasons", reason)


def _count(stats, group, reason):
    if stats is not None:
        bucket = stats[group]
        reason = re.sub(r"[^a-z0-9_:]", "_", str(reason).lower())[:64]
        bucket[reason] = bucket.get(reason, 0) + 1


def _bump(stats, key):
    if stats is not None:
        stats[key] += 1


async def post_json(client, url, *, deadline=25, **kwargs):
    async with asyncio.timeout(deadline):
        async with client.stream("POST", url, **kwargs) as response:
            response.raise_for_status()
            body = bytearray()
            async for part in response.aiter_bytes():
                body.extend(part)
                if len(body) > 64 * 1024:
                    raise ValueError("model_response_too_large")
    return json.loads(body)


async def metered_json(client, url, *, budget, provider, stats=None, run=None, **kwargs):
    """Admit through the ledger, then POST with the provider's full timeout as a hard deadline.

    With ``run`` the call is also gated on the per-run allowance. That check comes after the
    ledger lookup so cached replays stay free, and a denied call releases its reservation:
    nothing was sent, so it must not count against the daily cap or poison the cache key.
    """
    timeout = (run or RunLimits(budget.policy if budget else None)).timeout(provider)
    if budget is None:
        raise BudgetDeniedError("budget_not_configured")
    try:
        ticket = budget.admit(provider, kwargs["json"]["model"], kwargs["json"], url)
    except BudgetDeniedError as exc:
        if provider != "jev" or exc.code != "provider_funds_unverified":
            raise
        from hardshell.analysis.funding import check_funding

        proof = await check_funding(
            budget,
            api_key=kwargs.get("headers", {}).get("Authorization", "").removeprefix("Bearer "),
            cookie=os.environ.get("HARDSHELL_TYPESAFE_BILLING_COOKIE"),
            client=client,
            for_request=True,
        )
        if proof["status"] != "ready":
            raise BudgetDeniedError(proof["reason"])
        ticket = budget.admit(provider, kwargs["json"]["model"], kwargs["json"], url)
    if "cached" in ticket:
        _bump(stats, provider + "_cache_hits")
        return ticket["cached"]
    if run is not None:
        denied = run.gate(provider)
        if denied:
            budget.release(ticket)
            raise BudgetDeniedError(denied)
        run.calls[provider] += 1
    _bump(stats, {"jev": "jev_calls", "llm": "llm_runs", "haiku": "haiku_calls"}[provider])
    started = run.monotonic() if run is not None else 0.0
    try:
        body = await post_json(client, url, deadline=timeout, timeout=timeout, **kwargs)
    except Exception:
        budget.finish(ticket)
        raise
    finally:
        if run is not None:
            run.spent[provider] += run.monotonic() - started
    budget.finish(ticket, body)
    return body


def _apply_jev_answer(decision, stats, body):
    """Record Jev's validated answer (fresh or replayed), or "failed" when it is malformed."""
    try:
        answer = body["answers"]["relevance"]
        choice, confidence = answer["choice"], answer["confidence"]
        probs = answer["probabilities"]
        if (
            answer["type"] != "choice"
            or choice not in ("review", "unrelated", "uncertain")
            or type(confidence) not in (int, float)
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
            or set(probs) != {"review", "unrelated", "uncertain"}
            or any(
                type(p) not in (int, float) or not math.isfinite(p) or not 0 <= p <= 1
                for p in probs.values()
            )
            or abs(sum(probs.values()) - 1) > 0.02
        ):
            raise ValueError("invalid_model_answer")
        decision["jev"] = {
            "choice": choice,
            "confidence": confidence,
            "model": body.get("model"),
            "usage": body.get("usage", {}),
        }
    except (KeyError, TypeError, ValueError) as exc:
        decision["jev"] = "failed"
        _record_failure(decision, stats, "jev", exc)


async def review(
    case,
    *,
    jev_key=None,
    jev_model="jev-1.13.0",
    llm_url=None,
    llm_model=None,
    client=None,
    budget=None,
    stats=None,
    unavailable=(),
    run=None,
    haiku_key=None,
    llm_faulty=False,
):
    """Ask the models about one case the table could not decide.

    ``unavailable`` lists providers whose readiness check failed. ``haiku_key`` enables the
    fallback (the policy must enable ``haiku`` too). ``llm_faulty`` means the local model
    failed its check although its cached answers may still be replayed.

    An unavailable provider is not called; the case records ``skipped`` for it so the
    remaining provider can still produce advice (see ``triage_batch``). An unavailable Jev
    still replays its stored answer for a case it already judged.
    """
    if client is None:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as owned:
            return await review(
                case,
                jev_key=jev_key,
                jev_model=jev_model,
                llm_url=llm_url,
                llm_model=llm_model,
                client=owned,
                budget=budget,
                stats=stats,
                unavailable=unavailable,
                run=run,
                haiku_key=haiku_key,
                llm_faulty=llm_faulty,
            )
    state = model_state(case)
    decision = {
        "status": "needs_review",
        "jev": "not_configured",
        "llm": "not_configured",
        "executable": False,
        "requires_approval": True,
    }
    label = "PHP" if state["product"] == "php" else state["product"]
    jev_down = "jev" in unavailable
    if jev_down or jev_key:
        url = "https://api.typesafe.ai/v1/systemone"
        request = {
            "model": jev_model,
            "state": state,
            "questions": {
                "relevance": {
                    "type": "choice",
                    "instructions": f"Does this {label} advisory require runtime review? "
                    "Version evidence does not establish vendor patch status.",
                    "criteria": {
                        "review": f"An older or uncertain {label} runtime needs review",
                        "unrelated": "Evidence explicitly excludes this product",
                        "uncertain": "Evidence is incomplete or ambiguous",
                    },
                }
            },
        }
        try:
            if jev_down:
                # Jev's answer is part of the LLM request, so an already judged case keeps
                # it: dropping it would change the LLM cache key and re-run the LLM.
                body = budget.replay("jev", jev_model, request, url) if budget else None
                if body is not None:
                    _bump(stats, "jev_cache_hits")
            else:
                body = await metered_json(
                    client,
                    url,
                    budget=budget,
                    provider="jev",
                    stats=stats,
                    run=run,
                    headers={"Authorization": "Bearer " + jev_key},
                    json=request,
                )
        except BudgetDeniedError as exc:
            decision["jev"] = {"status": "deferred", "reason": exc.code}
            _count(stats, "deferrals", "jev:" + exc.code)
        except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError) as exc:
            decision["jev"] = "failed"
            _record_failure(decision, stats, "jev", exc)
        else:
            if jev_down and body is None:
                decision["jev"] = {"status": "skipped", "reason": "jev_unavailable"}
                _count(stats, "jev_skips", "jev_unavailable")
            else:
                _apply_jev_answer(decision, stats, body)
    else:
        _count(stats, "jev_skips", "not_configured")
    # Jev, when enabled, is a cheap relevance filter: the slow local LLM runs only when Jev
    # says review/uncertain. When Jev is not configured, failed, deferred or out of budget its
    # answer is unknown, so the LLM may still run (fail open to advice, never to silence).
    # Neither answer may discard, downgrade or execute a deterministic case: all are advice.
    jev = decision["jev"]
    if isinstance(jev, dict) and jev.get("choice") == "unrelated":
        decision["llm"] = {"status": "skipped", "reason": "jev_not_relevant"}
        _count(stats, "llm_skips", "jev_not_relevant")
        return decision
    if "llm" in unavailable:
        decision["llm"] = {"status": "skipped", "reason": "llm_unavailable"}
        _count(stats, "llm_skips", "llm_unavailable")
    elif not (llm_url and llm_model):
        _count(stats, "llm_skips", "not_configured")
    else:
        await _ask_local(
            decision,
            state,
            llm_url=llm_url,
            llm_model=llm_model,
            client=client,
            budget=budget,
            stats=stats,
            run=run,
        )
    if (
        haiku_key
        and "haiku" not in unavailable
        and budget is not None
        and policy_enabled(budget.policy, "haiku")
        and _local_gave_no_answer(decision, llm_faulty)
    ):
        await _ask_haiku(
            decision, state, key=haiku_key, client=client, budget=budget, stats=stats, run=run
        )
    if any(
        isinstance(decision.get(p), dict) and decision[p].get("status") == "advice_ready"
        for p in ("llm", "haiku")
    ):
        decision["pipeline_status"] = "advice_ready"
    return decision


def _local_gave_no_answer(decision, llm_faulty):
    """The local LLM is unavailable or timed out for this evidence (not: answered badly).

    ``previous_attempt_requires_review`` is the same request after an attempt that never
    returned an answer: the ledger does not retry it, so the fallback's cached answer has to
    be reachable on later runs too.
    """
    llm = decision["llm"]
    if llm == "not_configured":
        return True
    if llm == "failed":
        return decision.get("failure_reasons", {}).get("llm") in ("timeout", "http_error")
    if llm.get("status") == "skipped":
        return llm.get("reason") == "llm_unavailable"
    if llm.get("status") == "deferred":
        return llm_faulty or llm.get("reason") == "previous_attempt_requires_review"
    return False


SYSTEM_PROMPT = (
    "Review security evidence. Return JSON with advisory_id and steps (array). "
    "Allowed steps: " + ", ".join(sorted(STEPS)) + ". "
    "No execution. No claim of safety. "
    "Account for vendor backports and web exposure; an absent field means unknown."
)


def _plan_schema(advisory_id, *, summary):
    """Response schema. The local model also writes a summary (checked, then discarded)."""
    properties = {
        "advisory_id": {"type": "string", "const": advisory_id},
        "steps": {"type": "array", "items": {"type": "string", "enum": sorted(STEPS)}},
    }
    if summary:
        properties["steps"].update(minItems=1, maxItems=5)
        properties["summary"] = {"type": "string", "maxLength": 2000}
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _checked_steps(content, advisory_id, keys):
    if len(content) > 8000:
        raise ValueError("model_output_too_large")
    plan = json.loads(content)
    if (
        set(plan) != keys
        or plan["advisory_id"] != advisory_id
        or not isinstance(plan["steps"], list)
        or not 1 <= len(plan["steps"]) <= 5
        or any(not isinstance(s, str) or s not in STEPS for s in plan["steps"])
        or ("summary" in keys and not isinstance(plan["summary"], str))
        or len(plan.get("summary", "")) > 2000
    ):
        raise ValueError("invalid_plan")
    return plan["steps"]


MODEL_ERRORS = (
    httpx.HTTPError,
    TimeoutError,
    KeyError,
    IndexError,
    TypeError,
    ValueError,
    AttributeError,
)


async def _ask_local(decision, state, *, llm_url, llm_model, client, budget, stats, run):
    parsed = urlparse(llm_url)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in ("localhost", "127.0.0.1", "::1")
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("local_llm_endpoint_required")
    try:
        reasoning = (
            budget.policy.get("providers", {}).get("llm", {}).get("reasoning_effort")
            if budget is not None
            else None
        )
        body = await metered_json(
            client,
            llm_url.rstrip("/") + "/chat/completions",
            budget=budget,
            provider="llm",
            stats=stats,
            run=run,
            json={
                "model": llm_model,
                "max_tokens": 256,
                "temperature": 0,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "security_plan",
                        "strict": True,
                        "schema": _plan_schema(state["advisory_id"], summary=True),
                    },
                },
                **({"reasoning_effort": reasoning} if reasoning else {}),
                "messages": [
                    {
                        "role": "system",
                        "content": SYSTEM_PROMPT + " Also return summary: one short sentence.",
                    },
                    # Evidence only: no other provider's state, so the cache key changes only
                    # when the evidence does.
                    {
                        "role": "user",
                        "content": json.dumps({"evidence": state}, sort_keys=True),
                    },
                ],
            },
        )
        steps = _checked_steps(
            body["choices"][0]["message"]["content"],
            state["advisory_id"],
            {"advisory_id", "steps", "summary"},
        )
        # Free model prose is not a trusted instruction or approval artifact.
        decision["llm"] = {
            "status": "advice_ready",
            "steps": steps,
            "model": body.get("model"),
            "usage": body.get("usage", {}),
        }
    except BudgetDeniedError as exc:
        decision["llm"] = {"status": "deferred", "reason": exc.code}
        _count(stats, "deferrals", "llm:" + exc.code)
    except MODEL_ERRORS as exc:
        decision["llm"] = "failed"
        _record_failure(decision, stats, "llm", exc)


async def _ask_haiku(decision, state, *, key, client, budget, stats, run):
    """Claude Messages API over the same metered client; only ``model_state`` leaves the host."""
    try:
        body = await metered_json(
            client,
            HAIKU_URL,
            budget=budget,
            provider="haiku",
            stats=stats,
            run=run,
            headers={"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION},
            json={
                "model": HAIKU_MODEL,
                # Covers the (adaptive) thinking as well as the short JSON answer.
                "max_tokens": HAIKU_MAX_TOKENS,
                "output_config": {
                    "effort": "low",
                    "format": {
                        "type": "json_schema",
                        "schema": _plan_schema(state["advisory_id"], summary=False),
                    },
                },
                "system": SYSTEM_PROMPT,
                "messages": [
                    {"role": "user", "content": json.dumps({"evidence": state}, sort_keys=True)}
                ],
            },
        )
        if body["stop_reason"] == "refusal":
            raise ModelRefusalError("model_refused")
        if body["stop_reason"] != "end_turn":
            raise ValueError("incomplete_answer")
        # A response may start with thinking blocks: read text blocks by type.
        content = "".join(b["text"] for b in body["content"] if b.get("type") == "text")
        decision["haiku"] = {
            "status": "advice_ready",
            "steps": _checked_steps(content, state["advisory_id"], {"advisory_id", "steps"}),
            "model": body.get("model"),
            "usage": body.get("usage", {}),
        }
    except BudgetDeniedError as exc:
        decision["haiku"] = {"status": "deferred", "reason": exc.code}
        _count(stats, "deferrals", "haiku:" + exc.code)
    except MODEL_ERRORS as exc:
        decision["haiku"] = "failed"
        _record_failure(decision, stats, "haiku", exc)


REVIEWABLE_STATUSES = ("potentially_affected", "needs_evidence")
_SEVERITY_RANK = {
    "critical": 0,
    "major": 1,
    "high": 1,
    "medium": 2,
    "moderate": 2,
    "unknown": 2,
    "low": 3,
}


def priority_key(case):
    """Backlog order: publicly exposed first, then severity, then priority, then stable id."""
    return (
        0 if case.get("exposure") == "public" else 1,
        _SEVERITY_RANK.get(str(case.get("severity", "")).lower(), 4),
        str(case.get("priority", "P9")),
        str(case.get("case_id", "")),
    )


async def triage_batch(
    cases,
    *,
    readiness,
    feed_gaps=(),
    budget=None,
    jev_key=None,
    jev_model="jev-1.13.0",
    llm_url=None,
    llm_model=None,
    haiku_key=None,
    client=None,
    monotonic=time.monotonic,
    watch_started=None,
):
    """Attach advice-only ``ai_review`` to cases, highest priority first.

    Only ``case["ai_review"]`` is written; status, priority, severity and membership of
    ``cases`` are never changed, so neither the table nor a model can remove or downgrade a
    case. The table (``rules.decide``) runs first and needs no provider: a case it decides is
    done, with its steps in ``ai_review.rules``. Only ``uncertain`` cases reach a model. A
    backlog of those larger than the daily caps is spread over days: cases past the cap are
    deferred (reason ``daily_budget_exhausted``) and reported, while cases already answered
    cost nothing again because the ledger replays the cached response (same evidence and
    cache_revision).

    Jev and Haiku take part only when the policy enables them. Readiness is per provider:
    with one unavailable the others still run; ``ai_pipeline_unavailable`` is only for an
    uncertain case in a run where no provider is ready.

    The allowance is per provider: a call starts only if its full timeout fits in that
    provider's remaining run budget, and a provider gets ``max_calls_per_run`` (LLM and Haiku
    default 1) uncached calls per run. A call also needs its full timeout plus a margin to fit
    before ``watch_deadline_seconds`` (from process start, ``watch_started``). Cases it cannot
    reach are deferred (``run_time_budget`` / ``run_call_limit`` / ``watch_deadline``) and
    picked up by later runs, highest priority first.
    """
    stats, deferred = new_stats(), []
    policy = budget.policy if budget is not None else None
    run = RunLimits(policy, monotonic, watch_started)
    if not policy_enabled(policy, "jev"):
        jev_key = None
    if not policy_enabled(policy, "haiku"):
        haiku_key = None

    def defer(case, reason, verdict=None):
        case["ai_review"] = {"status": "deferred", "reason": reason, "executable": False}
        if verdict is not None:
            case["ai_review"]["rules"] = verdict
        _count(stats, "deferrals", reason)
        deferred.append({"case_id": case.get("case_id"), "reason": reason})

    # Readiness is judged per provider. A spent daily/monthly cap does not block replaying
    # cached answers; any other failure (or a missing check) makes that provider unavailable.
    # The caller still exits 3 while any provider is unavailable.
    providers = ["llm"]
    if policy_enabled(policy, "jev"):
        providers.append("jev")
    if haiku_key:
        providers.append("haiku")
    down = tuple(
        p
        for p in providers
        if not (
            isinstance(readiness.get(p), dict)
            and (
                readiness[p].get("status") == "ready"
                or str(readiness[p].get("reason", "")).endswith("_budget_exhausted")
                or readiness[p].get("budget_reason")
            )
        )
    )
    none_ready = len(down) == len(providers)
    llm_state = readiness.get("llm")
    llm_faulty = isinstance(llm_state, dict) and bool(llm_state.get("budget_reason"))
    for case in sorted(cases, key=priority_key):
        if (
            feed_gaps
            or case.get("status") not in REVIEWABLE_STATUSES
            or case.get("product") not in PRODUCTS
        ):
            defer(case, "evidence_incomplete")
            continue
        verdict = rules.decide(case)
        _bump(stats, "rules_" + verdict["choice"])
        if verdict["choice"] == rules.REVIEW:
            case["ai_review"] = {
                "status": "needs_review",
                "rules": verdict,
                "llm": {"status": "skipped", "reason": "decided_by_rules"},
                "executable": False,
                "requires_approval": True,
                "pipeline_status": "advice_ready",
            }
            _count(stats, "llm_skips", "decided_by_rules")
            continue
        if none_ready:
            defer(case, "ai_pipeline_unavailable", verdict)
            continue
        try:
            case["ai_review"] = await review(
                case,
                jev_key=jev_key,
                jev_model=jev_model,
                budget=budget,
                llm_url=llm_url,
                llm_model=llm_model,
                client=client,
                stats=stats,
                unavailable=down,
                run=run,
                haiku_key=haiku_key,
                llm_faulty=llm_faulty,
            )
        except ValueError:
            case["ai_review"] = {
                "status": "needs_review",
                "rules": verdict,
                "error": "invalid_ai_config_or_state",
                "executable": False,
            }
            _count(stats, "deferrals", "untrusted_state")
            deferred.append({"case_id": case.get("case_id"), "reason": "untrusted_state"})
            continue
        review_state = case["ai_review"]
        review_state["rules"] = verdict
        for provider in TRIAGE_PROVIDERS:
            answer = review_state.get(provider)
            if isinstance(answer, dict) and answer.get("status") == "deferred":
                deferred.append({"case_id": case.get("case_id"), "reason": answer["reason"]})
    return {"stats": stats, "deferred": deferred}
