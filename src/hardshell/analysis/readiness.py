"""Budget capacity and bounded, non-inference local model availability checks."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import urlparse

import httpx


async def local_readiness(budget, url, model, *, client=None):
    """LLM budget capacity plus model availability; a model fault wins over a spent cap.

    The model is checked even when a daily/monthly cap is spent, so a broken model is not
    reported as ordinary budget use. ``budget_reason`` then keeps the cap, which is what lets
    cached answers still be replayed (see ``triage_batch``).
    """
    limits = budget.readiness("llm")
    exhausted = str(limits.get("reason", "")).endswith("_budget_exhausted")
    if limits["status"] != "ready" and not exhausted:
        return limits
    configured = budget.policy["providers"]["llm"]["model"]
    fault = await _model_fault(url, model, configured, client)
    if fault:
        down = {"status": "unavailable", "reason": fault}
        if exhausted:
            down["budget_reason"] = limits["reason"]
        return down
    if not exhausted:
        limits["verification"] = "model_available_not_inference_proof"
    return limits


async def _model_fault(url, model, configured, client):
    """Reason the local model cannot serve ``model``, or None."""
    parsed = urlparse(url or "")
    if (
        parsed.scheme != "http"
        or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path.rstrip("/") != "/v1"
        or model != configured
    ):
        return "invalid_local_model_config"
    if client is None:
        async with httpx.AsyncClient() as owned:
            return await _model_fault(url, model, configured, owned)
    try:
        async with asyncio.timeout(5):
            async with client.stream(
                "GET", url.rstrip("/") + "/models", timeout=3, follow_redirects=False
            ) as response:
                response.raise_for_status()
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > 65536:
                        raise ValueError("response_limit")
        if model not in {entry["id"] for entry in json.loads(raw)["data"]}:
            raise ValueError("model_missing")
        return None
    except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError):
        return "local_model_unavailable"
