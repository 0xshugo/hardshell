"""Typed Coolify executor-side handler. Keep the write token in this process only."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

import httpx

from hardshell.executor.contract import AuthorizedPlan
from hardshell.executor.replay import LeaseGrant
from hardshell.executor.verify import ExecutorDenied

# Header that carries the #26 fencing token on every write. Coolify has no
# compare-and-swap, so it ignores the header; it is there for provider-side logs and
# for any future provider that can enforce it. The executor enforces the token at
# commit (compare-and-set in the ledger) and by post-effect readback.
FENCE_HEADER = "X-Hardshell-Fencing-Token"

# Post-state the executor must read back before it releases the resource lease,
# unless the signed plan carries its own expected_post_state.
DEFAULT_EXPECTED_POST_STATES: dict[str, dict[str, str]] = {
    "coolify.deploy": {"deployment_status": "finished", "status_phase": "running"},
    "coolify.restart": {"status_phase": "running"},
}
_DEPLOYMENT_TERMINAL = {"finished", "failed", "cancelled", "canceled", "error"}
_UUID_SHAPE = re.compile(r"[a-zA-Z0-9_-]{6,80}")


class CoolifyWriteHandler:
    """Finite operation set, not a generic HTTP proxy or shell facility.

    This handler must only be installed in BoundedExecutor after verification.
    A team-scoped API token is injected into the isolated executor process.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        client: httpx.AsyncClient | None = None,
        allow_private_http: bool = False,
    ) -> None:
        base_url = base_url.rstrip("/")
        parsed = urlsplit(base_url)
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Coolify URL cannot carry credentials, query or fragment")
        if parsed.scheme == "http":
            try:
                host_address = ip_address(parsed.hostname or "")
            except ValueError as exc:
                raise ValueError("HTTP requires a literal loopback or Tailscale IP") from exc
            permitted = host_address.is_loopback or host_address in ip_network("100.64.0.0/10")
            if not allow_private_http or not permitted:
                raise ValueError("HTTP allowed only on explicitly trusted local/Tailscale IPs")
        elif parsed.scheme != "https":
            raise ValueError("Coolify executor requires HTTPS by default")
        if not parsed.netloc or parsed.path != "/api/v1":
            raise ValueError("expected a fixed Coolify /api/v1 URL")
        if not token:
            raise ValueError("empty Coolify token")
        self.base_url = base_url
        self.token = token
        self.client = client

    async def __call__(self, plan: AuthorizedPlan, lease: LeaseGrant | None = None) -> list[str]:
        if plan.adapter_id != "coolify" or plan.resource_kind != "application":
            raise ExecutorDenied("unsupported resource for Coolify reference executor")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{6,80}", plan.resource_id):
            raise ExecutorDenied("invalid Coolify application identifier")
        if plan.operation not in {"coolify.deploy", "coolify.restart"}:
            raise ExecutorDenied("unsupported Coolify write operation")
        if plan.parameters != {"resource_type": "application"}:
            raise ExecutorDenied("unexpected Coolify operation parameters")

        if plan.operation == "coolify.deploy":
            path = "/deploy"
            params = {"uuid": plan.resource_id}
        else:
            path = f"/applications/{plan.resource_id}/restart"
            params = None

        headers = {"Authorization": f"Bearer {self.token}"}
        if lease is not None:
            if lease.plan_id != str(plan.plan_id) or lease.resource_id != plan.resource_id:
                raise ExecutorDenied("lease does not cover this plan")
            headers[FENCE_HEADER] = str(lease.fence)
        if self.client is not None:
            response = await self.client.post(
                self.base_url + path, params=params, headers=headers, timeout=20.0
            )
        else:
            async with httpx.AsyncClient(timeout=20.0) as client:
                response = await client.post(self.base_url + path, params=params, headers=headers)
        response.raise_for_status()
        payload = response.json() if response.content else {}
        if not isinstance(payload, dict):
            return []
        identifiers = []
        if isinstance(payload.get("deployment_uuid"), str):
            identifiers.append(payload["deployment_uuid"])
        if isinstance(payload.get("deployments"), list):
            for item in payload["deployments"]:
                if isinstance(item, dict) and isinstance(item.get("deployment_uuid"), str):
                    identifiers.append(item["deployment_uuid"])
        return identifiers


class CoolifyReadback:
    """Post-effect readback for the lease release (#26). Read token only.

    Waits for the queued deployment (if Coolify returned one) to reach a terminal
    state, then reads the application status. Returns sanitized facts:
    ``status`` (e.g. ``running:healthy``), ``status_phase`` (``running``),
    ``health`` and, when a deployment was queued, ``deployment_status``. The
    executor bounds the whole call with its readback timeout.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        client: httpx.AsyncClient | None = None,
        poll_interval_seconds: float = 5.0,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        if not token:
            raise ValueError("empty Coolify token")
        if poll_interval_seconds <= 0:
            raise ValueError("poll interval must be positive")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.client = client
        self.poll_interval = poll_interval_seconds
        self._sleep = sleep or asyncio.sleep

    async def _get(self, path: str) -> dict:
        headers = {"Authorization": f"Bearer {self.token}"}
        if self.client is not None:
            response = await self.client.get(self.base_url + path, headers=headers, timeout=20.0)
        else:
            async with httpx.AsyncClient(timeout=20.0) as client:
                response = await client.get(self.base_url + path, headers=headers)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Coolify response is not an object")
        return payload

    async def __call__(self, plan: AuthorizedPlan, change_ids: list[str]) -> dict[str, str]:
        if plan.adapter_id != "coolify" or plan.resource_kind != "application":
            raise ExecutorDenied("unsupported resource for Coolify readback")
        if not _UUID_SHAPE.fullmatch(plan.resource_id):
            raise ExecutorDenied("invalid Coolify application identifier")
        facts: dict[str, str] = {}
        deployments = [item for item in change_ids if _UUID_SHAPE.fullmatch(item)]
        if deployments:
            # The last queued deployment decides; poll until terminal.
            while True:
                payload = await self._get(f"/deployments/{deployments[-1]}")
                status = str(payload.get("status", "")).lower()
                if status in _DEPLOYMENT_TERMINAL:
                    facts["deployment_status"] = status
                    break
                await self._sleep(self.poll_interval)
        app = await self._get(f"/applications/{plan.resource_id}")
        status = str(app.get("status", "")).lower()
        phase, _, health = status.partition(":")
        facts.update({"status": status, "status_phase": phase, "health": health})
        return facts
