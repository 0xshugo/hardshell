"""Shared fixtures: no test may reach the network."""

from datetime import UTC, datetime

import pytest


@pytest.fixture(autouse=True)
def offline_kev_catalog(monkeypatch):
    """`hardshell watch` fetches the CISA KEV catalog; give it an empty, fresh one."""
    from hardshell.intel import kev

    async def empty_catalog(*_args, **_kwargs):
        return {"observed_at": datetime.now(UTC).isoformat(), "cves": {}}

    monkeypatch.setattr(kev, "fetch_kev_catalog", empty_catalog)
