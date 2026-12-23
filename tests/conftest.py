"""Shared fixtures: no test may reach the network."""

from datetime import UTC, date, datetime

import pytest

from hardshell import early_warning
from hardshell.scanners import os_support


@pytest.fixture(autouse=True)
def offline_kev_catalog(monkeypatch):
    """`hardshell watch` fetches the CISA KEV catalog; give it an empty, fresh one."""
    from hardshell.intel import kev

    async def empty_catalog(*_args, **_kwargs):
        return {"observed_at": datetime.now(UTC).isoformat(), "cves": {}}

    monkeypatch.setattr(kev, "fetch_kev_catalog", empty_catalog)


@pytest.fixture(autouse=True)
def host_without_web_server(monkeypatch, tmp_path_factory):
    """`hardshell watch` reads the process list; give it a small one, not the test machine's."""
    proc = tmp_path_factory.mktemp("proc")
    (proc / "1").mkdir()
    (proc / "1" / "comm").write_text("systemd\n")
    (proc / "1" / "cgroup").write_text("0::/init.scope\n")
    monkeypatch.setattr(early_warning, "HOST_PROC", proc)
    monkeypatch.setattr(early_warning, "CONTAINER_MARKERS", ())
    return proc


@pytest.fixture(autouse=True)
def day_of_the_support_dates(monkeypatch):
    """The end-of-support table is compared with a fixed day, so these tests do not expire."""
    monkeypatch.setattr(os_support, "_today", lambda: date(2026, 12, 23))
