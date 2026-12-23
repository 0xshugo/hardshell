"""``enrich_kev`` says whether the matching was really done."""

from __future__ import annotations

import httpx
import pytest

from hardshell.intel import kev
from hardshell.models import Finding, Severity


def _finding(name: str) -> Finding:
    return Finding(id=name, scanner="trivy", severity=Severity.HIGH, title="t", affected="a")


@pytest.fixture
def answer(monkeypatch):
    """Serve one fixed answer in place of the catalog download."""
    real = httpx.AsyncClient

    def use(response):
        def handler(_request):
            if isinstance(response, Exception):
                raise response
            return response

        transport = httpx.MockTransport(handler)
        monkeypatch.setattr(kev.httpx, "AsyncClient", lambda **_kw: real(transport=transport))

    return use


async def test_matching_marks_only_the_listed_cve(answer):
    answer(httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-1111"}]}))
    listed, other = _finding("CVE-2026-1111"), _finding("CVE-2026-2222")
    assert await kev.enrich_kev([listed, other]) is True
    assert (listed.in_cisa_kev, listed.has_public_exploit) == (True, True)
    assert not other.in_cisa_kev


@pytest.mark.parametrize(
    "response",
    [
        httpx.ConnectError("down"),
        httpx.Response(503),
        httpx.Response(200, content=b"<html>"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={}),
        httpx.Response(200, json={"vulnerabilities": []}),
    ],
)
async def test_no_valid_catalog_is_not_a_match_with_nothing(answer, response):
    answer(response)
    finding = _finding("CVE-2026-1111")
    assert await kev.enrich_kev([finding]) is False
    assert not finding.in_cisa_kev


async def test_nothing_to_match_needs_no_download(answer):
    answer(httpx.ConnectError("must not be used"))
    assert await kev.enrich_kev([]) is True
    assert await kev.enrich_kev([_finding("SSH-ROOT")]) is True
