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
    setting = _finding("SSH-ROOT")
    setting.scanner = "system"
    assert await kev.enrich_kev([setting]) is True


@pytest.mark.parametrize(
    "scanner, name, matched",
    [
        ("trivy", "GHSA-aaaa-bbbb-cccc", False),
        ("grype", "GHSA-aaaa-bbbb-cccc", False),
        ("trivy-image", "DLA-1234-1", False),
        ("nuclei", "NUCLEI-CVE-2021-44228", False),
        ("nuclei", "NUCLEI-tech-detect", True),
        ("trivy", "TEMP-0841856-B18BAF", True),  # Debian: no CVE id was assigned
    ],
)
@pytest.mark.parametrize("with_cve", [True, False])
async def test_a_vulnerability_without_a_cve_id_was_not_matched(
    answer, scanner, name, matched, with_cve
):
    answer(httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-1111"}]}))
    other = _finding(name)
    other.scanner = scanner
    known = [_finding("CVE-2026-1111")] if with_cve else []
    assert await kev.enrich_kev([*known, other]) is matched
    assert all(f.in_cisa_kev for f in known)  # what can be matched still is


# ── Ids that are not a CVE: the CVE ids that grype relates to them ───────────


def _related(cves, scanner="grype", name="GHSA-aaaa-bbbb-cccc"):
    found = _finding(name)
    found.scanner = scanner
    found.metadata["related_cves"] = cves
    return found


LISTED = {"vulnerabilities": [{"cveID": "CVE-2026-1111"}]}


@pytest.mark.parametrize(
    ("cves", "listed"),
    [
        (["CVE-2026-1111"], True),
        (["CVE-2026-2222", "CVE-2026-1111"], True),
        (["CVE-2026-2222"], False),
    ],
)
async def test_a_related_cve_is_matched(answer, cves, listed):
    answer(httpx.Response(200, json=LISTED))
    finding = _related(cves)
    assert await kev.enrich_kev([finding]) is True
    assert (finding.in_cisa_kev, finding.has_public_exploit) == (listed, listed)


async def test_a_related_cve_without_a_catalog_is_not_matched(answer):
    answer(httpx.Response(503))
    assert await kev.enrich_kev([_related(["CVE-2026-1111"])]) is False


@pytest.mark.parametrize(
    "finding",
    [
        _related([]),
        _related(None),
        _related("CVE-2026-1111"),
        _related([None]),
        _related(["CVE-2026-1111", "GHSA-aaaa-bbbb-cccc"]),
        _related(["CVE-2026-1"]),
        _related(["CVE-2026-1111"], scanner="trivy"),
    ],
    ids=["none", "missing", "text", "no text", "mixed", "malformed", "not from grype"],
)
async def test_without_a_related_cve_it_was_not_matched(answer, finding):
    answer(httpx.Response(200, json=LISTED))
    other = _finding("CVE-2026-1111")
    assert await kev.enrich_kev([finding, other]) is False
    assert (finding.in_cisa_kev, other.in_cisa_kev) == (False, True)
