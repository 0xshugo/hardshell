"""CISA Known Exploited Vulnerabilities (KEV) catalog client."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from hardshell.models import RELATED_CVES, VULNERABILITY_SCANNERS, Finding

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}")
# Debian's placeholder for an issue that has no CVE id. The catalog lists CVE ids only, so such
# an issue cannot be in it. (A GHSA id is different: it often has a CVE id we do not know.)
NO_CVE_ASSIGNED = re.compile(r"TEMP-\d+-[0-9A-F]+")
KEV_REFRESH = timedelta(hours=6)  # a cached catalog younger than this is not fetched again
KEV_MAX_BYTES = 16 * 1024 * 1024


async def enrich_kev(findings: list[Finding]) -> bool:
    """Mark findings that appear in the CISA KEV catalog.

    Returns whether every vulnerability was matched: ``True`` also when there was none,
    ``False`` when no valid catalog could be fetched (the findings are then left as they are)
    or when a vulnerability has no CVE id to match: neither its own id nor one that grype
    relates to it (a GHSA id alone, for example).
    """
    all_matchable = not any(_unmatchable(f) for f in findings)
    candidates = [(f, {f.id} if CVE_ID.fullmatch(f.id) else _related_cves(f)) for f in findings]
    candidates = [(f, cves) for f, cves in candidates if cves]
    if not candidates:
        return all_matchable

    try:
        kev_cves = await _fetch_kev_cves()
    except (httpx.HTTPError, ValueError):
        return False  # Graceful degradation

    for finding, cves in candidates:
        if cves & kev_cves:
            finding.in_cisa_kev = True
            finding.has_public_exploit = True  # KEV implies active exploitation
    return all_matchable


def _related_cves(finding: Finding) -> set[str]:
    """The CVE ids that grype relates to the finding; empty unless every one is a valid id."""
    cves = finding.metadata.get(RELATED_CVES) if finding.scanner == "grype" else None
    if not isinstance(cves, list):
        return set()
    if not all(isinstance(cve, str) and CVE_ID.fullmatch(cve) for cve in cves):
        return set()
    return set(cves)


def _unmatchable(finding: Finding) -> bool:
    if CVE_ID.fullmatch(finding.id) or NO_CVE_ASSIGNED.fullmatch(finding.id):
        return False
    if _related_cves(finding):
        return False
    # Other scanners report settings, not vulnerabilities, unless the id names one
    # (nuclei: ``NUCLEI-CVE-2021-44228``).
    named = finding.id.upper()
    return finding.scanner in VULNERABILITY_SCANNERS or "CVE-" in named or "GHSA-" in named


async def _fetch_kev_cves() -> set[str]:
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        return set(_parse_catalog(resp.json()))


def _parse_catalog(data) -> dict[str, str]:
    """``{CVE id: dateAdded}`` from the catalog JSON; raises ``ValueError`` if malformed."""
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        raise ValueError("invalid_kev_catalog")
    cves = {}
    for row in rows:
        cve = row.get("cveID") if isinstance(row, dict) else None
        if isinstance(cve, str) and CVE_ID.fullmatch(cve):
            added = row.get("dateAdded")
            cves[cve] = added if isinstance(added, str) else ""
    if not cves:
        raise ValueError("invalid_kev_catalog")
    return cves


def _read_cache(path: Path | None) -> dict | None:
    if path is None:
        return None
    try:
        doc = json.loads(path.read_text())
        datetime.fromisoformat(doc["observed_at"])
        cves = doc["cves"]
        if isinstance(cves, dict) and all(isinstance(k, str) for k in cves):
            return {"observed_at": doc["observed_at"], "cves": cves}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _write_cache(path: Path | None, doc: dict) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(doc, sort_keys=True))
        temp.chmod(0o600)
        temp.replace(path)
    except OSError:
        pass  # the cache only saves a download; a failed write must not fail the run


async def fetch_kev_catalog(client=None, *, cache_path: Path | None = None, now=None) -> dict:
    """KEV catalog for early-warning: ``{"observed_at", "cves": {CVE: dateAdded}}``.

    ``observed_at`` is when the catalog was last verified (fetched), never the time of the
    call, so the caller's freshness gate sees a stale cache as stale. A cache younger than
    ``KEV_REFRESH`` is used as is; if the fetch fails, an older cache is returned with its
    own ``observed_at``; with neither, ``observed_at`` is ``None`` and ``cves`` is empty.
    """
    now = now or datetime.now(UTC)
    cached = _read_cache(cache_path)
    if cached is not None:
        try:
            age = now - datetime.fromisoformat(cached["observed_at"])
        except ValueError:
            age = None
        if age is not None and timedelta(0) <= age < KEV_REFRESH:
            return cached
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as owned:
                return await fetch_kev_catalog(owned, cache_path=cache_path, now=now)
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        if len(resp.content) > KEV_MAX_BYTES:
            raise ValueError("kev_body_too_large")
        doc = {"observed_at": now.isoformat(), "cves": _parse_catalog(resp.json())}
    except (httpx.HTTPError, ValueError, TypeError, TimeoutError):
        return cached or {"observed_at": None, "cves": {}}
    _write_cache(cache_path, doc)
    return doc
