"""Grype must fail loudly: errors and DB-less "clean" reports are not ok/0 findings."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
import typer

from hardshell.cli import _run_scan
from hardshell.config import ScanConfig
from hardshell.scanners.grype import GrypeScanner, db_status

TOKEN = "ghp_" + "A" * 36


def report(matches=(), *, built=None, valid=True, legacy=False, descriptor=True):
    data = {"matches": list(matches), "source": {"type": "directory", "target": "/"}}
    if not descriptor:
        return json.dumps(data)
    status = {"schemaVersion": "v6.0.2", "valid": valid, "path": "/root/.cache/grype/db/6"}
    if built is not None:
        status["built"] = built
    db = (
        {"built": built, "schemaVersion": 5, "error": None if valid else "boom"}
        if legacy
        else {"status": status}
    )
    data["descriptor"] = {"name": "grype", "version": "0.109.0", "db": db}
    return json.dumps(data)


def fresh_stamp(hours=2):
    return (datetime.now(UTC) - timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


MATCH = {
    "vulnerability": {"id": "CVE-2026-0001", "severity": "High", "fix": {"versions": ["2.0"]}},
    "artifact": {"name": "libfoo", "version": "1.0", "locations": [{"path": "/usr/lib/libfoo"}]},
}


async def run(stdout: str | bytes, stderr: bytes = b"", returncode: int = 0, **cfg):
    proc = AsyncMock(returncode=returncode)
    out = stdout.encode() if isinstance(stdout, str) else stdout
    proc.communicate.return_value = (out, stderr)
    scanner = GrypeScanner()
    with patch("asyncio.create_subprocess_exec", return_value=proc):
        try:
            return scanner, await scanner.scan(ScanConfig(**cfg)), None
        except RuntimeError as exc:
            return scanner, None, exc


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode", [1, 2, 127, -9])
async def test_nonzero_exit_is_failure_with_redacted_evidence(returncode):
    # Exit 1 used to be treated as "vulns found"; without --fail-on it is an error
    # (e.g. DB download failure) and must not become an ok scan with 0 findings.
    stderr = f"failed to load vulnerability db: GITHUB_TOKEN={TOKEN}".encode()
    scanner, findings, exc = await run(b"", stderr, returncode)
    assert findings is None and str(exc) == "scanner_nonzero"
    assert scanner.evidence["failure"] == "scanner_nonzero"
    assert scanner.evidence["returncode"] == returncode
    assert "failed to load vulnerability db" in scanner.evidence["stderr_tail"]
    assert TOKEN not in json.dumps(scanner.evidence)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw", ["", "not json", "[]", "{}", '{"matches": null}', '{"matches": [1]}']
)
async def test_unparseable_output_is_failure(raw):
    scanner, findings, exc = await run(raw)
    assert findings is None and str(exc) == "scanner_invalid_report"
    assert scanner.evidence["failure"] == "scanner_invalid_report"
    assert scanner.evidence["stdout_bytes"] == len(raw)


@pytest.mark.asyncio
async def test_zero_matches_without_db_descriptor_is_failure():
    scanner, findings, exc = await run(report(descriptor=False))
    assert str(exc) == "scanner_db_unavailable"
    assert scanner.evidence["db"] == {"present": False}


@pytest.mark.asyncio
async def test_zero_matches_with_invalid_db_is_failure():
    scanner, _findings, exc = await run(report(built=fresh_stamp(), valid=False))
    assert str(exc) == "scanner_db_unavailable"
    assert scanner.evidence["db"]["valid"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("built", [None, "garbage", "2026-01-01T00:00:00Z"])
async def test_zero_matches_with_stale_or_undated_db_is_failure(built):
    scanner, _findings, exc = await run(report(built=built))
    assert str(exc) == "scanner_db_stale"
    assert scanner.evidence["failure"] == "scanner_db_stale"


@pytest.mark.asyncio
async def test_db_max_age_is_configurable():
    _s, _f, exc = await run(report(built=fresh_stamp(hours=30)), grype_db_max_age_hours=24)
    assert str(exc) == "scanner_db_stale"
    _s, findings, exc = await run(report(built=fresh_stamp(hours=30)), grype_db_max_age_hours=48)
    assert exc is None and findings == []


@pytest.mark.asyncio
async def test_zero_matches_with_fresh_db_is_clean_and_records_db():
    scanner, findings, exc = await run(report(built=fresh_stamp()))
    assert exc is None and findings == []
    assert scanner.evidence["matches"] == 0
    assert scanner.evidence["db"]["valid"] is True
    assert scanner.evidence["db"]["schema_version"] == "v6.0.2"


@pytest.mark.asyncio
async def test_legacy_flat_db_descriptor_is_understood():
    _s, findings, exc = await run(report(built=fresh_stamp(), legacy=True))
    assert exc is None and findings == []
    _s, _f, exc = await run(report(built=fresh_stamp(), legacy=True, valid=False))
    assert str(exc) == "scanner_db_unavailable"


@pytest.mark.asyncio
async def test_matches_are_findings_even_with_old_db():
    scanner, findings, exc = await run(report([MATCH], built="2026-01-01T00:00:00Z"))
    assert exc is None
    assert [f.id for f in findings] == ["CVE-2026-0001"]
    assert findings[0].location == "/usr/lib/libfoo"
    assert findings[0].fixed_version == "2.0"
    assert scanner.evidence["matches"] == 1


def test_db_status_shapes():
    assert db_status({}) == {"present": False}
    assert db_status({"descriptor": {"db": None}}) == {"present": False}
    status = db_status(json.loads(report(built="2026-11-28T00:00:00Z")))
    assert status["built"] == "2026-11-28T00:00:00+00:00"


@pytest.mark.asyncio
async def test_grype_failure_lands_in_scanner_evidence_not_ok(tmp_path):
    proc = AsyncMock(returncode=1)
    proc.communicate.return_value = (b"", b"database does not exist")
    output = tmp_path / "weekly.json"
    with (
        patch("hardshell.scanners.list_available_scanners", return_value=["grype"]),
        patch("asyncio.create_subprocess_exec", return_value=proc),
    ):
        with pytest.raises(typer.Exit) as exit_info:
            await _run_scan(ScanConfig(scanners=["grype"], format="json", output=str(output)))
    assert exit_info.value.exit_code == 2
    saved = json.loads(output.read_text())
    assert saved["status"] == "partial"
    assert saved["scanner_status"]["grype"] == "failed"
    assert saved["scanner_evidence"]["grype"]["failure"] == "scanner_nonzero"
    assert "database does not exist" in saved["scanner_evidence"]["grype"]["stderr_tail"]
