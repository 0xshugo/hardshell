"""A scanner that did not look, or saw only a part, must not read as "nothing found"."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from hardshell.config import ScanConfig
from hardshell.models import scanner_outcomes
from hardshell.scanners import trivy_image
from hardshell.scanners.grype import GrypeScanner
from hardshell.scanners.nuclei import NucleiScanner
from hardshell.scanners.ssl import SslScanner
from hardshell.scanners.trivy import TrivyScanner


def process(stdout=b"", code=0, stderr=b""):
    proc = AsyncMock(returncode=code)
    proc.communicate.return_value = (stdout, stderr)
    return patch("asyncio.create_subprocess_exec", return_value=proc)


@pytest.mark.parametrize(
    "status, evidence, expected",
    [
        ({"a": "ok"}, None, (set(), {"a"})),
        ({"a": "ok"}, {"a": {}}, (set(), {"a"})),
        ({"a": "ok"}, {"a": {"coverage": "complete"}}, ({"a"}, set())),
        ({"a": "ok"}, {"a": {"coverage": "partial"}}, (set(), {"a"})),
        ({"a": "ok"}, {"a": {"coverage": "none"}}, (set(), set())),
        ({"a": "ok"}, {"a": {"coverage": 1}}, (set(), {"a"})),
        ({"a": "failed"}, {"a": {"coverage": "complete"}}, (set(), {"a"})),
        ({"a": "unavailable", "b": "ok"}, {"a": "x"}, (set(), {"a", "b"})),
        (["a"], None, (set(), set())),
    ],
)
def test_scanner_outcomes(status, evidence, expected):
    assert scanner_outcomes(status, evidence) == expected


@pytest.mark.parametrize("targets", [[], ["not a url"]])
async def test_nuclei_without_a_target_is_a_failure(targets):
    with process() as started, pytest.raises(RuntimeError, match="scanner_no_targets"):
        await NucleiScanner().scan(ScanConfig(nuclei_targets=targets))
    started.assert_not_called()


async def test_nuclei_nonzero_exit_is_a_failure():
    scanner = NucleiScanner()
    with process(code=1, stderr=b"boom"), pytest.raises(RuntimeError, match="scanner_nonzero"):
        await scanner.scan(ScanConfig(nuclei_targets=["https://example.com"]))
    assert scanner.evidence["failure"] == "scanner_nonzero"


@pytest.mark.parametrize(
    "targets, output, coverage",
    [
        (["https://example.com"], b"", "complete"),
        (["https://example.com", "not a url"], b"", "partial"),
        (["https://example.com"], b"{broken\n", "partial"),
    ],
)
async def test_nuclei_coverage(targets, output, coverage):
    scanner = NucleiScanner()
    with process(output):
        assert await scanner.scan(ScanConfig(nuclei_targets=targets)) == []
    assert scanner.evidence["coverage"] == coverage


@pytest.mark.parametrize(
    "metadata, target, gap",
    [
        ({"OS": {"Family": "debian", "Name": "13"}}, "/", None),
        ({"OS": {"Family": "debian", "Name": "9", "EOSL": True}}, "/", "os_out_of_support"),
        ({"OS": {"Family": "debian", "Name": "13", "EOSL": "no"}}, "/", "os_out_of_support"),
        ({"OS": {"Family": "debian", "Name": ""}}, "/", "os_not_detected"),
        ({"OS": "debian"}, "/", "os_not_detected"),
        ({}, "/", "os_not_detected"),
        (None, "/", "os_not_detected"),
        ({"OS": {"Family": "debian"}}, "/srv/app", "target_is_not_the_host"),
    ],
)
async def test_trivy_coverage(metadata, target, gap):
    checked = {"Target": "host", "Class": "os-pkgs", "Packages": [{"Name": "bash"}]}
    report = {"Metadata": metadata, "Results": [checked]}
    scanner = TrivyScanner()
    with process(json.dumps(report).encode()):
        assert await scanner.scan(ScanConfig(trivy_target=target)) == []
    assert scanner.evidence["coverage"] == ("partial" if gap else "complete")
    assert scanner.evidence.get("coverage_gap") == gap


@pytest.mark.parametrize("target, gap", [("/", None), ("/srv/app", "target_is_not_the_host")])
async def test_grype_coverage(target, gap):
    built = datetime.now(UTC).isoformat()
    match = {
        "artifact": {"name": "bash", "version": "5.2", "type": "deb"},
        "vulnerability": {
            "id": "CVE-2026-0001",
            "severity": "Low",
            "namespace": "debian:distro:debian:13",
        },
    }
    report = {
        "matches": [],
        "ignoredMatches": [match],
        "distro": {"name": "debian", "version": "13"},
        "descriptor": {
            "version": "0.106.0",
            "configuration": {"only-fixed": False},
            "db": {"status": {"built": built, "valid": True}},
        },
    }
    scanner = GrypeScanner()
    with process(json.dumps(report).encode()):
        assert await scanner.scan(ScanConfig(trivy_target=target)) == []
    assert scanner.evidence["coverage"] == ("partial" if gap else "complete")
    assert scanner.evidence.get("coverage_gap") == gap


async def test_trivy_image_without_containers_checked_nothing(monkeypatch):
    scanner = trivy_image.TrivyImageScanner()
    monkeypatch.setattr(scanner, "_list_images", AsyncMock(return_value=([], 0)))
    assert await scanner.scan(ScanConfig()) == []
    assert scanner.evidence["coverage"] == "none"


@pytest.mark.parametrize(
    "kind, coverage", [("none", "none"), ("bad", "partial"), ("gone", "partial")]
)
async def test_ssl_coverage(monkeypatch, tmp_path, kind, coverage):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    paths = {"none": [], "bad": [str(bad)], "gone": [str(tmp_path / "gone.pem")]}[kind]
    scanner = SslScanner()
    found = [bad] if kind == "bad" else []
    monkeypatch.setattr(scanner, "_discover_certs", lambda config: found)
    assert await scanner.scan(ScanConfig(ssl_cert_paths=paths)) == []
    assert scanner.evidence["coverage"] == coverage
