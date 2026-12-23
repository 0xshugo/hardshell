"""trivy-image scanner: fixtures only, no docker or trivy needed."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from hardshell.config import ScanConfig
from hardshell.models import ScanResult, ScanSummary, Severity
from hardshell.scanners import SCANNER_CLASSES
from hardshell.scanners import trivy_image as ti
from hardshell.scanners.trivy import TrivyScanner
from hardshell.scanners.trivy_image import TrivyImageScanner, build_inventory

ROOT = Path(__file__).resolve().parents[1]

APP_ID = "sha256:" + "a" * 64
DB_ID = "sha256:" + "b" * 64
OLD_ID = "sha256:" + "c" * 64

# docker ps --no-trunc --format {{.ID}}
PS_OUT = b"c1\nc2\nc3\nc4\n"
# docker container inspect --format '{{.Image}}\t{{.Name}}\t{{.Config.Image}}'
CONTAINERS_OUT = (
    f"{APP_ID}\t/web-1\tacme/app:1.2\n"
    f"{APP_ID}\t/web-2\tacme/app:1.2\n"  # same image, second container
    f"{DB_ID}\t/db\tpostgres:16\n"
    f"{OLD_ID}\t/cache\tredis:7-alpine\n"  # tag moved after the container started
).encode()
# docker image inspect --format '{{.Id}}\t{{json .RepoTags}}\t{{json .RepoDigests}}'
IMAGES_OUT = (
    f'{APP_ID}\t["acme/app:1.2"]\t["acme/app@sha256:{"d" * 64}"]\n'
    f'{DB_ID}\t["postgres:16"]\t[]\n'
    f'{OLD_ID}\t[]\t["redis@sha256:{"e" * 64}"]\n'
).encode()


def _report(target: str, pkg_path: str | None = None, severity: str = "CRITICAL") -> bytes:
    vuln = {
        "VulnerabilityID": "CVE-2025-0001",
        "PkgName": "starlette",
        "InstalledVersion": "0.27.0",
        "FixedVersion": "0.47.2",
        "Severity": severity,
        "Title": "starlette: DoS",
        "Description": "x",
        "Layer": {"DiffID": "sha256:" + "f" * 64},
    }
    if pkg_path:
        vuln["PkgPath"] = pkg_path
    return json.dumps(
        {
            "ArtifactName": "x",
            "Metadata": {"OS": {"Family": "alpine", "Name": "3.23.8"}},
            "Results": [
                {
                    "Target": "image (alpine 3.23)",
                    "Class": "os-pkgs",
                    "Type": "alpine",
                    "Packages": [{"Name": "musl"}],
                },
                {
                    "Target": target,
                    "Class": "lang-pkgs",
                    "Type": "python-pkg",
                    "Vulnerabilities": [vuln],
                },
            ],
        }
    ).encode()


class FakeDocker:
    """Dispatches fake subprocess results by argv; records every call."""

    def __init__(self, trivy=None):
        self.calls: list[list[str]] = []
        self.trivy = trivy or (lambda ref: (0, _report("Python", "app/.venv/x/METADATA"), b""))

    async def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        if cmd[:2] == ["docker", "ps"]:
            return 0, PS_OUT, b""
        if cmd[:3] == ["docker", "container", "inspect"]:
            return 0, CONTAINERS_OUT, b""
        if cmd[:3] == ["docker", "image", "inspect"]:
            return 0, IMAGES_OUT, b""
        if cmd[:2] == ["trivy", "image"]:
            return self.trivy(cmd[-1])
        raise AssertionError(f"unexpected command {cmd}")

    def trivy_refs(self) -> list[str]:
        return [c[-1] for c in self.calls if c[:2] == ["trivy", "image"]]


def test_registered_like_other_scanners():
    assert SCANNER_CLASSES["trivy-image"] is TrivyImageScanner
    assert TrivyImageScanner.name == "trivy-image"


def test_inventory_dedups_shared_images_and_resolves_refs():
    images = build_inventory(CONTAINERS_OUT.decode(), IMAGES_OUT.decode())

    by_id = {i.image_id: i for i in images}
    assert len(images) == 3  # 4 containers, 3 distinct image IDs
    assert by_id[APP_ID].containers == ["web-1", "web-2"]
    assert by_id[APP_ID].ref == "acme/app:1.2"
    assert by_id[DB_ID].ref == "postgres:16"
    # Untagged image: scan by its repo digest (still this exact ID), name stays readable.
    assert by_id[OLD_ID].ref.startswith("redis@sha256:")
    assert by_id[OLD_ID].display_ref == "redis:7-alpine@" + "c" * 12


def test_inventory_falls_back_to_image_id_without_refs():
    images = build_inventory(f"{APP_ID}\t/x\t\n", "")
    assert images[0].ref == APP_ID


def test_build_cmd_is_argv_daemon_only_and_shares_cache_dir():
    cmd = TrivyImageScanner._build_cmd("acme/app:1.2", 600, "/var/cache/trivy")

    assert cmd[:2] == ["trivy", "image"]
    assert cmd[-1] == "acme/app:1.2"
    for flag in ("--quiet", "--format", "json", "--scanners", "vuln"):
        assert flag in cmd
    assert cmd[cmd.index("--image-src") + 1] == "docker"  # never pull from a registry
    assert cmd[cmd.index("--timeout") + 1] == "600s"
    assert cmd[cmd.index("--cache-dir") + 1] == "/var/cache/trivy"
    rootfs = TrivyScanner()._build_cmd("/", "/var/cache/trivy")
    assert rootfs[rootfs.index("--cache-dir") + 1] == "/var/cache/trivy"
    assert "--cache-dir" not in TrivyImageScanner._build_cmd("x", 60)


@pytest.mark.asyncio
async def test_fixture_report_becomes_findings_with_image_context(monkeypatch):
    fake = FakeDocker()
    monkeypatch.setattr(ti, "_run", fake)
    scanner = TrivyImageScanner()

    findings = await scanner.scan(ScanConfig())

    # Each distinct image is scanned once, even though web-1/web-2 share one.
    assert sorted(fake.trivy_refs()) == sorted(
        ["acme/app:1.2", "postgres:16", f"redis@sha256:{'e' * 64}"]
    )
    assert len(findings) == 3
    app = next(f for f in findings if f.metadata["image_id"] == APP_ID)
    assert app.scanner == "trivy-image"
    assert app.id == "CVE-2025-0001"
    assert app.severity == Severity.CRITICAL
    assert app.affected == "starlette (acme/app:1.2)"
    assert app.current_version == "0.27.0"
    assert app.fixed_version == "0.47.2"
    assert app.location == "app/.venv/x/METADATA"
    assert app.metadata["image_ref"] == "acme/app:1.2"
    assert app.metadata["containers"] == ["web-1", "web-2"]
    assert app.metadata["target"] == "Python"
    assert app.metadata["layer_diff_id"] == "sha256:" + "f" * 64
    assert app.is_cve  # flows into KEV/EPSS enrichment like host findings
    ev = scanner.evidence
    assert ev["images_total"] == 3
    assert ev["images_scanned"] == 3
    assert ev["containers_total"] == 4
    assert ev["coverage"] == "complete"
    assert len(ev["scanned_image_ids"]) == 3
    assert APP_ID in ev["scanned_image_ids"]


@pytest.mark.asyncio
async def test_timeout_and_failure_are_skipped_with_coverage_note(monkeypatch):
    fake_token = "gh" + "p_" + "a1" * 18

    def trivy(ref):
        if ref == "postgres:16":
            return None, b"", b""  # timed out
        if ref.startswith("redis@"):
            return 1, b"", f"FATAL token={fake_token} unable to inspect".encode()
        return 0, _report("Python", "app/METADATA"), b""

    monkeypatch.setattr(ti, "_run", FakeDocker(trivy))
    scanner = TrivyImageScanner()

    findings = await scanner.scan(ScanConfig())

    assert [f.metadata["image_ref"] for f in findings] == ["acme/app:1.2"]
    ev = scanner.evidence
    assert ev["coverage"] == "partial"
    assert (ev["images_scanned"], ev["images_skipped"], ev["images_failed"]) == (1, 1, 1)
    assert ev["skipped"][0]["image_ref"] == "postgres:16"
    assert ev["skipped"][0]["reason"] == "timeout"
    failure = ev["failures"][0]
    assert failure["reason"] == "scanner_nonzero"
    assert failure["returncode"] == 1
    assert "unable to inspect" in failure["stderr_tail"]
    assert fake_token not in json.dumps(ev)


@pytest.mark.asyncio
async def test_overall_budget_skips_remaining_images(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(ti.time, "monotonic", lambda: clock["now"])

    def trivy(ref):
        clock["now"] += 100  # every image "takes" 100s
        return 0, _report("Python"), b""

    fake = FakeDocker(trivy)
    monkeypatch.setattr(ti, "_run", fake)
    scanner = TrivyImageScanner()

    await scanner.scan(ScanConfig(trivy_image_budget_seconds=150, trivy_image_parallelism=1))

    assert len(fake.trivy_refs()) == 2  # third image never started
    ev = scanner.evidence
    assert ev["images_scanned"] == 2
    assert [s["reason"] for s in ev["skipped"]] == ["budget_exhausted"]
    # Per-image timeout is clipped to what is left of the budget.
    second = [c for c in fake.calls if c[:2] == ["trivy", "image"]][1]
    assert second[second.index("--timeout") + 1] == "50s"


@pytest.mark.asyncio
async def test_parallelism_is_bounded(monkeypatch):
    active = {"now": 0, "max": 0}

    async def run(cmd, timeout):
        if cmd[:2] != ["trivy", "image"]:
            return await FakeDocker()(cmd, timeout)
        active["now"] += 1
        active["max"] = max(active["max"], active["now"])
        await asyncio.sleep(0.01)
        active["now"] -= 1
        return 0, _report("Python"), b""

    monkeypatch.setattr(ti, "_run", run)
    await TrivyImageScanner().scan(ScanConfig(trivy_image_parallelism=2))
    assert active["max"] == 2
    active["max"] = 0
    await TrivyImageScanner().scan(ScanConfig())
    assert active["max"] == 1  # default is sequential


@pytest.mark.asyncio
async def test_no_image_scanned_is_not_clean(monkeypatch):
    monkeypatch.setattr(ti, "_run", FakeDocker(lambda ref: (None, b"", b"")))
    scanner = TrivyImageScanner()
    with pytest.raises(RuntimeError, match="scanner_no_coverage"):
        await scanner.scan(ScanConfig())
    assert scanner.evidence["failure"] == "scanner_no_coverage"
    assert scanner.evidence["images_skipped"] == 3


@pytest.mark.asyncio
async def test_no_running_containers_is_empty_not_failure(monkeypatch):
    async def run(cmd, timeout):
        assert cmd[:2] == ["docker", "ps"]
        return 0, b"", b""

    monkeypatch.setattr(ti, "_run", run)
    scanner = TrivyImageScanner()
    assert await scanner.scan(ScanConfig()) == []
    assert scanner.evidence["images_total"] == 0


@pytest.mark.asyncio
async def test_docker_failure_records_redacted_evidence(monkeypatch):
    fake_pw = "hun" + "ter2"

    async def run(cmd, timeout):
        return 1, b"", f"permission denied password={fake_pw}".encode()

    monkeypatch.setattr(ti, "_run", run)
    scanner = TrivyImageScanner()
    with pytest.raises(RuntimeError, match="docker_ps_failed"):
        await scanner.scan(ScanConfig())
    assert scanner.evidence["failure"] == "docker_ps_failed"
    assert "permission denied" in scanner.evidence["stderr_tail"]
    assert fake_pw not in scanner.evidence["stderr_tail"]


@pytest.mark.asyncio
async def test_real_run_kills_on_timeout():
    rc, _, _ = await ti._run(["sleep", "5"], 0.2)
    assert rc is None


def test_rootfs_findings_keep_target_and_pkg_path():
    raw = json.dumps(
        {
            "Results": [
                {
                    "Target": "ubuntu (ubuntu 24.04)",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "Severity": "HIGH"}
                    ],
                },
                {
                    "Target": "Python",
                    "Type": "python-pkg",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2",
                            "PkgName": "starlette",
                            "PkgPath": "root/.local/venv/lib/starlette-0.27.0.dist-info/METADATA",
                            "Severity": "HIGH",
                        }
                    ],
                },
            ]
        }
    )
    os_finding, py_finding = TrivyScanner()._parse(raw)

    assert os_finding.affected == "openssl"  # unchanged → delta keys stay stable
    assert os_finding.location == "ubuntu (ubuntu 24.04)"
    assert py_finding.affected == "starlette"
    assert py_finding.location == "root/.local/venv/lib/starlette-0.27.0.dist-info/METADATA"
    assert py_finding.metadata == {"target": "Python", "target_type": "python-pkg"}


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")
def test_metrics_emit_trivy_image_scanner_label(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    captured = tmp_path / "pushed.txt"
    curl = bindir / "curl"
    curl.write_text(f'#!/bin/sh\ncat > "{captured}"\n')
    curl.chmod(curl.stat().st_mode | stat.S_IEXEC)

    from hardshell.models import Finding

    host = Finding(
        id="CVE-1", scanner="trivy", severity=Severity.HIGH, title="t", affected="openssl"
    )
    result = ScanResult(
        scanners_used=["trivy", "trivy-image", "lynis"],
        findings=[host, host],
        summary=ScanSummary.from_findings([host, host]),
        scanner_evidence={
            "trivy-image": {
                "images_total": 3,
                "images_scanned": 2,
                "images_skipped": 1,
                "images_failed": 0,
            }
        },
    )
    report = tmp_path / "weekly.json"
    report.write_text(result.model_dump_json())
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"}

    subprocess.run([str(ROOT / "bin" / "metrics.sh"), str(report), "weekly"], env=env, check=True)

    pushed = captured.read_text()
    assert 'hardshell_scanner_findings_total{scanner="trivy"} 2' in pushed
    # Zero findings still yields a series for every scanner that ran.
    assert 'hardshell_scanner_findings_total{scanner="trivy-image"} 0' in pushed
    assert 'hardshell_scanner_findings_total{scanner="lynis"} 0' in pushed
    assert 'hardshell_trivy_image_images{state="skipped"} 1' in pushed
    assert 'hardshell_trivy_image_images{state="scanned"} 2' in pushed
