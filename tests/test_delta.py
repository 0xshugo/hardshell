"""Finding fingerprints, location clusters and the daily delta (SOC report §3-2 / §3-3)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hardshell.cli import app
from hardshell.clusters import cluster_id, location_root
from hardshell.delta import compare_results, finding_fingerprint, summarize_delta
from hardshell.models import Finding, ScanResult, Severity

ROOT = Path(__file__).resolve().parents[1]
METRICS_SH = ROOT / "bin" / "metrics.sh"

NEWS_SRC = "var/lib/orca-control/news-origin/work/src"
WORKTREE = "var/lib/orca-control/.worktrees/aoifuture-web/news-update-recovery"


def pkg(
    cve: str,
    location: str,
    *,
    affected: str = "tar",
    version: str = "7.4.3",
    severity: str = "critical",
    kev: bool = False,
    **meta: object,
) -> dict[str, object]:
    return {
        "id": cve,
        "scanner": "trivy",
        "severity": severity,
        "title": cve,
        "affected": affected,
        "current_version": version,
        "fixed_version": "7.5.19",
        "location": location,
        "metadata": {"target_type": "node-pkg", **meta},
        "in_cisa_kev": kev,
    }


def report(path: Path, findings: list[dict], *, failed: tuple[str, ...] = ()) -> Path:
    status = {"trivy": "ok", "system": "ok"}
    for name in failed:
        status[name] = "failed"
    sev = {s: sum(f["severity"] == s for f in findings) for s in Severity}
    path.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-13T21:07:00+00:00",
                "hostname": "vps",
                "scanners_used": ["trivy", "system"],
                "findings": findings,
                "summary": {**sev, "total": len(findings)},
                "status": "partial" if failed else "complete",
                "scanner_status": status,
            }
        )
    )
    return path


# --- cluster roots (§3-3) ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        (
            "home/runner-user/actions-runner/externals.2.338.0/node20/lib/node_modules/npm/"
            "node_modules/tar/package.json",
            "runner:externals.2.338.0",
        ),
        (
            "home/runner-user/actions-runner/_work/_update/externals/node24/lib/node_modules/"
            "npm/package.json",
            "runner:_work/_update",
        ),
        (
            "home/runner-user/actions-runner/_work/__externals__/node16/lib/node_modules/npm/"
            "package.json",
            "runner:_work/__externals__/node16",
        ),
        (
            "home/runner-user/actions-runner/_work/aoi-system/aoi-system/node_modules/tar/"
            "package.json",
            "runner:_work/aoi-system/aoi-system",
        ),
        (
            "home/shugo/.nvm/versions/node/v24.12.0/lib/node_modules/npm/package.json",
            "nvm:v24.12.0",
        ),
        (
            "home/linuxbrew/.linuxbrew/Cellar/node/26.0.0/libexec/lib/node_modules/npm/"
            "package.json",
            "brew:node",
        ),
        ("home/linuxbrew/.linuxbrew/lib/node_modules/npm/package.json", "brew:node"),
        ("usr/lib/node_modules/npm/node_modules/tar/package.json", "apt:nodejs"),
        (
            "home/shugo/.cursor-server/bin/63fcac100bd5d5749f2a98aa47d65f6eca61db30/"
            "node_modules/undici/package.json",
            "ide:cursor:63fcac100bd5d5749f2a98aa47d65f6eca61db30",
        ),
        (
            f"{WORKTREE}/node_modules/astro/package.json",
            "worktree:aoifuture-web/news-update-recovery",
        ),
        (
            "opt/mcp-servers/memory-os-mcp/node_modules/hono/package.json",
            "app:opt/mcp-servers/memory-os-mcp",
        ),
        (
            "home/shugo/app/.venv/lib/python3.12/site-packages/pyjwt-2.12.1.dist-info/METADATA",
            "app:home/shugo/app/.venv",
        ),
        ("usr/local/bin/trivy", "usr/local/bin/trivy"),
        ("vmi2888035 (ubuntu 24.04)", "os:ubuntu 24.04"),
        (None, None),
    ],
)
def test_location_root(location: str | None, expected: str | None) -> None:
    assert location_root(location) == expected


def test_cluster_id_uses_image_without_digest_and_falls_back_to_the_asset() -> None:
    image = pkg("CVE-1", "usr/local/lib/node_modules/npm/package.json", image_ref="n8n:1@sha256:ab")
    assert cluster_id(image) == "image:n8n:1"
    system = {"id": "SYS-DOCKER-HOSTNET", "scanner": "system", "affected": "orca-fwd"}
    assert cluster_id(system) == "system:orca-fwd"


# --- fingerprint ---------------------------------------------------------------------------


def test_fingerprint_includes_the_location_root() -> None:
    src = pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/package.json")
    nested = pkg("CVE-1", f"{NEWS_SRC}/node_modules/npm/node_modules/tar/package.json")
    worktree = pkg("CVE-1", f"{WORKTREE}/node_modules/tar/package.json")
    other_version = pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/package.json", version="7.4.0")
    assert finding_fingerprint(src) == finding_fingerprint(nested)  # same root, same version
    assert finding_fingerprint(src) != finding_fingerprint(worktree)  # another root
    assert finding_fingerprint(src) != finding_fingerprint(other_version)
    assert finding_fingerprint(Finding.model_validate(src)) == finding_fingerprint(src)


def test_compare_results_counts_a_known_cve_in_a_new_place_as_new(tmp_path: Path) -> None:
    prev = report(tmp_path / "prev.json", [pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/p.json")])
    current = ScanResult.model_validate(
        json.loads(
            report(
                tmp_path / "cur.json",
                [
                    pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/p.json"),
                    pkg("CVE-1", f"{WORKTREE}/node_modules/tar/p.json"),
                ],
            ).read_text()
        )
    )
    delta = compare_results(prev, current)
    assert [f.location for f in delta.new_findings] == [f"{WORKTREE}/node_modules/tar/p.json"]
    assert delta.new_findings[0].severity is Severity.CRITICAL
    assert len(delta.persisting_findings) == 1


# --- summarize_delta (hardshell delta / metrics.sh) -----------------------------------------


def test_net_zero_with_one_new_critical_still_counts_it(tmp_path: Path) -> None:
    prev = report(
        tmp_path / "daily-2026-12-12.json",
        [pkg("CVE-OLD", f"{NEWS_SRC}/node_modules/a/p.json", affected="a")],
    )
    cur = report(
        tmp_path / "daily-2026-12-13.json",
        [pkg("CVE-NEW", f"{NEWS_SRC}/node_modules/b/p.json", affected="b")],
    )
    out = summarize_delta(cur, prev)
    assert out["baseline_ok"] is True
    assert out["counts"]["new"]["critical"] == 1
    assert out["counts"]["resolved"]["critical"] == 1
    # The cluster (news-origin/work/src) already existed.
    assert out["counts"]["new_clusters"]["critical"] == 0
    assert [f["id"] for f in out["new_findings"]] == ["CVE-NEW"]
    assert out["new_findings"][0]["cluster"] == f"app:{NEWS_SRC}"


def test_new_location_inside_a_known_cluster_is_not_a_new_cluster(tmp_path: Path) -> None:
    known = pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/p.json")
    prev = report(tmp_path / "prev.json", [known])
    moved = pkg("CVE-1", f"{NEWS_SRC}/node_modules/npm/node_modules/tar/p.json", version="7.4.0")
    out = summarize_delta(report(tmp_path / "cur.json", [known, moved]), prev)
    assert out["counts"]["new"]["critical"] == 1
    assert out["counts"]["new_clusters"] == dict.fromkeys(
        ("critical", "high", "medium", "low", "info"), 0
    )
    assert out["new_clusters"] == []


def test_new_worktree_is_a_new_cluster(tmp_path: Path) -> None:
    known = pkg("CVE-1", f"{NEWS_SRC}/node_modules/tar/p.json")
    prev = report(tmp_path / "prev.json", [known])
    cur = report(
        tmp_path / "cur.json",
        [
            known,
            pkg("CVE-1", f"{WORKTREE}/node_modules/tar/p.json"),
            pkg("CVE-2", f"{WORKTREE}/node_modules/x/p.json", affected="x", severity="high"),
        ],
    )
    out = summarize_delta(cur, prev)
    assert out["counts"]["new"]["critical"] == 1
    assert out["counts"]["new"]["high"] == 1
    assert out["counts"]["new_clusters"]["critical"] == 1
    assert out["counts"]["new_clusters"]["high"] == 1
    assert out["new_clusters"] == [
        {
            "cluster": "worktree:aoifuture-web/news-update-recovery",
            "findings": 2,
            "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
        }
    ]
    # Critical first in the list.
    assert [f["severity"] for f in out["new_findings"]] == ["critical", "high"]


def test_newly_kev_counts_new_findings_and_known_ones_cisa_just_added(tmp_path: Path) -> None:
    prev = report(tmp_path / "prev.json", [pkg("CVE-1", "opt/app/node_modules/a/p.json")])
    cur = report(
        tmp_path / "cur.json",
        [
            pkg("CVE-1", "opt/app/node_modules/a/p.json", kev=True),
            pkg("CVE-2", "opt/app/node_modules/b/p.json", affected="b", kev=True),
        ],
    )
    assert summarize_delta(cur, prev)["counts"]["new_kev"] == 2


@pytest.mark.parametrize("prev_kind", ["none", "unreadable", "partial"])
def test_missing_baseline_reports_nothing_new(tmp_path: Path, prev_kind: str) -> None:
    cur = report(tmp_path / "cur.json", [pkg("CVE-1", "opt/app/node_modules/a/p.json")])
    prev: Path | None
    if prev_kind == "none":
        prev, reason = None, "no_previous_report"
    elif prev_kind == "unreadable":
        prev, reason = tmp_path / "prev.json", "previous_report_unreadable"
        prev.write_text('{"findings": [')
    else:
        prev, reason = report(tmp_path / "prev.json", [], failed=("trivy",)), None
    out = summarize_delta(cur, prev)
    assert out["baseline_ok"] is False
    if reason:
        assert out["baseline_reason"] == reason
    else:
        assert out["baseline_reason"] == "previous_report_partial:trivy"
    assert out["counts"]["new"]["critical"] == 0
    assert out["new_findings"] == []


def test_a_newly_added_scanner_keeps_the_baseline(tmp_path: Path) -> None:
    # The previous report did not run trivy at all (e.g. the scanner was added today): its
    # findings are new coverage, not a broken baseline.
    prev = tmp_path / "prev.json"
    prev.write_text(
        json.dumps(
            {
                "timestamp": "x",
                "scanners_used": ["system"],
                "scanner_status": {"system": "ok"},
                "findings": [],
            }
        )
    )
    cur = report(tmp_path / "cur.json", [pkg("CVE-1", "opt/app/node_modules/a/p.json")])
    out = summarize_delta(cur, prev)
    assert out["baseline_ok"] is True
    assert out["counts"]["new"]["critical"] == 1


def test_findings_of_a_scanner_that_failed_now_are_not_resolved(tmp_path: Path) -> None:
    # trivy ran ok yesterday and failed today: its findings are missing, not fixed.
    prev = report(
        tmp_path / "prev.json",
        [pkg("CVE-1", "opt/a/node_modules/x/p"), {**pkg("SYS-1", "etc/x"), "scanner": "system"}],
    )
    cur = report(tmp_path / "cur.json", [], failed=("trivy",))
    out = summarize_delta(cur, prev)
    assert out["baseline_ok"] is True
    assert out["counts"]["resolved"]["critical"] == 1  # only the system finding
    assert out["counts"]["unverified_resolved"] == 1
    assert out["unverified_scanners"] == ["trivy"]


def test_listing_is_capped_but_counts_are_complete(tmp_path: Path) -> None:
    prev = report(tmp_path / "prev.json", [])
    cur = report(
        tmp_path / "cur.json",
        [pkg(f"CVE-{i}", "opt/app/node_modules/a/p.json") for i in range(5)],
    )
    out = summarize_delta(cur, prev, max_listed=2)
    assert out["counts"]["new"]["critical"] == 5
    assert len(out["new_findings"]) == 2
    assert out["new_findings_truncated"] is True


def test_delta_command_writes_json(tmp_path: Path) -> None:
    prev = report(tmp_path / "daily-2026-12-12.json", [])
    cur = report(tmp_path / "daily-2026-12-13.json", [pkg("CVE-1", "opt/a/node_modules/x/p")])
    out = tmp_path / "delta" / "daily-2026-12-13.delta.json"
    res = CliRunner().invoke(app, ["delta", str(cur), "--prev", str(prev), "-o", str(out)])
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text())
    assert data["schema"] == "hardshell-delta/v1"
    assert data["current_report"] == "daily-2026-12-13.json"
    assert data["prev_report"] == "daily-2026-12-12.json"
    assert oct(out.stat().st_mode & 0o777) == "0o640"


# --- bin/metrics.sh -------------------------------------------------------------------------


def _metrics_sh(tmp_path: Path, *args: str) -> str:
    out_file = tmp_path / "pushed.txt"
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir(exist_ok=True)
    curl = fake_bin / "curl"
    curl.write_text(f"#!/bin/sh\ncat > {out_file}\n")
    curl.chmod(0o700)
    hardshell = fake_bin / "hardshell"
    hardshell.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m hardshell "$@"\n')
    hardshell.chmod(0o700)
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    env["HARDSHELL_BIN"] = str(hardshell)
    res = subprocess.run(
        ["bash", str(METRICS_SH), *args], env=env, capture_output=True, text=True, timeout=60
    )
    assert res.returncode == 0, res.stderr
    return out_file.read_text()


def test_metrics_sh_pushes_the_delta_against_the_previous_report(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    prev = report(reports / "daily-2026-12-12.json", [pkg("CVE-1", "opt/a/node_modules/x/p")])
    cur = report(
        reports / "daily-2026-12-13.json",
        [pkg("CVE-2", "opt/b/node_modules/y/p", affected="y", kev=True)],
    )
    pushed = _metrics_sh(tmp_path, str(cur), "daily", str(prev))
    lines = pushed.splitlines()
    assert "hardshell_delta_baseline_ok 1" in lines
    assert 'hardshell_new_findings{severity="critical"} 1' in lines
    assert 'hardshell_resolved_findings{severity="critical"} 1' in lines
    assert "hardshell_new_kev_findings 1" in lines
    assert 'hardshell_new_clusters{severity="critical"} 1' in lines
    assert "# TYPE hardshell_new_findings gauge" in lines
    assert (reports / "delta" / "daily-2026-12-13.delta.json").is_file()


def test_metrics_sh_without_previous_report_pushes_baseline_missing(tmp_path: Path) -> None:
    cur = report(tmp_path / "daily-2026-12-13.json", [pkg("CVE-1", "opt/a/node_modules/x/p")])
    lines = _metrics_sh(tmp_path, str(cur), "daily", "").splitlines()
    assert "hardshell_delta_baseline_ok 0" in lines
    assert 'hardshell_new_findings{severity="critical"} 0' in lines


def test_metrics_sh_ignores_a_delta_written_for_another_baseline(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    prev = report(reports / "daily-2026-12-12.json", [])
    cur = report(reports / "daily-2026-12-13.json", [pkg("CVE-1", "opt/a/node_modules/x/p")])
    stale = reports / "delta" / "daily-2026-12-13.delta.json"
    stale.parent.mkdir()
    stale.write_text(
        json.dumps(
            {
                "schema": "hardshell-delta/v1",
                "current_report": "daily-2026-12-13.json",
                "prev_report": "daily-2026-12-01.json",
                "baseline_ok": True,
                "counts": {"new": {"critical": 99}},
            }
        )
    )
    lines = _metrics_sh(tmp_path, str(cur), "daily", str(prev)).splitlines()
    assert 'hardshell_new_findings{severity="critical"} 1' in lines
    assert json.loads(stale.read_text())["prev_report"] == "daily-2026-12-12.json"


def test_metrics_sh_does_not_reread_a_stale_delta_when_regeneration_fails(
    tmp_path: Path,
) -> None:
    # A same-day rescan overwrote the report, so the cached delta is older than it; then
    # `hardshell delta` fails. The old file names the right reports but must not be pushed.
    reports = tmp_path / "reports"
    reports.mkdir()
    prev = report(reports / "daily-2026-12-12.json", [])
    stale = reports / "delta" / "daily-2026-12-13.delta.json"
    stale.parent.mkdir()
    stale.write_text(
        json.dumps(
            {
                "schema": "hardshell-delta/v1",
                "current_report": "daily-2026-12-13.json",
                "prev_report": "daily-2026-12-12.json",
                "baseline_ok": True,
                "counts": {
                    "new": {"critical": 0},
                    "resolved": {"critical": 0},
                    "new_kev": 0,
                    "new_clusters": {"critical": 0},
                },
            }
        )
    )
    os.utime(stale, (1_000_000_000, 1_000_000_000))
    cur = report(reports / "daily-2026-12-13.json", [pkg("CVE-1", "opt/a/node_modules/x/p")])
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    failing = fake_bin / "hardshell-fails"
    failing.write_text("#!/bin/sh\nexit 1\n")
    failing.chmod(0o700)
    out_file = tmp_path / "pushed.txt"
    curl = fake_bin / "curl"
    curl.write_text(f"#!/bin/sh\ncat > {out_file}\n")
    curl.chmod(0o700)
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    env["HARDSHELL_BIN"] = str(failing)
    res = subprocess.run(
        ["bash", str(METRICS_SH), str(cur), "daily", str(prev)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stderr
    assert "hardshell delta failed" in res.stderr
    assert "hardshell_delta_baseline_ok 0" in out_file.read_text().splitlines()


def test_metrics_sh_without_third_argument_pushes_no_delta(tmp_path: Path) -> None:
    cur = report(tmp_path / "daily-2026-12-13.json", [])
    pushed = _metrics_sh(tmp_path, str(cur), "daily")
    assert "hardshell_delta_baseline_ok" not in pushed
    assert not (tmp_path / "delta").exists()
