"""src/hardshell/clusters.yaml and `hardshell cluster` (SOC report §2-1 / §3-3)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hardshell.cli import app
from hardshell.clusters import (
    DEFAULT_CLUSTER_MAP,
    ClusterMap,
    load_cluster_map,
    summarize_clusters,
)

ROOT = Path(__file__).resolve().parents[1]


def test_default_map_is_the_repository_file() -> None:
    assert DEFAULT_CLUSTER_MAP == ROOT / "src" / "hardshell" / "clusters.yaml"


@pytest.fixture(scope="module")
def cluster_map() -> ClusterMap:
    return load_cluster_map()


# One cluster id per §2-1 row: (cluster id, entry key, tier, owner).
SECTION_2_1 = [
    ("runner:externals.2.338.0", "runner-stale-externals", "auto", "runner"),  # R1
    ("runner:_work/_update", "runner-update-workdir", "auto", "runner"),  # R2
    ("runner:_work/__externals__/node16", "runner-container-node", "auto", "runner"),  # R3
    ("runner:_work/__externals__/node20", "runner-container-node", "auto", "runner"),  # R4
    ("runner:externals", "runner-current-externals", "approve", "runner"),  # R5
    ("runner:_work/aoi-system/aoi-system", "runner-checkout", "delegate", "product:aoi-system"),
    ("app:home/shugo/.npm-global/lib", "npm-global", "approve", "user:shugo"),  # N1
    ("nvm:v24.12.0", "nvm-node", "approve", "user"),  # N2
    ("apt:nodejs", "apt-nodejs", "approve", "apt"),  # N3
    ("brew:node", "brew-formula", "approve", "brew"),  # B1 / B2
    ("ide:cursor:63fcac100bd5d5749f2a98aa47d65f6eca61db30", "ide-server", "approve", "user"),
    (
        "app:var/lib/orca-control/news-origin/work/src",
        "news-origin-src",
        "delegate",
        "product:aoifuture-web",
    ),  # A1
    (
        "app:var/lib/orca-control/news-origin/work/probe",
        "news-origin-probe",
        "approve",
        "product:aoifuture-web",
    ),
    (
        "worktree:aoifuture-web/news-update-recovery",
        "stale-worktree",
        "approve",
        "product:aoifuture-web",
    ),  # A2
    ("app:opt/mcp-servers/memory-os-mcp", "memory-os-mcp", "delegate", "product:memory-os-mcp"),
    ("app:home/shugo/services/nictia", "nictia", "delegate", "product:nictia"),  # A4
    ("app:home/shugo/nictia-site", "nictia", "delegate", "product:nictia"),
    ("image:n8nio/n8n:latest", "container-image", "approve", "image"),
]


@pytest.mark.parametrize(("cluster", "key", "tier", "owner"), SECTION_2_1)
def test_section_2_1_rows_map_to_their_entry(
    cluster_map: ClusterMap, cluster: str, key: str, tier: str, owner: str
) -> None:
    entry = cluster_map.lookup(cluster)
    assert entry is not None, cluster
    assert (entry["key"], entry["tier"], entry["owner"]) == (key, tier, owner)
    for field in ("fix", "verify", "rollback"):
        assert entry[field], (cluster, field)
        assert "{" not in entry[field], (cluster, field)  # capture groups filled in


def test_capture_groups_fill_the_texts(cluster_map: ClusterMap) -> None:
    entry = cluster_map.lookup("nvm:v24.12.0")
    assert entry is not None
    assert "nvm install 24" in entry["fix"]
    assert "nvm uninstall v24.12.0" in entry["fix"]
    assert "worktree remove the aoifuture-web worktree news-update-recovery" in (
        cluster_map.lookup("worktree:aoifuture-web/news-update-recovery") or {}
    ).get("fix", "")


def test_auto_tier_only_covers_runner_leftovers(cluster_map: ClusterMap) -> None:
    # Anything that may run without asking must be a runner leftover that self-update or the
    # next container job recreates (§3-1 SOC-A).
    auto = {e.key for e in cluster_map.clusters if e.tier == "auto"}
    assert auto == {
        "runner-stale-externals",
        "runner-stale-bin",
        "runner-update-workdir",
        "runner-container-node",
    }
    stale = next(e for e in cluster_map.clusters if e.key == "runner-stale-externals")
    assert "symlink" in stale.fix and "idle" in stale.fix


def test_unknown_cluster_has_no_entry(cluster_map: ClusterMap) -> None:
    assert cluster_map.lookup("usr/local/bin/trivy") is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"version": 1, "clusters": [{"key": "x"}]}, "Field required"),
        ({"version": 2, "clusters": []}, "less than or equal"),
        (
            {
                "version": 1,
                "clusters": [
                    {
                        "key": "a",
                        "pattern": "(",
                        "owner": "o",
                        "tier": "auto",
                        "fix": "f",
                        "verify": "v",
                        "rollback": "r",
                    }
                ],
            },
            r"missing \),",
        ),
        (
            {
                "version": 1,
                "clusters": [
                    {
                        "key": "a",
                        "pattern": "x",
                        "owner": "o",
                        "tier": "sometimes",
                        "fix": "f",
                        "verify": "v",
                        "rollback": "r",
                    }
                ],
            },
            "tier",
        ),
    ],
)
def test_invalid_maps_are_rejected(data: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ClusterMap.model_validate(data)


def _report(path: Path) -> Path:
    def f(cve: str, location: str, severity: str = "high", fixed: str | None = "2") -> dict:
        return {
            "id": cve,
            "scanner": "trivy",
            "severity": severity,
            "title": cve,
            "affected": "pkg",
            "current_version": "1",
            "fixed_version": fixed,
            "location": location,
            "metadata": {"target_type": "node-pkg"},
        }

    runner = "home/runner-user/actions-runner/externals.2.338.0/node20/lib/node_modules/x/p.json"
    nvm = "home/shugo/.nvm/versions/node/v24.12.0/lib/node_modules/y/p.json"
    findings = [
        f("CVE-1", runner, "critical"),
        f("CVE-2", runner),
        f("CVE-3", runner, fixed=None),
        f("CVE-1", nvm, "critical"),
        f("CVE-9", "usr/local/bin/tool", "medium"),
    ]
    path.write_text(json.dumps({"timestamp": "2026-12-13T21:07:00+00:00", "findings": findings}))
    return path


def test_summary_is_sorted_by_count_and_annotated(tmp_path: Path, cluster_map: ClusterMap) -> None:
    out = summarize_clusters(_report(tmp_path / "daily-2026-12-13.json"), cluster_map)
    assert out["schema"] == "hardshell-clusters/v1"
    assert out["findings"] == 5
    assert [c["cluster"] for c in out["clusters"]] == [
        "runner:externals.2.338.0",
        "nvm:v24.12.0",
        "app:usr/local/bin",  # node-pkg outside node_modules: its directory
    ]
    runner = out["clusters"][0]
    assert runner["findings"] == 3
    assert runner["by_severity"]["critical"] == 1
    assert runner["fixable"] == 2
    assert runner["tier"] == "auto"
    assert runner["top_ids"][0] in {"CVE-1", "CVE-2", "CVE-3"}
    unknown = out["clusters"][2]
    assert (unknown["tier"], unknown["owner"], unknown["key"]) == ("delegate", "unknown", None)
    assert out["unmatched_clusters"] == 1
    assert out["findings_by_tier"] == {"auto": 3, "approve": 1, "delegate": 1}


def test_cluster_command_writes_json_and_prints_a_table(tmp_path: Path) -> None:
    report = _report(tmp_path / "daily-2026-12-13.json")
    out = tmp_path / "clusters" / "daily-2026-12-13.clusters.json"
    res = CliRunner().invoke(app, ["cluster", str(report), "-o", str(out), "--top", "2"])
    assert res.exit_code == 0, res.output
    assert "runner:externals.2.338.0" in res.output
    data = json.loads(out.read_text())
    assert len(data["clusters"]) == 2
    assert data["truncated"] is True
    assert oct(out.stat().st_mode & 0o777) == "0o640"

    res = CliRunner().invoke(app, ["cluster", str(report), "-f", "json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["cluster_count"] == 3


def test_cluster_command_rejects_a_bad_map(tmp_path: Path) -> None:
    bad = tmp_path / "clusters.yaml"
    bad.write_text("version: 1\nclusters:\n  - key: x\n")
    report = _report(tmp_path / "r.json")
    res = CliRunner().invoke(app, ["cluster", str(report), "--clusters", str(bad)])
    assert res.exit_code == 2


def test_os_packages_fix_text_follows_whether_a_fix_exists(
    tmp_path: Path, cluster_map: ClusterMap
) -> None:
    def finding(cve: str, fixed: str | None) -> dict:
        return {
            "scanner": "trivy",
            "id": cve,
            "severity": "critical",
            "title": cve,
            "affected": "linux-image",
            "current_version": "1",
            "fixed_version": fixed,
            "location": "os:ubuntu 24.04",
            "metadata": {"target_type": "ubuntu"},
        }

    def os_row(findings: list[dict]) -> dict:
        path = tmp_path / "r.json"
        path.write_text(
            json.dumps({"timestamp": "2026-12-13T21:07:00+00:00", "findings": findings})
        )
        rows = summarize_clusters(path, cluster_map)["clusters"]
        return next(c for c in rows if c["key"] == "os-packages")

    none_fixed = os_row([finding("CVE-1", None), finding("CVE-2", "")])
    assert none_fixed["fixable"] == 0
    assert "No vendor fix yet" in none_fixed["fix"]
    assert "advisory" in none_fixed["fix"] and "reboot window" in none_fixed["fix"]
    assert "fix_unfixable" not in none_fixed

    some_fixed = os_row([finding("CVE-1", None), finding("CVE-2", "2")])
    assert some_fixed["fixable"] == 1
    assert some_fixed["fix"].startswith("apt-get upgrade of the listed packages")
