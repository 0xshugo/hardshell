"""docs/ops/runbook-alerts.md covers every alert that can reach Discord.

Every alert comes from operations/monitoring/rules/. The former aoi-system groups (app_alerts,
container_alerts) moved into rules/app-alerts.yml and rules/container-alerts.yml on 2026-11-29;
the rules removed then (no exporter provides their metrics) must stay documented as removed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "operations" / "monitoring" / "rules"
DOCS = ROOT / "docs" / "ops"
RUNBOOK = DOCS / "runbook-alerts.md"

# Groups that must be covered (all five live groups are now defined in rules/).
EXPECTED_GROUPS = {
    "hardshell_alerts",
    "host_health_alerts",
    "resource_alerts",
    "container_alerts",
    "app_alerts",
}
# Removed 2026-11-29: no scrape target exports their metrics (no postgres/redis exporter).
REMOVED_ALERTS = {"DBConnectionPoolHigh", "RedisMemoryHigh"}
FIELDS = ("**意味**", "**診断**", "**原因**", "**修正**", "**Tier**", "**誤検知**")


def _rule_alerts() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path in sorted(RULES.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for group in data["groups"]:
            for rule in group["rules"]:
                if "alert" in rule:
                    out.setdefault(rule["alert"], set()).add(rule["labels"]["severity"])
    return out


def _rule_groups() -> set[str]:
    return {
        group["name"]
        for path in sorted(RULES.glob("*.yml"))
        for group in yaml.safe_load(path.read_text(encoding="utf-8"))["groups"]
    }


def _all_alert_names() -> set[str]:
    return set(_rule_alerts())


def _sections() -> dict[str, str]:
    text = RUNBOOK.read_text(encoding="utf-8")
    parts = re.split(r"^### (\S+)\s*$", text, flags=re.M)
    # parts = [preamble, name1, body1, name2, body2, ...]; a body ends at the next ## heading.
    return {
        parts[i]: re.split(r"^## ", parts[i + 1], maxsplit=1, flags=re.M)[0]
        for i in range(1, len(parts), 2)
    }


def test_rule_files_are_found() -> None:
    assert "HardshellWatchStale" in _rule_alerts()
    assert _rule_groups() == EXPECTED_GROUPS
    assert {"ContainerDown", "ContainerUnhealthy", "ScrapeTargetDown"} <= _all_alert_names()


def test_removed_alerts_are_documented_without_a_section() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert not REMOVED_ALERTS & _all_alert_names()
    assert "### 削除したアラート" in text
    removed = text.split("### 削除したアラート", 1)[1].split("## 2. ", 1)[0]
    for name in REMOVED_ALERTS:
        assert f"`{name}`" in removed, name
        assert not re.search(rf"^### {name}\s*$", text, flags=re.M), f"{name}: stale section"
    for needle in ("postgres_exporter", "redis_exporter", "Tier 2", "Shugo"):
        assert needle in removed, needle


def test_every_alert_has_exactly_one_runbook_section() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    headings = re.findall(r"^### (\S+)\s*$", text, flags=re.M)
    alert_headings = [h for h in headings if h in _all_alert_names()]
    assert len(alert_headings) == len(set(alert_headings)), "duplicate alert section"
    missing = _all_alert_names() - set(headings)
    assert not missing, f"alerts without a section in {RUNBOOK.name}: {sorted(missing)}"


def test_no_runbook_section_for_unknown_alert() -> None:
    known = _all_alert_names()
    stray = {h for h in _sections() if h[0].isupper() and h not in known}
    assert not stray, f"sections for alerts that no rule defines: {sorted(stray)}"


@pytest.mark.parametrize("name", sorted(_all_alert_names()))
def test_section_has_every_field_and_three_diagnostics(name: str) -> None:
    body = _sections()[name]
    for field in FIELDS:
        assert field in body, f"{name}: missing {field}"
    block = re.search(r"```bash\n(.*?)```", body, flags=re.S)
    assert block, f"{name}: missing diagnostic code block"
    commands = [ln for ln in block.group(1).splitlines() if ln.strip()]
    assert len(commands) == 3, f"{name}: expected 3 diagnostic commands, got {len(commands)}"


@pytest.mark.parametrize("name", sorted(_all_alert_names()))
def test_summary_table_lists_alert_with_anchor_and_severity(name: str) -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    row = re.search(rf"^\| \[{name}\]\(#{name.lower()}\) \|([^|]*)\|", text, flags=re.M)
    assert row, f"{name}: missing from the summary table"
    for severity in _rule_alerts().get(name, set()):
        assert severity in row.group(1), f"{name}: table severity must include {severity}"


def test_diagnostics_are_read_only() -> None:
    forbidden = re.compile(
        r"\b(systemctl (restart|start|stop|enable|disable|daemon-reload)|docker (rm|kill|stop|"
        r"restart|run|compose|exec|system prune|image prune)|rm -|sudo|"
        r"curl [^|]*-X (POST|PUT|DELETE))"
    )
    for name, body in _sections().items():
        block = re.search(r"```bash\n(.*?)```", body, flags=re.S)
        if block:
            assert not forbidden.search(block.group(1)), f"{name}: diagnostics must be read-only"


def test_escalation_records_shugos_decisions() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "## 3. エスカレーション" in text
    assert "PROPOSED" not in text
    assert text.count("DECIDED – Shugo 2026-11-29") >= 2
    escalation = text.split("## 3. エスカレーション", 1)[1].split("## 4. ", 1)[0]
    for decided in ("**2 時間**", "**10:00 JST**", "**24 時間**", "**72 時間**", "09:00 JST"):
        assert decided in escalation, decided
    assert "Orca Item（`Needs you`）のみ" in escalation


def test_runbook_documents_the_alert_triage_automation() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    for path in (
        "operations/automations/precheck-critical-alerts.sh",
        "operations/automations/hardshell-alert-triage.prompt.md",
    ):
        assert f"`{path}`" in text
        assert (ROOT / path).is_file(), path
    assert "hardshell-alert-triage/" in text  # state dir
    assert "**リセット**" in text


@pytest.mark.parametrize("doc", ["monitoring.md", "vps-guardian-runtime.md"])
def test_ops_docs_link_the_runbook(doc: str) -> None:
    assert "(runbook-alerts.md)" in (DOCS / doc).read_text(encoding="utf-8")


def test_in_container_process_managers_are_restarted_with_the_container() -> None:
    """SOC §1-1 P1: never restart pm2 (or similar) alone; restart the container."""
    heading = "コンテナ内のプロセスマネージャは単体で再起動しない"
    body = _sections()[heading]
    for needle in (
        "pm2 restart|reload|stop|delete|kill",
        "docker restart <c>",
        "restart-container",
        "#107",
        "TreeKill",
        "EADDRINUSE",
        "AppRestartLoop",
        "jq",
    ):
        assert needle in body, needle
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert f"docs/ops/runbook-alerts.md#{heading}" in agents
    assert "単体 restart / stop / reload しない" in agents
    # Detection is live once #107's collector is applied on the host; until then, check by hand.
    assert "app-restarts-push.sh" in body and "apply-monitoring.sh" in body
    assert "Coolify の Restart" not in body
