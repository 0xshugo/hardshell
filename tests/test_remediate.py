"""Tests for remediation action matching, severity gating, and fix rendering."""

from __future__ import annotations

from hardshell.models import Finding, Severity
from hardshell.remediate.actions import RemediationTier, get_rule
from hardshell.remediate.generator import plan_actions
from hardshell.remediate.runner import render_fix_script


def test_ssl_expiry_info_does_not_trigger_auto_renewal():
    finding = Finding(
        id="SSL-EXPIRY-factory-p1-aoifuture-com",
        scanner="ssl",
        severity=Severity.INFO,
        title="SSL cert 'factory-p1.aoifuture.com' valid for 57 days",
        affected="factory-p1.aoifuture.com",
    )
    assert get_rule(finding.id, severity=finding.severity) is None
    assert plan_actions([finding], tiers=[RemediationTier.AUTO]) == []


def test_ssl_expiry_medium_high_critical_trigger_auto_renewal():
    for sev in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL):
        finding = Finding(
            id="SSL-EXPIRY-factory-p1-aoifuture-com",
            scanner="ssl",
            severity=sev,
            title="SSL cert expiring soon",
            affected="factory-p1.aoifuture.com",
        )
        actions = plan_actions([finding], tiers=[RemediationTier.AUTO])
        assert len(actions) == 1
        assert actions[0].title == "Renew SSL certificate"


def test_render_fix_script_utc_header_and_empty_when_info_only():
    info_ssl = Finding(
        id="SSL-EXPIRY-apps-aoifuture-com",
        scanner="ssl",
        severity=Severity.INFO,
        title="SSL cert valid for 45 days",
        affected="*.apps.aoifuture.com",
    )
    rendered = render_fix_script([info_ssl], tiers=[RemediationTier.AUTO])
    assert "UTC" in rendered
    assert "certbot renew" not in rendered


# --- SOC tiers and templates (SOC report §3-1 / §3-4) ----------------------------------------

from datetime import UTC, datetime, timedelta, timezone  # noqa: E402

import pytest  # noqa: E402

from hardshell.remediate.actions import RULES  # noqa: E402
from hardshell.remediate.report import ApprovalRequest, Check, CompletionReport  # noqa: E402

JST = timezone(timedelta(hours=9), "JST")


def test_tiers_are_auto_approve_delegate_with_legacy_aliases():
    assert [t.value for t in RemediationTier] == ["auto", "approve", "delegate"]
    assert RemediationTier.PROPOSE is RemediationTier.APPROVE
    assert RemediationTier.ALERT is RemediationTier.DELEGATE
    assert RemediationTier("propose") is RemediationTier.APPROVE
    assert RemediationTier("alert") is RemediationTier.DELEGATE
    assert RemediationTier("APPROVE".lower()) is RemediationTier.APPROVE
    with pytest.raises(ValueError):
        RemediationTier("sometimes")


def test_auto_rules_are_unchanged():
    # No execution path is added: the AUTO set is exactly what ran before the SOC tiers.
    auto = {r.finding_id_pattern for r in RULES if r.tier is RemediationTier.AUTO}
    assert auto == {"SSL-EXPIRY-*", "SYS-F2B-DOWN", "SYS-AUTOUPD-OFF"}
    for rule in RULES:
        if rule.command:
            assert rule.verify and rule.rollback and rule.owner, rule.title


def test_execute_auto_never_runs_verify_or_rollback():
    import inspect

    from hardshell.remediate import runner

    source = inspect.getsource(runner.execute_auto)
    assert ".verify" not in source and ".rollback" not in source


def test_fix_dry_run_accepts_legacy_and_new_tier_names():
    finding = Finding(
        id="SYS-PKG-SEC", scanner="system", severity=Severity.HIGH, title="t", affected="a"
    )
    for tier in ("approve", "propose"):
        script = render_fix_script([finding], tiers=[RemediationTier(tier)])
        assert "[APPROVE] Apply security package updates" in script


def _report_kwargs():
    return dict(
        title="runner の古い externals を削除",
        tier=RemediationTier.AUTO,
        clusters=["runner:externals.2.338.0", "runner:_work/_update"],
        rationale="現行 externals → externals.2.339.0（symlink）、runner アイドル",
        command="rm -rf …/externals.2.338.0 …/_work/_update",
        checks=[Check(name="runner サービス", before="active", after="active")],
        expected_resolved=276,
        expected_critical=5,
        expected_high=174,
        rollback="不要（次回の自己更新で再作成される）",
        remaining=["runner:externals.2.339.0 の node24 npm 由来 12 件 → upstream 待ち"],
    )


def test_completion_report_has_every_section_of_3_4():
    report = CompletionReport(
        **_report_kwargs(),
        executed_at=datetime(2026, 12, 14, 4, 10, tzinfo=JST),
        executor="hardshell-opsd（verb: runner-prune）",
        audit="/var/log/aoifuture/hardshell-ops.log #L1234",
    )
    text = report.render()
    assert text.splitlines()[0] == (
        "### ✅ 自動修復完了: runner の古い externals を削除（SOC-A / Tier 1）"
    )
    for needle in (
        "- 実行: 2026-12-14 04:10 JST / 実行者: hardshell-opsd（verb: runner-prune）"
        " / 承認: 事前委任（Tier 1）",
        "- 対象 cluster: runner:externals.2.338.0, runner:_work/_update",
        "- 根拠: ",
        "- 実行内容: `rm -rf",
        "- 事前 / 事後の検証:\n  - runner サービス: active → active",
        "- 解消見込み: 276 件（C5 / H174）。次回 dailyで確定する",
        "- ロールバック: 不要",
        "- 監査: /var/log/aoifuture/hardshell-ops.log #L1234、commit/PR: なし",
        "- 残課題: runner:externals.2.339.0",
    ):
        assert needle in text, needle


def test_approval_request_uses_the_same_skeleton_with_plan_button_and_deadline():
    kwargs = _report_kwargs() | {"tier": RemediationTier.APPROVE, "remaining": []}
    kwargs["checks"] = [Check(name="未 push のコミット", before="0 件")]
    request = ApprovalRequest(
        **kwargs,
        requested_at=datetime(2026, 12, 14, 4, 10, tzinfo=UTC),
        requester="security-check-vps bot",
        deadline=datetime(2026, 12, 16, 4, 10, tzinfo=UTC),
        if_declined="次回 daily で再提案しない。cluster は残課題として週次レビューに載せる",
    )
    text = request.render()
    assert text.startswith("### 🟡 承認依頼: runner の古い externals を削除（SOC-B / Tier 2）")
    for needle in (
        "- 実行予定: `rm -rf",
        "- 事前の確認（実行前に再確認する）:\n  - 未 push のコミット: 0 件",
        "- 承認: Orca Item `Needs you` / 期限: 2026-12-16 04:10 UTC",
        "- 却下・期限切れの場合: 次回 daily で再提案しない",
        "- 残課題: なし",
    ):
        assert needle in text, needle
    assert "実行内容" not in text and "監査" not in text


def test_reports_need_a_cluster_and_non_negative_counts():
    kwargs = _report_kwargs() | {"clusters": []}
    with pytest.raises(ValueError):
        CompletionReport(**kwargs, executed_at=datetime.now(UTC), executor="x", audit="y")
