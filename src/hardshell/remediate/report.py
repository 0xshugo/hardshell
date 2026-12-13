"""Completion report and approval request (SOC design report §3-4).

One message per remediation. The same Markdown goes to Linear ``AOI``, the Orca item,
``scratch-log`` and Discord, so it is rendered from one model:

- :class:`CompletionReport`: an AUTO (SOC-A) action that ran: who ran it, what, the checks
  before and after, how many findings it should close, how to roll back, the audit trail.
- :class:`ApprovalRequest`: an APPROVE (SOC-B) action waiting for a click: the same skeleton
  with the planned command, the approval button, a deadline and what happens if declined.

These only render text. Nothing here executes, schedules or approves anything.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from hardshell.remediate.actions import RemediationTier

SOC_LABEL = {
    RemediationTier.AUTO: "SOC-A / Tier 1",
    RemediationTier.APPROVE: "SOC-B / Tier 2",
    RemediationTier.DELEGATE: "SOC-C",
}


class Check(BaseModel):
    """One before/after verification line (e.g. runner service: active -> active)."""

    name: str
    before: str
    after: str | None = None  # None in an approval request (not run yet)


class _Base(BaseModel):
    title: str
    tier: RemediationTier
    clusters: list[str] = Field(min_length=1)
    rationale: str  # why it is safe / needed (evidence)
    command: str
    checks: list[Check] = Field(default_factory=list)
    expected_resolved: int = Field(ge=0)
    expected_critical: int = Field(default=0, ge=0)
    expected_high: int = Field(default=0, ge=0)
    confirmed_by: str = "次回 daily"
    rollback: str
    remaining: list[str] = Field(default_factory=list)

    def _expected(self) -> str:
        parts = [f"C{self.expected_critical}"]
        if self.expected_high:
            parts.append(f"H{self.expected_high}")
        return f"{self.expected_resolved} 件（{' / '.join(parts)}）。{self.confirmed_by}で確定する"

    def _checks(self, header: str) -> list[str]:
        if not self.checks:
            return []
        lines = [f"- {header}:"]
        for c in self.checks:
            if c.after is None:
                lines.append(f"  - {c.name}: {c.before}")
            else:
                lines.append(f"  - {c.name}: {c.before} → {c.after}")
        return lines

    def _remaining(self) -> list[str]:
        if not self.remaining:
            return ["- 残課題: なし"]
        if len(self.remaining) == 1:
            return [f"- 残課題: {self.remaining[0]}"]
        return ["- 残課題:"] + [f"  - {r}" for r in self.remaining]


def _stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M %Z").strip()


class CompletionReport(_Base):
    """§3-4 completion report for an executed AUTO action."""

    executed_at: datetime
    executor: str  # e.g. "hardshell-opsd (verb: runner-prune)"
    approval: str = "事前委任（Tier 1）"
    audit: str  # e.g. "/var/log/aoifuture/hardshell-ops.log #L1234"
    change_ref: str = "なし"  # commit / PR

    def render(self) -> str:
        lines = [
            f"### ✅ 自動修復完了: {self.title}（{SOC_LABEL[self.tier]}）",
            f"- 実行: {_stamp(self.executed_at)} / 実行者: {self.executor} / 承認: {self.approval}",
            f"- 対象 cluster: {', '.join(self.clusters)}",
            f"- 根拠: {self.rationale}",
            f"- 実行内容: `{self.command}`",
            *self._checks("事前 / 事後の検証"),
            f"- 解消見込み: {self._expected()}",
            f"- ロールバック: {self.rollback}",
            f"- 監査: {self.audit}、commit/PR: {self.change_ref}",
            *self._remaining(),
        ]
        return "\n".join(lines) + "\n"


class ApprovalRequest(_Base):
    """§3-4 approval request for an APPROVE action (same skeleton, planned instead of done)."""

    requested_at: datetime
    requester: str  # e.g. "security-check-vps bot"
    approve_via: str = "Orca Item `Needs you`"
    deadline: datetime
    if_declined: str  # the alternative when the request is declined or expires

    def render(self) -> str:
        lines = [
            f"### 🟡 承認依頼: {self.title}（{SOC_LABEL[self.tier]}）",
            f"- 依頼: {_stamp(self.requested_at)} / 依頼者: {self.requester}",
            f"- 対象 cluster: {', '.join(self.clusters)}",
            f"- 根拠: {self.rationale}",
            f"- 実行予定: `{self.command}`",
            *self._checks("事前の確認（実行前に再確認する）"),
            f"- 解消見込み: {self._expected()}",
            f"- ロールバック: {self.rollback}",
            f"- 承認: {self.approve_via} / 期限: {_stamp(self.deadline)}",
            f"- 却下・期限切れの場合: {self.if_declined}",
            *self._remaining(),
        ]
        return "\n".join(lines) + "\n"
