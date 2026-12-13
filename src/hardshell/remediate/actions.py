"""Remediation action definitions and tier classification.

Tiers follow the SOC design (report ``soc-autoremediation-20261213`` §3-1):

- ``AUTO`` (SOC-A): reversible or loss-free, verified by machine, allowlisted. Runs, then
  reports. Only these are ever executed (``hardshell fix --execute``), as before.
- ``APPROVE`` (SOC-B): one-click approval (Orca ``Needs you``), then run. Formerly PROPOSE.
- ``DELEGATE`` (SOC-C): never automated; filed with the owner. Formerly ALERT.

``PROPOSE`` / ``ALERT`` stay as enum aliases, and the old values ``"propose"`` / ``"alert"``
still parse, so existing callers and ``--tier propose`` keep working.

Each action may carry ``verify`` (a check whose exit code 0 means fixed), ``rollback``,
``owner`` and ``cluster_pattern`` (a key of ``operations/remediation/clusters.yaml``). They are
descriptive: nothing runs ``verify`` or ``rollback`` yet, and no execution path is added here.
"""

from __future__ import annotations

import fnmatch
from enum import StrEnum

from pydantic import BaseModel

from hardshell.models import Severity


class RemediationTier(StrEnum):
    AUTO = "auto"  # SOC-A: execute, then send a completion report
    APPROVE = "approve"  # SOC-B: one-click approval, then execute
    DELEGATE = "delegate"  # SOC-C: file with the owner only, never automated
    # Former names (aliases of the members above).
    PROPOSE = "approve"
    ALERT = "delegate"

    @classmethod
    def _missing_(cls, value: object) -> RemediationTier | None:
        legacy = {"propose": cls.APPROVE, "alert": cls.DELEGATE}
        return legacy.get(str(value).lower()) if isinstance(value, str) else None


class RemediationAction(BaseModel):
    finding_id_pattern: str
    tier: RemediationTier
    title: str
    command: str | None = None
    description: str = ""
    requires_reboot: bool = False
    maintenance_window_only: bool = False
    min_severity: Severity | None = None
    # SOC fields (descriptive; nothing executes verify / rollback yet).
    verify: str | None = None  # post-check: exit code 0 means the finding is fixed
    rollback: str | None = None  # how to undo, or why nothing is needed
    owner: str | None = None  # root / runner / user:<name> / product:<repo> / image
    cluster_pattern: str | None = None  # key in operations/remediation/clusters.yaml

    def matches(self, finding_id: str, severity: Severity | None = None) -> bool:
        if not fnmatch.fnmatch(finding_id, self.finding_id_pattern):
            return False
        if self.min_severity is not None and severity is not None:
            return severity.weight >= self.min_severity.weight
        return True


# Ordered: first match wins
RULES: list[RemediationAction] = [
    # AUTO — safe, idempotent, no service interruption
    RemediationAction(
        finding_id_pattern="SSL-EXPIRY-*",
        tier=RemediationTier.AUTO,
        title="Renew SSL certificate",
        command="certbot renew --quiet --deploy-hook 'docker kill --signal=HUP factory-nginx'",
        description="Renew expired/expiring Let's Encrypt certificate and reload nginx.",
        min_severity=Severity.MEDIUM,
        verify="certbot certificates (the certificate expires in more than 30 days)",
        rollback="None needed: the previous certificate stays in /etc/letsencrypt/archive.",
        owner="root",
    ),
    RemediationAction(
        finding_id_pattern="SYS-F2B-DOWN",
        tier=RemediationTier.AUTO,
        title="Restart fail2ban",
        command="systemctl restart fail2ban",
        description="Restart fail2ban service to restore brute-force protection.",
        verify="systemctl is-active fail2ban",
        rollback="None needed (restart only).",
        owner="root",
    ),
    RemediationAction(
        finding_id_pattern="SYS-AUTOUPD-OFF",
        tier=RemediationTier.AUTO,
        title="Enable unattended-upgrades",
        command="systemctl enable --now unattended-upgrades",
        description="Ensure automatic security updates are running.",
        verify="systemctl is-active unattended-upgrades",
        rollback="systemctl disable --now unattended-upgrades",
        owner="root",
    ),
    RemediationAction(
        finding_id_pattern="SYS-F2B-MISSING",
        tier=RemediationTier.APPROVE,
        title="Install fail2ban",
        command="apt-get install -y fail2ban && systemctl enable --now fail2ban",
        description="Install fail2ban to protect against brute-force attacks.",
        verify="systemctl is-active fail2ban",
        rollback="apt-get remove fail2ban",
        owner="root",
    ),
    # APPROVE — service restart or package upgrade (maintenance window preferred)
    RemediationAction(
        finding_id_pattern="SYS-PKG-SEC",
        tier=RemediationTier.APPROVE,
        title="Apply security package updates",
        command="DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
        description="Apply pending OS security updates.",
        maintenance_window_only=True,
        verify="apt list --upgradable shows no security updates",
        rollback="apt-get install <package>=<previous version> per package",
        owner="apt",
        cluster_pattern="os-packages",
    ),
    # DELEGATE — human judgment required, could cause lockout or data loss
    RemediationAction(
        finding_id_pattern="SYS-DOCKER-PRIV",
        tier=RemediationTier.DELEGATE,
        title="Privileged container detected",
        description="Remove --privileged flag and use specific capabilities instead.",
    ),
    RemediationAction(
        finding_id_pattern="SYS-SSH-*",
        tier=RemediationTier.DELEGATE,
        title="SSH configuration issue",
        description="SSH changes require careful review to avoid lockout.",
    ),
    RemediationAction(
        finding_id_pattern="SYS-FW-INACTIVE",
        tier=RemediationTier.DELEGATE,
        title="Firewall is inactive",
        description="Enable firewall after reviewing current open ports.",
    ),
]


def get_rule(finding_id: str, severity: Severity | None = None) -> RemediationAction | None:
    for rule in RULES:
        if rule.matches(finding_id, severity=severity):
            return rule
    return None
