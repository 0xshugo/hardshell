"""Unified data models for scan findings and results."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> float:
        return {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 0.0,
        }[self]


class Finding(BaseModel):
    """A single security finding from any scanner."""

    id: str = Field(description="CVE-ID or scanner-specific identifier")
    scanner: str = Field(description="Scanner that produced this finding")
    severity: Severity
    title: str
    description: str = ""
    affected: str = Field(description="Affected package, image, config, etc.")
    current_version: str | None = None
    fixed_version: str | None = None
    remediation: str | None = None
    location: str | None = Field(
        default=None,
        description="Where the affected package lives (e.g. trivy Target / package path)",
    )
    metadata: dict[str, object] = Field(
        default_factory=dict,
        description="Scanner-specific context (e.g. image ref, image ID, container names)",
    )

    # CTI enrichment (populated by intel modules)
    epss_score: float | None = None
    epss_percentile: float | None = None
    in_cisa_kev: bool = False
    has_public_exploit: bool = False

    # Scoring (populated by scorer)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)

    @property
    def is_cve(self) -> bool:
        return self.id.startswith("CVE-")


class AssetType(StrEnum):
    """Asset classes relevant to AI-agent security posture."""

    AGENT = "agent"
    TOOL = "tool"
    MCP_SERVER = "mcp_server"
    MEMORY = "memory"
    RAG_CORPUS = "rag_corpus"
    CREDENTIAL = "credential"
    POLICY = "policy"


class ControlStatus(StrEnum):
    """Evaluation state for an AI-agent security control."""

    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


class Asset(BaseModel):
    """A read-only inventory item in the agent runtime surface."""

    type: AssetType
    identifier: str
    owner: str | None = None
    metadata: dict[str, object] = Field(default_factory=dict)

    @property
    def stable_key(self) -> str:
        return f"{self.type.value}:{self.identifier}"


class Evidence(BaseModel):
    """Observed evidence for a posture decision.

    Evidence is intentionally descriptive and read-only: it records where a value
    came from, not instructions for changing that source.
    """

    source: str
    locator: str
    observed_value: object | None = None


class AgentFinding(BaseModel):
    """AI-agent security finding with requirement/control/threat traceability."""

    id: str
    severity: Severity
    title: str
    asset: Asset
    control_id: str
    threat_id: str
    requirement_id: str
    description: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str | None = None

    def to_finding(self, scanner: str) -> Finding:
        trace = (
            f"requirement={self.requirement_id}; control={self.control_id}; threat={self.threat_id}"
        )
        description = trace if not self.description else f"{self.description}\n\n{trace}"
        return Finding(
            id=self.id,
            scanner=scanner,
            severity=self.severity,
            title=self.title,
            description=description,
            affected=self.asset.stable_key,
            remediation=self.remediation,
        )


class PostureState(BaseModel):
    """Point-in-time read-only posture snapshot for agent security controls."""

    assets: list[Asset] = Field(default_factory=list)
    controls: dict[str, ControlStatus] = Field(default_factory=dict)
    findings: list[AgentFinding] = Field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {
            "assets": len(self.assets),
            "controls_pass": self._count_controls(ControlStatus.PASS),
            "controls_fail": self._count_controls(ControlStatus.FAIL),
            "controls_unknown": self._count_controls(ControlStatus.UNKNOWN),
        }

    def _count_controls(self, expected: ControlStatus) -> int:
        return sum(1 for status in self.controls.values() if status == expected)


class ScanSummary(BaseModel):
    """Aggregate counts by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> ScanSummary:
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return cls(
            critical=counts.get("critical", 0),
            high=counts.get("high", 0),
            medium=counts.get("medium", 0),
            low=counts.get("low", 0),
            info=counts.get("info", 0),
            total=len(findings),
        )


# Scanners that look for known vulnerabilities.
VULNERABILITY_SCANNERS = frozenset({"trivy", "trivy-image", "grype"})

# The ones that look at the packages of the host itself. Without one of them, "0 vulnerabilities"
# and "0 exploited" say nothing: ``system`` checks settings and ``trivy-image`` containers only.
HOST_VULNERABILITY_SCANNERS = frozenset({"trivy", "grype"})

# ``Finding.metadata`` key of a vulnerability whose severity the scanner did not know. It is shown
# as info, but it may be critical, so it leaves "0 critical" unverified.
SEVERITY_UNKNOWN = "severity_unknown"

# ``Finding.metadata`` key: the CVE ids that grype itself relates to a finding whose own id is not
# one (GHSA, GO, ...). CISA KEV lists CVE ids only, so these are what can be matched against it.
RELATED_CVES = "related_cves"

# Keys of ``ScanResult.allowlisted``. ``unknown`` is a vulnerability without a known severity.
ALLOWLISTED_COUNTS = (*(severity.value for severity in Severity), "unknown", "in_cisa_kev")


def count_allowlisted(findings: list[Finding]) -> dict[str, int]:
    """What the allowlist took out of a report, as numbers only."""
    counts = dict.fromkeys(ALLOWLISTED_COUNTS, 0)
    for finding in findings:
        unknown = SEVERITY_UNKNOWN in finding.metadata
        counts["unknown" if unknown else finding.severity.value] += 1
        counts["in_cisa_kev"] += finding.in_cisa_kev
    return counts


def scanner_outcomes(status: object, evidence: object = None) -> tuple[set[str], set[str]]:
    """``(completed, incomplete)`` scanner names of a scan report.

    Ending without an error is not evidence that a scanner looked at its whole target. Only
    ``scanner_evidence[name]["coverage"] == "complete"`` is, and the scanner writes that word
    after it saw proof in its own output. ``none`` (there was nothing to check) counts as neither;
    ``partial``, any other value and no word at all count as incomplete.
    """
    completed: set[str] = set()
    incomplete: set[str] = set()
    evidence = evidence if isinstance(evidence, dict) else {}
    for name, state in status.items() if isinstance(status, dict) else ():
        own = evidence.get(name)
        coverage = own.get("coverage") if isinstance(own, dict) else None
        if state == "ok" and coverage == "complete":
            completed.add(name)
        elif state != "ok" or coverage != "none":
            incomplete.add(name)
    return completed, incomplete


class ScanResult(BaseModel):
    """Complete result of a hardshell scan run."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    hostname: str = ""
    os_info: str = ""
    scanners_used: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    llm_analysis: str | None = None
    status: str = "legacy_unverified"
    scanner_status: dict[str, str] = Field(default_factory=dict)
    scanner_evidence: dict[str, dict[str, object]] = Field(default_factory=dict)
    kev_checked: bool = Field(
        default=False,
        description=(
            "trivy or grype checked all OS packages of the host, and every vulnerability found "
            "has a CVE id that was matched against a valid CISA KEV catalog (--enrich)"
        ),
    )
    allowlisted: dict[str, int] | None = Field(
        default=None,
        description=(
            "how many findings the allowlist took out of this report, by severity, and how many "
            "of them are in the CISA KEV catalog; null when it was not recorded"
        ),
    )

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted by risk_score descending."""
        return sorted(self.findings, key=lambda f: f.risk_score, reverse=True)
