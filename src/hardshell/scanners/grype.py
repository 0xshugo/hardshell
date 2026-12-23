"""Grype vulnerability scanner wrapper.

Fails loudly: a non-zero exit, output that is not a grype JSON report, or a clean
(0 match) report from a missing/invalid/stale vulnerability DB raise ``RuntimeError``
and leave redacted ``evidence`` for ``scanner_evidence``. A clean report is only "ok"
when grype proves it matched against a current DB.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from hardshell.config import ScanConfig
from hardshell.models import SEVERITY_UNKNOWN, Finding, Severity
from hardshell.scanners.trivy import failure_evidence

SEVERITY_MAP = {
    "Critical": Severity.CRITICAL,
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Negligible": Severity.INFO,
}

# First release that says in the report when the distribution is past its end of support.
EOL_ALERTS_SINCE = (0, 106, 0)
OS_PACKAGE_TYPES = frozenset({"deb", "rpm", "apk", "alpm", "portage"})


def _parse_stamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


def db_status(report: dict) -> dict[str, object]:
    """Vulnerability DB facts from ``descriptor.db`` (grype v6 ``status`` or legacy flat)."""
    descriptor = report.get("descriptor") if isinstance(report, dict) else None
    db = descriptor.get("db") if isinstance(descriptor, dict) else None
    if not isinstance(db, dict):
        return {"present": False}
    status = db.get("status") if isinstance(db.get("status"), dict) else db
    built = _parse_stamp(status.get("built"))
    return {
        "present": True,
        "valid": status.get("valid") is not False and not status.get("error"),
        "built": built.isoformat() if built else None,
        "schema_version": status.get("schemaVersion"),
    }


def _reports_eol(report: dict) -> bool:
    descriptor = report.get("descriptor")
    version = descriptor.get("version") if isinstance(descriptor, dict) else None
    found = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version) if isinstance(version, str) else None
    return found is not None and tuple(map(int, found.groups())) >= EOL_ALERTS_SINCE


def _is_os_package_match(match: object) -> bool:
    """A match of an OS package against the advisories of its distribution."""
    if not isinstance(match, dict):
        return False
    artifact, vulnerability = match.get("artifact"), match.get("vulnerability")
    return (
        isinstance(artifact, dict)
        and str(artifact.get("type")) in OS_PACKAGE_TYPES
        and isinstance(vulnerability, dict)
        and ":distro:" in str(vulnerability.get("namespace"))
    )


def os_packages_gap(report: dict) -> str | None:
    """Why the report does not prove that the OS packages were checked; ``None`` when it does.

    Grype lists no package that had no match, and it exits 0 also when it did not recognise the
    distribution or has no advisories for it. The proof is a supported distribution plus at least
    one match (ignored ones count) of an OS package against that distribution's advisories.
    """
    distro = report.get("distro")
    if not isinstance(distro, dict) or not all(
        isinstance(distro.get(key), str) and distro[key].strip() for key in ("name", "version")
    ):
        return "os_not_detected"
    if not _reports_eol(report):
        return "os_support_unknown"
    if report.get("alertsByPackage") not in (None, [], {}):
        return "os_out_of_support"
    ignored = report.get("ignoredMatches")
    matches = report["matches"] + (ignored if isinstance(ignored, list) else [])
    if not any(_is_os_package_match(match) for match in matches):
        return "os_packages_not_checked"
    return None


def _db_proven_valid(report: dict) -> bool:
    db = report["descriptor"]["db"]
    status = db.get("status") if isinstance(db.get("status"), dict) else db
    return status.get("valid") is True


class GrypeScanner:
    name = "grype"

    def __init__(self) -> None:
        self.evidence: dict[str, object] | None = None

    @staticmethod
    def is_available() -> bool:
        return shutil.which("grype") is not None

    async def scan(self, config: ScanConfig) -> list[Finding]:
        self.evidence = None
        args = self._build_cmd(config.trivy_target)

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()

        # Without --fail-on grype exits 0 even when it finds vulnerabilities; any
        # non-zero exit (DB download/validation failure, bad target, crash) is a failure.
        if proc.returncode != 0:
            self.evidence = failure_evidence("scanner_nonzero", proc.returncode, stdout, stderr)
            raise RuntimeError("scanner_nonzero")

        db: dict[str, object] | None = None
        try:
            report = self._load(stdout.decode(errors="replace"))
            findings = self._findings(report)
            db = db_status(report)
            self._check_db(db, findings, config.grype_db_max_age_hours)
        except RuntimeError as exc:
            self.evidence = failure_evidence(str(exc), proc.returncode, stdout, stderr)
            if db is not None:
                self.evidence["db"] = db
            raise
        self.evidence = {"db": db, "matches": len(findings), "coverage": "complete"}
        gap = "target_is_not_the_host" if config.trivy_target != "/" else os_packages_gap(report)
        try:
            # With findings the report is kept, but an old DB cannot say what is missing.
            self._check_db(db, [], config.grype_db_max_age_hours)
            if not _db_proven_valid(report):
                gap = "scanner_db_unavailable"
        except RuntimeError as exc:
            gap = str(exc)
        if gap:
            self.evidence.update(coverage="partial", coverage_gap=gap)
        return findings

    def _build_cmd(self, target: str) -> list[str]:
        normalized = target
        if Path(target).exists() and not target.startswith("dir:"):
            normalized = f"dir:{target}"

        return ["grype", normalized, "-o", "json", "--quiet"]

    @staticmethod
    def _load(raw: str) -> dict:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise RuntimeError("scanner_invalid_report") from None
        if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
            raise RuntimeError("scanner_invalid_report")
        return data

    @staticmethod
    def _check_db(
        db: dict, findings: list[Finding], max_age_hours: int, now: datetime | None = None
    ) -> None:
        """0 matches only counts as clean against a present, valid, recent DB."""
        if findings:
            return
        if not db.get("present") or not db.get("valid"):
            raise RuntimeError("scanner_db_unavailable")
        built = _parse_stamp(db.get("built"))
        now = now or datetime.now(UTC)
        if built is None or (now - built).total_seconds() > max_age_hours * 3600:
            raise RuntimeError("scanner_db_stale")

    def _parse(self, raw: str) -> list[Finding]:
        return self._findings(self._load(raw))

    def _findings(self, data: dict) -> list[Finding]:
        findings: list[Finding] = []
        for match in data["matches"]:
            if not isinstance(match, dict):
                raise RuntimeError("scanner_invalid_report")
            vuln = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            cve_id = vuln.get("id", "UNKNOWN")
            sev = SEVERITY_MAP.get(str(vuln.get("severity", "Unknown")))

            fixed_versions = (vuln.get("fix") or {}).get("versions") or []
            locations = artifact.get("locations") or []
            location = None
            if locations and isinstance(locations[0], dict):
                location = locations[0].get("path")
            findings.append(
                Finding(
                    id=cve_id,
                    scanner=self.name,
                    severity=sev or Severity.INFO,
                    title=(vuln.get("description") or cve_id)[:200],
                    description=(vuln.get("description") or "")[:500],
                    affected=artifact.get("name", ""),
                    current_version=artifact.get("version"),
                    fixed_version=", ".join(fixed_versions) if fixed_versions else None,
                    location=location,
                    metadata={} if sev else {SEVERITY_UNKNOWN: True},
                )
            )

        return findings
