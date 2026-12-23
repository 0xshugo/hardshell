"""Nuclei vulnerability scanner wrapper (external scan)."""

from __future__ import annotations

import asyncio
import json
import shutil
from urllib.parse import urlparse

from hardshell.config import ScanConfig
from hardshell.models import SEVERITY_UNKNOWN, Finding, Severity
from hardshell.scanners.trivy import failure_evidence

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class NucleiScanner:
    name = "nuclei"

    def __init__(self) -> None:
        self.evidence: dict[str, object] | None = None
        self._bad_lines = 0

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nuclei") is not None

    async def scan(self, config: ScanConfig) -> list[Finding]:
        self.evidence = None
        args = self._build_cmd(config.nuclei_targets)
        requested, used = len(config.nuclei_targets), args.count("-u")
        if not used:
            # Nothing was sent anywhere: zero findings must not read as clean.
            raise RuntimeError("scanner_no_targets")

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            self.evidence = failure_evidence("scanner_nonzero", proc.returncode, stdout, stderr)
            raise RuntimeError("scanner_nonzero")

        self._bad_lines = 0
        findings = self._parse(stdout.decode(errors="replace"))
        self.evidence = {
            "targets_requested": requested,
            "targets_used": used,
            "invalid_lines": self._bad_lines,
            "coverage": "complete" if used == requested and not self._bad_lines else "partial",
        }
        return findings

    def _build_cmd(self, targets: list[str]) -> list[str]:
        args = [
            "nuclei",
            "-jsonl",
            "-silent",
            "-severity",
            "medium,high,critical",
            "-timeout",
            "10",
        ]

        for target in targets:
            parsed = urlparse(target)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                continue
            args.extend(["-u", target])

        return args

    def _parse(self, raw: str) -> list[Finding]:
        findings: list[Finding] = []

        for line in raw.strip().splitlines():
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                self._bad_lines += 1
                continue

            info = data.get("info", {})
            template_id = data.get("template-id", "unknown")
            sev = SEVERITY_MAP.get(info.get("severity", "unknown"))

            # Extract CVE references if available
            refs = info.get("reference", [])
            cve_ids = [r for r in (refs or []) if r.startswith("CVE-")]
            finding_id = cve_ids[0] if cve_ids else f"NUCLEI-{template_id}"

            findings.append(
                Finding(
                    id=finding_id,
                    scanner=self.name,
                    severity=sev or Severity.INFO,
                    title=info.get("name", template_id),
                    description=info.get("description", "")[:500],
                    affected=data.get("matched-at", data.get("host", "")),
                    remediation=info.get("remediation"),
                    metadata={} if sev else {SEVERITY_UNKNOWN: True},
                )
            )

        return findings
