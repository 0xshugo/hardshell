"""Lynis security auditing wrapper."""

from __future__ import annotations

import asyncio
import re
import shutil
from pathlib import Path

from hardshell.config import ScanConfig
from hardshell.models import Finding, Severity


def _file_state(path: Path) -> tuple[int, int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


class LynisScanner:
    name = "lynis"

    def __init__(self) -> None:
        self.evidence: dict[str, object] | None = None

    @staticmethod
    def is_available() -> bool:
        return shutil.which("lynis") is not None

    async def scan(self, config: ScanConfig) -> list[Finding]:
        self.evidence = None
        log_path = Path("/var/log/lynis-report.dat")
        before = _file_state(log_path)

        proc = await asyncio.create_subprocess_exec(
            "lynis",
            "audit",
            "system",
            "--no-colors",
            "--quick",
            "--quiet",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.communicate()

        if proc.returncode != 0:
            raise RuntimeError("scanner_nonzero")
        if not log_path.exists():
            raise RuntimeError("scanner_missing_report")

        written = _file_state(log_path) not in (None, before)
        report = log_path.read_text(errors="replace")
        # Without root lynis writes elsewhere, and a report of an earlier run stays in place.
        if not written:
            gap = "report_not_from_this_run"
        elif "finish=true" not in report.splitlines():
            gap = "report_not_finished"
        else:
            gap = None
        self.evidence = (
            {"coverage": "partial", "coverage_gap": gap} if gap else {"coverage": "complete"}
        )
        return self._parse(report)

    def _parse(self, report: str) -> list[Finding]:
        findings: list[Finding] = []

        for line in report.splitlines():
            line = line.strip()

            # Parse warnings: warning[]=<id>|<text>|<details>|<severity>
            if line.startswith("warning[]="):
                parts = line[len("warning[]=") :].split("|")
                if len(parts) >= 2:
                    test_id = parts[0]
                    text = parts[1]
                    details = parts[2] if len(parts) > 2 else ""
                    findings.append(
                        Finding(
                            id=f"LYNIS-{test_id}",
                            scanner=self.name,
                            severity=Severity.HIGH,
                            title=text,
                            description=details,
                            affected=test_id,
                        )
                    )

            # Parse suggestions: suggestion[]=<id>|<text>|<details>|<severity>
            elif line.startswith("suggestion[]="):
                parts = line[len("suggestion[]=") :].split("|")
                if len(parts) >= 2:
                    test_id = parts[0]
                    text = parts[1]
                    details = parts[2] if len(parts) > 2 else ""
                    findings.append(
                        Finding(
                            id=f"LYNIS-{test_id}",
                            scanner=self.name,
                            severity=Severity.MEDIUM,
                            title=text,
                            description=details,
                            affected=test_id,
                            remediation=details if details else None,
                        )
                    )

        # Parse hardening index
        match = re.search(r"hardening_index=(\d+)", report)
        if match:
            index = int(match.group(1))
            severity = Severity.INFO
            if index < 50:
                severity = Severity.HIGH
            elif index < 70:
                severity = Severity.MEDIUM

            findings.append(
                Finding(
                    id="LYNIS-HARDENING-INDEX",
                    scanner=self.name,
                    severity=severity,
                    title=f"Lynis hardening index: {index}/100",
                    affected="system",
                )
            )

        return findings
