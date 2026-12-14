"""Abstract scanner protocol."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from hardshell.config import ScanConfig
from hardshell.models import Finding


class ScanIncompleteError(RuntimeError):
    """A scanner covered only part of its target.

    The scanner is recorded as failed, and ``findings`` (what it did see) stay in the report.
    """

    def __init__(self, reason: str, findings: list[Finding]):
        super().__init__(reason)
        self.findings = findings


@runtime_checkable
class Scanner(Protocol):
    name: str

    @staticmethod
    def is_available() -> bool:
        """Check if the scanner binary/prerequisites exist."""
        ...

    async def scan(self, config: ScanConfig) -> list[Finding]:
        """Run scan and return unified findings."""
        ...
