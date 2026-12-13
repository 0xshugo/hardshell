"""Scanner registry — auto-discovers available scanners."""

from __future__ import annotations

from typing import TYPE_CHECKING

from hardshell.scanners.agent_registry import (
    AgentRegistryScanner,
    SecretConfigScanner,
    ToolMCPScanner,
)
from hardshell.scanners.grype import GrypeScanner
from hardshell.scanners.lynis import LynisScanner
from hardshell.scanners.nuclei import NucleiScanner
from hardshell.scanners.runtime_eol import RuntimeEolScanner
from hardshell.scanners.ssl import SslScanner
from hardshell.scanners.system import SystemScanner
from hardshell.scanners.trivy import TrivyScanner
from hardshell.scanners.trivy_image import TrivyImageScanner

if TYPE_CHECKING:
    from hardshell.scanners.base import Scanner

SCANNER_CLASSES: dict[str, type] = {
    "system": SystemScanner,
    "ssl": SslScanner,
    "agent-registry": AgentRegistryScanner,
    "tool-mcp": ToolMCPScanner,
    "secret-config": SecretConfigScanner,
    "trivy": TrivyScanner,
    "trivy-image": TrivyImageScanner,
    "runtime-eol": RuntimeEolScanner,
    "grype": GrypeScanner,
    "lynis": LynisScanner,
    "nuclei": NucleiScanner,
}


def list_available_scanners() -> list[str]:
    return [name for name, cls in SCANNER_CLASSES.items() if cls.is_available()]


def get_scanner(name: str) -> Scanner:
    cls = SCANNER_CLASSES[name]
    return cls()
