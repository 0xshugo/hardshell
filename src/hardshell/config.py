"""TOML configuration loader."""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, Field, model_validator


class AllowlistEntry(BaseModel):
    finding_id: str = Field(description="Finding id, e.g. SYS-DOCKER-PRIV")
    affected: list[str] = Field(default_factory=list)
    reason: str = Field(default="")


class NotifyConfig(BaseModel):
    discord_webhook_env: str = Field(default="DISCORD_WEBHOOK_URL")
    min_severity: str = Field(default="high")
    delta_only: bool = Field(default=True)


class RemediateConfig(BaseModel):
    auto_enabled: bool = Field(default=True)
    maintenance_window: str = Field(default="02:00-05:00", description="Local time HH:MM-HH:MM")


class PhpProbeRule(BaseModel):
    """Container selector for the early-warning PHP probe (fnmatch globs)."""

    container: str | None = Field(default=None, description="Glob on the container name")
    image: str | None = Field(default=None, description="Glob on the container image ref")
    reason: str = Field(min_length=1, description="Why this container is excluded/included")

    @model_validator(mode="after")
    def _has_selector(self) -> PhpProbeRule:
        if self.container is None and self.image is None:
            raise ValueError("php probe rule needs container or image")
        return self


class EarlyWarningConfig(BaseModel):
    php_probe_exclude: list[PhpProbeRule] = Field(
        default_factory=list,
        description="Never exec php in these containers; each running one is reported as a PHP gap "
        "marked excluded, which does not change the exit code of watch",
    )
    php_probe_include: list[PhpProbeRule] = Field(
        default_factory=list,
        description="Probe php even without image metadata signals (miss = coverage gap)",
    )

    def php_policy(self) -> dict:
        return {
            "exclude": [r.model_dump() for r in self.php_probe_exclude],
            "include": [r.model_dump() for r in self.php_probe_include],
        }


DEFAULT_CONFIG_PATHS = [
    Path("hardshell.toml"),
    Path.home() / ".config" / "hardshell" / "config.toml",
    Path("/etc/hardshell/config.toml"),
]


class ScanConfig(BaseModel):
    scanners: list[str] = Field(
        default_factory=lambda: ["system"],
        description=(
            "Scanners to run (system, ssl, agent-registry, tool-mcp, "
            "secret-config, trivy, trivy-image, runtime-eol, grype, lynis, nuclei)"
        ),
    )
    enrich: bool = Field(default=False)
    analyze: bool = Field(default=False)
    format: str = Field(default="terminal")
    output: str | None = Field(default=None)

    trivy_target: str = Field(default="/")
    trivy_cache_dir: str | None = Field(
        default=None,
        description="Shared trivy --cache-dir for the trivy and trivy-image scanners "
        "(default: trivy's own, i.e. $HOME/.cache/trivy of the scanning user)",
    )
    trivy_image_timeout_seconds: int = Field(
        default=600, ge=30, description="Per-image trivy image timeout"
    )
    trivy_image_budget_seconds: int = Field(
        default=2700,
        ge=60,
        description="Overall wall-clock budget for trivy-image; unscanned images are skipped",
    )
    trivy_image_parallelism: int = Field(
        default=1,
        ge=1,
        le=2,
        description="Concurrent trivy image processes (1-2; small VPS)",
    )
    grype_db_max_age_hours: int = Field(
        default=120,
        ge=1,
        description="A grype report with 0 matches fails unless its DB was built within "
        "this many hours (grype's own default max age is 120h)",
    )
    runtime_eol_roots: list[str] = Field(
        default_factory=lambda: ["/"],
        description=(
            "Where the runtime-eol scanner looks for node binaries (find -xdev); "
            "a disk left out makes its coverage partial"
        ),
    )
    runtime_eol_cache_dir: str | None = Field(
        default=None,
        description="Cache for Node.js release data (default ~/.cache/hardshell/runtime-eol)",
    )
    runtime_eol_timeout_seconds: int = Field(
        default=300, ge=10, description="Time limit for the runtime-eol file search per root"
    )
    nuclei_targets: list[str] = Field(default_factory=list)
    ssl_cert_paths: list[str] = Field(
        default_factory=list,
        description=(
            "Explicit cert paths; if empty, auto-discovers /etc/letsencrypt/live/*/fullchain.pem"
        ),
    )
    agent_registry_paths: list[str] = Field(
        default_factory=list,
        description="Read-only JSON registry files describing AI agents, tools, and controls",
    )

    allowlist: list[AllowlistEntry] = Field(default_factory=list)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    remediate: RemediateConfig = Field(default_factory=RemediateConfig)
    early_warning: EarlyWarningConfig = Field(default_factory=EarlyWarningConfig)


def load_config(config_path: Path | None = None) -> ScanConfig:
    if config_path and config_path.exists():
        return _parse_toml(config_path)
    for path in DEFAULT_CONFIG_PATHS:
        if path.exists():
            return _parse_toml(path)
    return ScanConfig()


def _parse_toml(path: Path) -> ScanConfig:
    data = tomllib.loads(path.read_text())
    scan_data = dict(data.get("scan", {}))
    if "allowlist" in data:
        scan_data["allowlist"] = data["allowlist"]
    if "notify" in data:
        scan_data["notify"] = data["notify"]
    if "remediate" in data:
        scan_data["remediate"] = data["remediate"]
    if "early_warning" in data:
        scan_data["early_warning"] = data["early_warning"]
    return ScanConfig(**scan_data)
