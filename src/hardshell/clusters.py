"""Remediation clusters: group findings by the place one fix closes them.

A daily host scan carries thousands of package findings, but they live under a few dozen
roots (an old runner ``externals`` directory, an nvm version, a worktree's ``node_modules``).
Deleting or updating that root closes every finding under it, so the root is the unit to
track, alert on and remediate (SOC design report ``soc-autoremediation-20261213`` §3-3).

:func:`location_root` maps a finding's location to that root. :func:`cluster_id` adds the
image for container findings and a fallback for findings without a path. The rules are tried
in order and the first match wins; the table in §3-3 is the source.

:func:`summarize_clusters` groups a report by cluster, largest first, and annotates each
cluster with owner, tier, fix, verify and rollback from ``src/hardshell/clusters.yaml``
(:class:`ClusterMap`). Nothing here executes a fix.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from hardshell.models import Finding
from hardshell.report_stream import read_report

# actions-runner: an externals.<version> directory, the self-update work area, a container
# job's copy of a node runtime, or a repository checkout (_work/<repo>/<repo>).
_RUNNER = re.compile(
    r"(?:^|/)actions-runner/"
    r"(externals(?:\.[^/]+)?|bin(?:\.[^/]+)?|_work/_update|_work/__externals__/node\d+|_work/([^/_][^/]*)/\2)"
    r"(?:/|$)"
)
_NVM = re.compile(r"(?:^|/)\.nvm/versions/node/(v?[^/]+)(?:/|$)")
_BREW_CELLAR = re.compile(r"(?:^|/)linuxbrew/\.linuxbrew/Cellar/([^/]+)/[^/]+(?:/|$)")
# Global npm packages under brew's prefix belong to brew's node (B2 in §2-1).
_BREW_NODE_MODULES = re.compile(r"(?:^|/)linuxbrew/\.linuxbrew/lib/node_modules/")
_BREW_PYTHON = re.compile(r"(?:^|/)linuxbrew/\.linuxbrew/lib/(python3\.\d+)/site-packages/")
_BREW_BIN = re.compile(r"(?:^|/)linuxbrew/\.linuxbrew/bin/([^/]+)$")
_APT_NODE = re.compile(r"^/?usr/lib/node_modules/")
_IDE = re.compile(
    r"(?:^|/)\.(cursor|vscode|antigravity)-server/"
    r"(?:.*?/)?(?:Stable-|Insiders-)?([0-9a-f]{40})(?:/|$)"
)
_IDE_EXTENSION = re.compile(r"(?:^|/)\.(cursor|vscode|antigravity)-server/extensions/([^/]+)")
_WORKTREE = re.compile(r"(?:^|/)\.worktrees/([^/]+)/([^/]+)(?:/|$)")
_NODE_MODULES = re.compile(r"/?node_modules/")
_SITE_PACKAGES = re.compile(r"/lib/python3\.\d+/site-packages/|/site-packages/")
_DIST_INFO = re.compile(r"/[^/]+\.(?:dist|egg)-info/")
# trivy's OS-package target: "<hostname> (ubuntu 24.04)".
_OS_TARGET = re.compile(r"^.*\(([a-z]+ [0-9][0-9.]*)\)$")
_DIGEST = re.compile(r"@sha256:[0-9a-f]+$")


def _strip(path: str) -> str:
    return path.strip().strip("/")


def location_root(location: str | None, target_type: str | None = None) -> str | None:
    """The remediation root of a package location, or ``None`` when there is no location.

    Paths are returned without a leading slash (trivy rootfs reports them that way).
    A location that matches no rule is returned as it is (a Go binary is its own root).
    """
    if not location or not location.strip():
        return None
    loc = location.strip()
    os_target = _OS_TARGET.match(loc)
    if os_target and "/" not in loc:
        return f"os:{os_target.group(1)}"
    path = _strip(loc)
    if m := _RUNNER.search(path):
        return f"runner:{m.group(1)}"
    if m := _NVM.search(path):
        return f"nvm:{m.group(1)}"
    if m := _BREW_CELLAR.search(path):
        return f"brew:{m.group(1)}"
    if _BREW_NODE_MODULES.search(path):
        return "brew:node"
    if m := _BREW_PYTHON.search(path):
        return f"brew:{m.group(1)}"
    if m := _BREW_BIN.search(path):
        return f"brew:{m.group(1)}"
    if _APT_NODE.search(path):
        return "apt:nodejs"
    if m := _IDE.search(path):
        return f"ide:{m.group(1)}:{m.group(2)}"
    if m := _IDE_EXTENSION.search(path):
        return f"ide:{m.group(1)}:extensions/{m.group(2)}"
    if m := _WORKTREE.search(path):
        return f"worktree:{m.group(1)}/{m.group(2)}"
    if m := _NODE_MODULES.search(path):
        parent = _strip(path[: m.start()])
        return f"app:{parent}" if parent else "app:/"
    if m := _SITE_PACKAGES.search(path):
        parent = _strip(path[: m.start()])
        return f"app:{parent}" if parent else "app:/"
    if m := _DIST_INFO.search("/" + path):
        parent = _strip(path[: max(m.start() - 1, 0)])
        return f"app:{parent}" if parent else "app:/"
    if target_type in {"node-pkg", "python-pkg"} and "/" in path:
        return f"app:{path.rsplit('/', 1)[0]}"
    return path


def image_ref(metadata: Mapping[str, object] | None) -> str | None:
    """``metadata.image_ref`` without a ``@sha256:`` digest (tags are what owners update)."""
    ref = (metadata or {}).get("image_ref")
    if not isinstance(ref, str) or not ref.strip():
        return None
    return _DIGEST.sub("", ref.strip())


def _fields(finding: Finding | Mapping[str, object]) -> dict[str, object]:
    if isinstance(finding, Finding):
        return {
            "id": finding.id,
            "scanner": finding.scanner,
            "affected": finding.affected,
            "current_version": finding.current_version,
            "location": finding.location,
            "metadata": finding.metadata,
        }
    return dict(finding)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def finding_root(finding: Finding | Mapping[str, object]) -> str | None:
    """:func:`location_root` of a finding (a :class:`Finding` or a report dict)."""
    f = _fields(finding)
    meta = f.get("metadata")
    meta = meta if isinstance(meta, Mapping) else {}
    target_type = meta.get("target_type")
    return location_root(
        _text(f.get("location")) or None, target_type if isinstance(target_type, str) else None
    )


def cluster_id(finding: Finding | Mapping[str, object]) -> str:
    """The remediation cluster of a finding.

    Container image findings cluster by image (``image:<repo:tag>``): the fix is a new image.
    Findings with a location cluster by :func:`location_root`. Anything else (system checks,
    agent posture) clusters by scanner and affected asset.
    """
    f = _fields(finding)
    meta = f.get("metadata")
    meta = meta if isinstance(meta, Mapping) else {}
    if ref := image_ref(meta):
        return f"image:{ref}"
    if root := finding_root(f):
        return root
    return f"{_text(f.get('scanner')) or 'unknown'}:{_text(f.get('affected'))}"


# --- cluster map (src/hardshell/clusters.yaml) and report summary -------------------

CLUSTER_SCHEMA = "hardshell-clusters/v1"
# Shipped inside the package so a wheel / non-editable install has it (Codex review on #104).
DEFAULT_CLUSTER_MAP = Path(__file__).with_name("clusters.yaml")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_GROUP_REF = re.compile(r"\{(\d+)\}")


class ClusterTier(StrEnum):
    """SOC tiers of the design report §3-1 (same values as ``RemediationTier``)."""

    AUTO = "auto"
    APPROVE = "approve"
    DELEGATE = "delegate"


class ClusterEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    pattern: str
    owner: str
    tier: ClusterTier
    fix: str
    # Used instead of ``fix`` when no finding of the cluster has a fixed version yet.
    fix_unfixable: str | None = None
    verify: str
    rollback: str

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid pattern: {exc}") from exc
        return value

    def match(self, cluster: str) -> re.Match[str] | None:
        return re.search(self.pattern, cluster)

    def render(self, match: re.Match[str]) -> dict[str, str]:
        groups = match.groups()

        def fill(text: str) -> str:
            def sub(m: re.Match[str]) -> str:
                i = int(m.group(1))
                return (groups[i - 1] or "") if 0 < i <= len(groups) else m.group(0)

            return " ".join(_GROUP_REF.sub(sub, text).split())

        out = {
            "key": self.key,
            "owner": fill(self.owner),
            "tier": self.tier.value,
            "fix": fill(self.fix),
            "verify": fill(self.verify),
            "rollback": fill(self.rollback),
        }
        if self.fix_unfixable:
            out["fix_unfixable"] = fill(self.fix_unfixable)
        return out


class ClusterMap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1, le=1)
    clusters: list[ClusterEntry]

    @field_validator("clusters")
    @classmethod
    def _unique_keys(cls, value: list[ClusterEntry]) -> list[ClusterEntry]:
        keys = [e.key for e in value]
        dupes = sorted({k for k in keys if keys.count(k) > 1})
        if dupes:
            raise ValueError(f"duplicate cluster keys: {dupes}")
        return value

    def lookup(self, cluster: str) -> dict[str, str] | None:
        for entry in self.clusters:
            if m := entry.match(cluster):
                return entry.render(m)
        return None


def load_cluster_map(path: Path | None = None) -> ClusterMap:
    data = yaml.safe_load((path or DEFAULT_CLUSTER_MAP).read_text(encoding="utf-8"))
    return ClusterMap.model_validate(data)


@dataclass
class _ClusterCounts:
    findings: int = 0
    by_severity: dict[str, int] = field(default_factory=lambda: dict.fromkeys(_SEVERITIES, 0))
    fixable: int = 0
    kev: int = 0
    ids: Counter[str] = field(default_factory=Counter)
    scanners: set[str] = field(default_factory=set)


@dataclass
class _ClusterSink:
    clusters: dict[str, _ClusterCounts] = field(default_factory=dict)
    total: int = 0

    def add(self, item: object) -> None:
        if not isinstance(item, Mapping):
            return
        self.total += 1
        counts = self.clusters.setdefault(cluster_id(item), _ClusterCounts())
        counts.findings += 1
        sev = _text(item.get("severity"))
        counts.by_severity[sev if sev in _SEVERITIES else "info"] += 1
        if _text(item.get("fixed_version")):
            counts.fixable += 1
        if item.get("in_cisa_kev") is True:
            counts.kev += 1
        if fid := _text(item.get("id")):
            counts.ids[fid] += 1
        if scanner := _text(item.get("scanner")):
            counts.scanners.add(scanner)


def summarize_clusters(
    report_path: Path,
    cluster_map: ClusterMap,
    *,
    top: int | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Group a ``scan -f json`` report by cluster, largest first (read one finding at a time).

    Each cluster carries its counts, the most frequent ids, and the matching clusters.yaml
    entry (owner, tier, fix, verify, rollback). An unmatched cluster gets tier ``delegate``
    and owner ``unknown`` so it is never mistaken for something that may run on its own.
    """
    header, sink = read_report(report_path, _ClusterSink, _ClusterSink.add)
    if not isinstance(header, dict):
        raise ValueError("report_not_an_object")
    ordered = sorted(
        sink.clusters.items(),
        key=lambda kv: (-kv[1].findings, -kv[1].by_severity["critical"], kv[0]),
    )
    rows: list[dict[str, object]] = []
    tiers = dict.fromkeys((t.value for t in ClusterTier), 0)
    unmatched = 0
    for cid, counts in ordered:
        entry = cluster_map.lookup(cid)
        if entry is None:
            unmatched += 1
            entry = {"key": None, "owner": "unknown", "tier": ClusterTier.DELEGATE.value}
        # With no fixed version anywhere in the cluster, "upgrade" would do nothing.
        unfixable = entry.pop("fix_unfixable", None)
        if unfixable and counts.fixable == 0:
            entry["fix"] = unfixable
        tiers[str(entry["tier"])] += counts.findings
        rows.append(
            {
                "cluster": cid,
                "findings": counts.findings,
                "by_severity": counts.by_severity,
                "fixable": counts.fixable,
                "kev": counts.kev,
                "scanners": sorted(counts.scanners),
                "top_ids": [i for i, _ in counts.ids.most_common(5)],
                **entry,
            }
        )
    return {
        "schema": CLUSTER_SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "report": report_path.name,
        "report_timestamp": header.get("timestamp"),
        "findings": sink.total,
        "cluster_count": len(rows),
        "unmatched_clusters": unmatched,
        "findings_by_tier": tiers,
        "clusters": rows if top is None else rows[:top],
        "truncated": top is not None and len(rows) > top,
    }
