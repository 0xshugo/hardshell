"""Remediation clusters: group findings by the place one fix closes them.

A daily host scan carries thousands of package findings, but they live under a few dozen
roots (an old runner ``externals`` directory, an nvm version, a worktree's ``node_modules``).
Deleting or updating that root closes every finding under it, so the root is the unit to
track, alert on and remediate (SOC design report ``soc-autoremediation-20261213`` §3-3).

:func:`location_root` maps a finding's location to that root. :func:`cluster_id` adds the
image for container findings and a fallback for findings without a path. The rules are tried
in order and the first match wins; the table in §3-3 is the source.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from hardshell.models import Finding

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
