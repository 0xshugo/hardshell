"""Which host operating systems trivy and grype are known to check, and until when.

Both scanners also exit 0 with no findings on a release they have no advisories for: Debian
testing, Kali and any release missing from the scanner's own end-of-support list look exactly like
a host without vulnerabilities. So only the releases listed here count. A new release stays
"unknown" until it is added, after a real scanner was seen matching its packages.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime

# Last day with public security updates, as in trivy 0.77.0 (Debian 13: end of its LTS).
# ``None``: no date here, the scanner's own end-of-support alert decides.
_SUPPORTED_UNTIL: dict[str, dict[str, date | None]] = {
    "debian": {
        "10": date(2024, 6, 30),
        "11": date(2026, 8, 14),
        "12": date(2028, 6, 10),
        "13": date(2030, 6, 30),
    },
    "ubuntu": {
        "20.04": date(2025, 5, 31),
        "22.04": date(2027, 4, 23),
        "24.04": date(2034, 3, 31),
        "25.10": date(2026, 7, 1),
        "26.04": date(2031, 5, 31),
        "26.10": date(2027, 7, 15),
    },
    "alpine": {
        "3.20": date(2026, 4, 1),
        "3.21": date(2026, 11, 1),
        "3.22": date(2027, 5, 1),
        "3.23": date(2027, 11, 1),
        "3.24": date(2028, 6, 1),
    },
    "rocky": {"8": date(2029, 5, 31), "9": date(2032, 5, 31), "10": date(2035, 5, 31)},
    "alma": {"8": date(2029, 3, 1), "9": date(2032, 5, 31), "10": date(2035, 5, 31)},
    "fedora": {"44": None},
}
_ALIASES = {"rockylinux": "rocky", "almalinux": "alma"}
# How many leading numbers name the release: Debian 13.8 is 13, Alpine 3.23.8 is 3.23.
_RELEASE_PARTS = {"ubuntu": 2, "alpine": 2}


def release(name: object, version: object) -> tuple[str, str] | None:
    """``(os, release)`` when the host's OS and release are listed here, else ``None``."""
    if not isinstance(name, str) or not isinstance(version, str):
        return None
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
        return None
    name = _ALIASES.get(name, name)
    parts = version.split(".")
    count = _RELEASE_PARTS.get(name, 1)
    if name == "ubuntu" and len(parts) != count:
        return None
    found = ".".join(parts[:count])
    return (name, found) if found in _SUPPORTED_UNTIL.get(name, {}) else None


def _today() -> date:
    return datetime.now(UTC).date()


def support_gap(name: object, version: object) -> str | None:
    """Why this OS release cannot count as checked; ``None`` when it is listed and supported."""
    known = release(name, version)
    if known is None:
        return "os_support_unknown"
    until = _SUPPORTED_UNTIL[known[0]][known[1]]
    if until is not None and _today() > until:
        return "os_out_of_support"
    return None
