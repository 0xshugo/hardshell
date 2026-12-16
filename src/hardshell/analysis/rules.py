"""Deterministic advice table: the primary stage of AI triage.

A pure function of the evidence already on an early-warning case: no I/O, no model, no
budget. It picks ``choice`` and ``steps`` from a fixed table and answers ``uncertain`` when
no row matches; only those cases may go to a model. The answer is advice only and never
changes a case's status, priority or severity.
"""

from __future__ import annotations

import math

REVIEW = "review"
UNCERTAIN = "uncertain"
EPSS_HIGH = 0.7  # same threshold as analysis/scorer.py
STATUSES = frozenset({"actionable", "potentially_affected", "needs_evidence"})
EXPOSURES = frozenset({"public", "local"})
CONTEXTS = frozenset(
    {"public_listener", "proxy_routed", "local_bind_behind_tunnel", "internal_only", "local_only"}
)

# Every ``reason`` token early_warning writes on an open case. A token that is not listed
# means new evidence the table was not written for, so the case is uncertain.
KNOWN_REASONS = frozenset(
    {
        "upstream_version_match",
        "vendor_backport_and_web_exposure_unverified",
        "public_http_listener",
        "vendor_backport_unverified",
        "nginx_upstream_version_in_vulnerable_range",
        "distro_backport_unverified",
        "embedded_nginx_in_non_nginx_image",
        "distro_package_unfixed",
        "local_bind_reachable_via_tunnel",
        "kev_listed",
    }
)

REBUILD = ("collect_runtime_evidence", "prepare_image_update", "request_service_approval")
# No newer package to rebuild with (or unknown): look at the vendor's patch state first.
CHECK_VENDOR = ("collect_runtime_evidence", "verify_vendor_patch", "request_service_approval")
# Added when the advisory is known to be exploited (CISA KEV) or EPSS is high.
AFTER_EXPLOIT_SIGNAL = "verify_runtime_after_update"

# (rule name, product, packaging, required reason token, vendor_backport, steps)
TABLE = (
    ("php_upstream_match", "php", None, "upstream_version_match", "unverified", REBUILD),
    (
        "nginx_official_image",
        "nginx",
        "official_image",
        "nginx_upstream_version_in_vulnerable_range",
        "n/a_official_upstream",
        REBUILD,
    ),
    (
        "nginx_embedded",
        "nginx",
        "embedded",
        "nginx_upstream_version_in_vulnerable_range",
        "unverified",
        REBUILD,
    ),
    (
        "nginx_distro_fix_available",
        "nginx",
        "embedded_distro",
        "distro_package_unfixed",
        "unfixed_fix_available",
        REBUILD,
    ),
    (
        "nginx_distro_no_fix",
        "nginx",
        "embedded_distro",
        "distro_package_unfixed",
        "unfixed_no_fix",
        CHECK_VENDOR,
    ),
    (
        "nginx_distro_unverified",
        "nginx",
        "embedded_distro",
        "distro_backport_unverified",
        "unverified",
        CHECK_VENDOR,
    ),
)


def reason_tokens(case) -> frozenset[str]:
    reason = case.get("reason")
    if not isinstance(reason, str):
        return frozenset()
    return frozenset(token.strip() for token in reason.split(";") if token.strip())


def vendor_backport(case) -> str | None:
    """Vendor patch state the evidence supports, from a fixed vocabulary; None if it says nothing.

    ``unfixed_fix_available`` / ``unfixed_no_fix``: the distro package in this image is
    listed as affected, with or without a fixed package version. ``unverified``: the
    scanner could not check backports. ``n/a_official_upstream``: official nginx image, which
    has no distro backport to verify.
    """
    tokens = reason_tokens(case)
    if case.get("product") == "nginx" and case.get("packaging") == "official_image":
        # Upstream build: the version is the effective version, there is no distro backport.
        return "n/a_official_upstream"
    if "distro_package_unfixed" in tokens:
        evidence = case.get("distro_evidence")
        rows = evidence.get("trivy_image") if isinstance(evidence, dict) else None
        if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) for r in rows):
            return None
        fixed = any(isinstance(r.get("fixed"), str) and r["fixed"] for r in rows)
        return "unfixed_fix_available" if fixed else "unfixed_no_fix"
    if tokens & {
        "distro_backport_unverified",
        "vendor_backport_unverified",
        "vendor_backport_and_web_exposure_unverified",
    }:
        return "unverified"
    return None


def web_exposure(case) -> str | None:
    """Reachability from the evidence, from a fixed vocabulary; None if unknown.

    ``public`` is a public HTTP(S) listener. ``public_listener`` means the container publishes
    some port publicly while HTTP(S) on 80/443 does not.
    """
    context = case.get("exposure_context")
    summary = context.get("summary") if isinstance(context, dict) else None
    if case.get("exposure") == "public":
        return "public"
    if summary in CONTEXTS:
        return summary
    return "local" if case.get("exposure") == "local" else None


def _exploit_signal(case) -> bool:
    epss = case.get("epss")
    high = type(epss) in (int, float) and math.isfinite(epss) and EPSS_HIGH <= epss <= 1
    return case.get("kev") is True or high


def decide(case) -> dict:
    """``{"choice", "steps", "rule"}`` for a case; ``uncertain`` has no steps."""
    tokens = reason_tokens(case)
    packaging = None
    if case.get("product") == "nginx":
        packaging = case.get("packaging")
    if (
        case.get("status") in STATUSES
        and case.get("exposure") in EXPOSURES
        and tokens <= KNOWN_REASONS
    ):
        backport = vendor_backport(case)
        for name, product, row_packaging, token, row_backport, steps in TABLE:
            if (
                case.get("product") == product
                and packaging == row_packaging
                and token in tokens
                and backport == row_backport
            ):
                steps = list(steps)
                if _exploit_signal(case):
                    steps.append(AFTER_EXPLOIT_SIGNAL)
                return {"choice": REVIEW, "steps": steps, "rule": name}
    return {"choice": UNCERTAIN, "steps": [], "rule": "no_rule"}
