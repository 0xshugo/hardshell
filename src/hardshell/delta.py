"""Delta detection — compare two scan results to identify new/resolved findings.

A finding is identified by its fingerprint (:func:`finding_fingerprint`): CVE/check id,
affected package, installed version, the remediation root of its location
(:func:`hardshell.clusters.location_root`) and the image it was found in. Before 2026-12-13
the key was only ``id::affected``, so the same CVE in a second place collapsed into one
finding and a new place never counted as new (SOC report ``soc-autoremediation-20261213``
§3-2).

:func:`summarize_delta` streams two reports (a daily report is ~40 MB, a weekly one over
100 MB) and returns the JSON that ``hardshell delta`` writes and ``bin/metrics.sh`` pushes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from hardshell.clusters import cluster_id, finding_root, image_ref
from hardshell.models import Finding, ScanResult, Severity
from hardshell.report_stream import read_report

SCHEMA = "hardshell-delta/v1"
SEVERITIES = tuple(s.value for s in Severity)
# Cap on listed new findings; counts are always complete.
DEFAULT_MAX_LISTED = 2000


class DeltaResult(BaseModel):
    new_findings: list[Finding] = []
    resolved_findings: list[Finding] = []
    persisting_findings: list[Finding] = []
    prev_timestamp: datetime | None = None

    @property
    def has_new_critical_high(self) -> bool:
        return any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.new_findings)

    @property
    def new_by_severity(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {}
        for f in sorted(self.new_findings, key=lambda x: x.risk_score, reverse=True):
            result.setdefault(f.severity.value, []).append(f)
        return result


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def finding_fingerprint(finding: Finding | Mapping[str, object]) -> str:
    """sha1 of ``id | affected | current_version | location root | image ref``."""
    if isinstance(finding, Finding):
        fid, affected, version = finding.id, finding.affected, finding.current_version
        meta: Mapping[str, object] = finding.metadata
    else:
        fid = _text(finding.get("id"))
        affected = _text(finding.get("affected"))
        version = _text(finding.get("current_version"))
        raw_meta = finding.get("metadata")
        meta = raw_meta if isinstance(raw_meta, Mapping) else {}
    parts = [fid, affected, version or "", finding_root(finding) or "", image_ref(meta) or ""]
    return hashlib.sha1("|".join(parts).encode(), usedforsecurity=False).hexdigest()


def _finding_key(f: Finding) -> str:
    return finding_fingerprint(f)


def compare_results(prev_path: Path | None, current: ScanResult) -> DeltaResult:
    """Compare current scan against previous report file."""
    if prev_path is None or not prev_path.exists():
        return DeltaResult(new_findings=current.findings)

    try:
        import json

        data = json.loads(prev_path.read_text())
        prev = ScanResult.model_validate(data)
    except Exception:
        return DeltaResult(new_findings=current.findings)

    prev_keys = {_finding_key(f): f for f in prev.findings}
    curr_keys = {_finding_key(f): f for f in current.findings}

    new = [f for k, f in curr_keys.items() if k not in prev_keys]
    resolved = [f for k, f in prev_keys.items() if k not in curr_keys]
    persisting = [f for k, f in curr_keys.items() if k in prev_keys]

    return DeltaResult(
        new_findings=new,
        resolved_findings=resolved,
        persisting_findings=persisting,
        prev_timestamp=prev.timestamp,
    )


# --- streaming summary (hardshell delta / bin/metrics.sh) ---------------------------------


@dataclass
class _Index:
    """What a report contributes to a delta, one finding at a time."""

    severity: dict[str, str] = field(default_factory=dict)  # fingerprint -> severity
    scanner: dict[str, str] = field(default_factory=dict)  # fingerprint -> scanner
    kev: set[str] = field(default_factory=set)
    clusters: set[str] = field(default_factory=set)
    details: dict[str, dict[str, object]] = field(default_factory=dict)
    keep_details: bool = False

    def add(self, item: object) -> None:
        if not isinstance(item, Mapping):
            return
        fp = finding_fingerprint(item)
        sev = _text(item.get("severity"))
        sev = sev if sev in SEVERITIES else Severity.INFO.value
        cluster = cluster_id(item)
        old = self.severity.get(fp)
        # One fingerprint can appear twice (same package at two paths under one root): keep
        # the worst severity so a duplicate never hides a critical.
        if old is None or SEVERITIES.index(sev) < SEVERITIES.index(old):
            self.severity[fp] = sev
        self.scanner.setdefault(fp, _text(item.get("scanner")))
        if item.get("in_cisa_kev") is True:
            self.kev.add(fp)
        self.clusters.add(cluster)
        if self.keep_details and fp not in self.details:
            self.details[fp] = {
                "fingerprint": fp,
                "id": _text(item.get("id")),
                "scanner": _text(item.get("scanner")),
                "affected": _text(item.get("affected")),
                "current_version": item.get("current_version"),
                "fixed_version": item.get("fixed_version"),
                "location": item.get("location"),
                "cluster": cluster,
                "in_cisa_kev": item.get("in_cisa_kev") is True,
            }


def _read(path: Path, keep_details: bool) -> tuple[dict, _Index]:
    header, index = read_report(path, lambda: _Index(keep_details=keep_details), _Index.add)
    if not isinstance(header, dict):
        raise ValueError("report_not_an_object")
    return header, index


def _used_scanners(header: Mapping[str, object]) -> set[str]:
    used = header.get("scanners_used")
    names = {s for s in used if isinstance(s, str)} if isinstance(used, list) else set()
    status = header.get("scanner_status")
    if isinstance(status, Mapping):
        names |= {str(k) for k in status}
    return names


def _ok_scanners(header: Mapping[str, object]) -> set[str]:
    status = header.get("scanner_status")
    if not isinstance(status, Mapping):
        # Reports from before scanner_status: every scanner that ran counts as ok.
        used = header.get("scanners_used")
        return {s for s in used if isinstance(s, str)} if isinstance(used, list) else set()
    ok: set[str] = set()
    for name, value in status.items():
        state = value.get("status") if isinstance(value, Mapping) else value
        if state == "ok":
            ok.add(str(name))
    return ok


def _zero() -> dict[str, int]:
    return dict.fromkeys(SEVERITIES, 0)


def summarize_delta(
    current_path: Path,
    prev_path: Path | None,
    *,
    max_listed: int = DEFAULT_MAX_LISTED,
    now: datetime | None = None,
) -> dict[str, object]:
    """Compare two ``scan -f json`` reports by fingerprint.

    ``baseline_ok`` is false when there is no previous report, it cannot be read, or a
    scanner that finished ok now ran in it but did not finish ok (a partial baseline would
    turn every finding of that scanner into a "new" one). Counts are then zero and nothing is
    listed, so a missing baseline never alerts as new findings (HardshellDeltaBaselineMissing
    does). A scanner that did not run at all in the previous report is new coverage.
    A current report that cannot be read raises ``ValueError`` / ``OSError``.
    """
    header, current = _read(current_path, keep_details=True)
    out: dict[str, object] = {
        "schema": SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "current_report": current_path.name,
        "current_timestamp": header.get("timestamp"),
        "prev_report": prev_path.name if prev_path else None,
        "prev_timestamp": None,
        "baseline_ok": False,
        "baseline_reason": None,
        "counts": {
            "new": _zero(),
            "resolved": _zero(),
            "new_kev": 0,
            "new_clusters": _zero(),
            "current_unique": len(current.severity),
            "unverified_resolved": 0,
        },
        "unverified_scanners": [],
        "new_clusters": [],
        "new_findings": [],
        "new_findings_truncated": False,
    }
    if prev_path is None:
        out["baseline_reason"] = "no_previous_report"
        return out
    try:
        prev_header, prev = _read(prev_path, keep_details=False)
    except (OSError, ValueError):
        out["baseline_reason"] = "previous_report_unreadable"
        return out
    out["prev_timestamp"] = prev_header.get("timestamp")
    # A scanner that ran in the previous report but did not finish ok there: its findings
    # would all look new. A scanner that did not run at all then (newly added) is new coverage,
    # and its findings are new findings.
    missing = sorted(
        (_ok_scanners(header) & _used_scanners(prev_header)) - _ok_scanners(prev_header)
    )
    if missing:
        out["baseline_reason"] = "previous_report_partial:" + ",".join(missing)
        return out
    out["baseline_ok"] = True

    counts = out["counts"]
    assert isinstance(counts, dict)
    new_fps = [fp for fp in current.severity if fp not in prev.severity]
    for fp in new_fps:
        counts["new"][current.severity[fp]] += 1
    # A finding is resolved only if its scanner finished ok now. A scanner that failed now
    # (or did not run) leaves its findings out of the report; counting them as resolved
    # would publish an outage as remediation.
    ok_now = _ok_scanners(header)
    unverified: set[str] = set()
    for fp, sev in prev.severity.items():
        if fp in current.severity:
            continue
        scanner = prev.scanner.get(fp, "")
        if scanner in ok_now:
            counts["resolved"][sev] += 1
        else:
            counts["unverified_resolved"] += 1
            unverified.add(scanner or "unknown")
    out["unverified_scanners"] = sorted(unverified)
    # KEV now and not KEV before: a new finding in KEV, or a known one CISA just added.
    counts["new_kev"] = len(current.kev - prev.kev)

    new_cluster_sev: dict[str, dict[str, int]] = {}
    for fp, detail in current.details.items():
        cluster = str(detail["cluster"])
        if cluster in prev.clusters:
            continue
        per = new_cluster_sev.setdefault(cluster, _zero())
        per[current.severity[fp]] += 1
    for per in new_cluster_sev.values():
        for sev, n in per.items():
            if n:
                counts["new_clusters"][sev] += 1
    out["new_clusters"] = [
        {"cluster": c, "findings": sum(per.values()), "by_severity": per}
        for c, per in sorted(
            new_cluster_sev.items(),
            key=lambda kv: (-kv[1]["critical"], -kv[1]["high"], -sum(kv[1].values()), kv[0]),
        )
    ]
    listed = sorted(
        new_fps,
        key=lambda fp: (
            SEVERITIES.index(current.severity[fp]),
            str(current.details[fp]["cluster"]),
            str(current.details[fp]["id"]),
        ),
    )
    out["new_findings_truncated"] = len(listed) > max_listed
    out["new_findings"] = [
        {**current.details[fp], "severity": current.severity[fp]} for fp in listed[:max_listed]
    ]
    return out
