"""Feedback-queue generator: one redacted JSONL row per operations signal (stdlib only).

Inputs, all read-only and local:
  --scores DIR      rsi-score-YYYYMMDD.json records (scripts/rsi/score_report.py --out DIR)
  --selfeval FILE   the bot's daily self-evaluation, one JSON object per line
  --merged-prs FILE JSON list from `gh pr list --state merged --json number,title,mergedAt`,
                    or the word `gh` to run that command (read-only)
  --alerts FILE     optional Prometheus query_range response for ALERTS{alertstate="firing"}
  --repo DIR        a checkout of this repository, for the latest release tag

Every row is rebuilt by ``redact``; a row that does not pass is dropped and counted, never
written. Existing rows keep their status and first_seen. Nothing is sent anywhere: filing is
a separate step (``hardshell.feedback.filer``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from hardshell.feedback import files
from hardshell.feedback import redact as r

SCHEMA = "hardshell.feedback-queue/v0"
COMMUNITY_REPO = "0xshugo/hardshell"
BUSINESS_REPO = "0xshugo/hardshell-business"

DESTINATIONS = ("community-issue", "business-issue", "release-notes", "weekly-review")
FILABLE = ("community-issue", "business-issue")
# "filing" is written before the issue is created, so a run that dies after creating the
# issue but before saving "filed" can never create it a second time.
STATUSES = ("proposed", "held", "filing", "filed", "duplicate", "rejected", "released")
STATUSES_BY_DESTINATION = {
    "community-issue": frozenset({"proposed", "filing", "filed", "duplicate", "rejected"}),
    "business-issue": frozenset({"proposed", "filing", "filed", "duplicate", "rejected"}),
    "release-notes": frozenset({"held", "released", "rejected"}),
    "weekly-review": frozenset({"held", "rejected"}),
}
LABELS = ("ops-origin", "missed-detection", "install-friction")
SIGNALS = (
    "chronic_alert",
    "case_reversal",
    "scanner_silent_failure",
    "ai_unavailable",
    "missed_proactive",
    "owner_burden",
    "install_friction",
    "unreleased_fix",
)
SEVERITIES = ("critical", "warning", "info", "none")

# Where each signal goes, fixed in code. A queue row whose destination or labels differ is
# rejected (``check_row``): editing the queue cannot send a row to another repository.
# Anything that shows the live security posture of the host (a detection blind spot, an
# unavailable AI provider, a chronic alert, the operator's stack) goes only to the private
# business repository. The public repository gets generic product defects only: rule logic
# (case reversals) and install friction (repeated merged fixes).
ROUTES: dict[str, tuple[str, tuple[str, ...]]] = {
    "chronic_alert": ("business-issue", ("ops-origin",)),
    "case_reversal": ("community-issue", ("ops-origin",)),
    "scanner_silent_failure": ("business-issue", ("ops-origin", "missed-detection")),
    "ai_unavailable": ("business-issue", ("ops-origin",)),
    "missed_proactive": ("weekly-review", ()),
    "owner_burden": ("business-issue", ("ops-origin",)),
    "install_friction": ("community-issue", ("ops-origin", "install-friction")),
    "unreleased_fix": ("release-notes", ()),
}
# A public issue is filed no earlier than PUBLIC_DELAY_DAYS after first_seen, unless the
# signal itself is made of merged fixes (then the fix is already public).
PUBLIC_DELAY_DAYS = 7
FIX_MERGED_SIGNALS = frozenset({"install_friction"})

HISTORY_DAYS = 30
CHRONIC_EPISODES_7D = 3  # spec section 1.4: three or more times in seven days
CHRONIC_SECONDS = 72 * 3600
ALERT_WINDOW_DAYS = 7
AI_READY_FLOOR = 0.5
FRICTION_WINDOW_DAYS = 14
FRICTION_MIN_FIXES = 3
FRICTION_SCOPES = frozenset(
    {"install", "opsd", "opsq", "share", "monitoring", "executor", "broker"}
)
SELFEVAL_DAYS = 7
SCORE_NAME = re.compile(r"rsi-score-(\d{8})\.json")
COMMIT_RE = re.compile(r"(?P<type>[a-z]+)(?:\((?P<scope>[a-z0-9-]+)\))?!?: ")
TAG_RE = re.compile(r"v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")

# --- row format --------------------------------------------------------------------------------

EVIDENCE_SPEC = r.obj(
    {
        "alertname": r.alert_name,
        "severity": r.enum(*SEVERITIES),
        "episodes_7d": r.count,
        "firing_hours_7d": r.days,  # hours, same bounds
        "reason": r.reason_code,
        "reversed": r.count,
        "flagged": r.count,
        "scanner": r.scanner,
        "mode": r.enum("daily", "weekly"),
        "previous": r.count,
        "current": r.count,
        "provider": r.ai_provider,
        "ready_share_7d": r.rate,
        "runs_7d": r.count,
        "missed": r.count,
        "month": r.enum(*(f"{y}-{m:02d}" for y in range(2026, 2036) for m in range(1, 13))),
        "manual": r.count,
        "asks": r.count,
        "asks_unneeded": r.count,
        "roundtrips_3plus": r.count,
        "days_recorded": r.count,
        "scope": r.scope,
        "prs": r.list_of(r.issue_number, 20),
        "pr": r.issue_number,
        "merged": r.iso_date,
    },
    optional=(
        "alertname",
        "severity",
        "episodes_7d",
        "firing_hours_7d",
        "reason",
        "reversed",
        "flagged",
        "scanner",
        "mode",
        "previous",
        "current",
        "provider",
        "ready_share_7d",
        "runs_7d",
        "missed",
        "month",
        "manual",
        "asks",
        "asks_unneeded",
        "roundtrips_3plus",
        "days_recorded",
        "scope",
        "prs",
        "pr",
        "merged",
    ),
)

ISSUE_SPEC = r.obj({"repo": r.enum("community", "business"), "number": r.issue_number})


def _text(max_len: int) -> r.Validator:
    def check(value: Any, path: str) -> str:
        if not isinstance(value, str) or not 0 < len(value) <= max_len:
            raise r.RedactionError(f"untrusted_export:{path}:text")
        return r.check_text(value)

    return check


ROW_SPEC = r.obj(
    {
        "schema": r.enum(SCHEMA),
        "dedupe_key": r.dedupe_key,
        "signal": r.enum(*SIGNALS),
        "first_seen": r.iso_date,
        "last_seen": r.iso_date,
        "proposed_destination": r.enum(*DESTINATIONS),
        "labels": r.list_of(r.enum(*LABELS), 3),
        "title": _text(120),
        "redacted_summary": _text(2000),
        "status": r.enum(*STATUSES),
        "evidence": EVIDENCE_SPEC,
        "issue": r.nullable(ISSUE_SPEC),
        "filed_at": r.nullable(r.iso_date),
    }
)

# Templates: the only words a row can carry besides validated values.
TEMPLATES: dict[str, tuple[str, str, dict[str, r.Validator]]] = {
    "chronic_alert": (
        "Chronic alert: {alertname}",
        "{alertname} ({severity}) fired {episodes_7d} times in 7 days, {firing_hours_7d} h in "
        "total, on a host that runs HardShell. An alert this frequent is either a rule defect "
        "(fix in this repository) or needs a host-specific runbook step. Source: ALERTS history.",
        {
            "alertname": r.alert_name,
            "severity": r.enum(*SEVERITIES),
            "episodes_7d": r.count,
            "firing_hours_7d": r.days,
        },
    ),
    "case_reversal": (
        "Early-warning cases reversed to not_affected: {reason}",
        "{reversed} of {flagged} flagged early-warning cases moved to not_affected within 7 days "
        "with reason {reason}. A reversal means the first classification was too broad; the "
        "rule behind it may need more evidence before flagging. Source: case-status history.",
        {"reason": r.reason_code, "reversed": r.count, "flagged": r.count},
    ),
    "scanner_silent_failure": (
        "Possible silent scanner failure: {scanner}",
        "{scanner} reported ok in the {mode} scan with {current} findings after {previous} in "
        "the previous report where it ran ok. A drop to zero or by more than 90% with an ok "
        "status can hide a failed database or feed. Source: scanner_status and finding counts.",
        {
            "scanner": r.scanner,
            "mode": r.enum("daily", "weekly"),
            "previous": r.count,
            "current": r.count,
        },
    ),
    "ai_unavailable": (
        "AI triage provider {provider} ready in {ready_share_7d} of watch runs",
        "The {provider} triage provider was ready in a share of {ready_share_7d} of {runs_7d} "
        "watch runs over 7 days. Detection and case classification continue without AI, but "
        "the advisory review is missing for those runs. Source: hardshell_watch_ai_ready.",
        {"provider": r.ai_provider, "ready_share_7d": r.rate, "runs_7d": r.count},
    ),
    "missed_proactive": (
        "Operator found {missed} item(s) before the bot",
        "On days recorded in the self-evaluation, the operator pointed out {missed} item(s) the "
        "bot should have found first. Details stay on the host; the weekly review decides "
        "whether a detection rule or a check list changes.",
        {"missed": r.count},
    ),
    "owner_burden": (
        "Owner burden {month}: {manual} manual steps, {asks} decision requests",
        "Over {days_recorded} recorded days in {month}: {manual} manual steps for the owner, "
        "{asks} decision requests ({asks_unneeded} of them unneeded) and {roundtrips_3plus} "
        "confirmations that took three or more round trips. Requirement input for one-tap "
        "approval and digest notifications. Counts only.",
        {
            "month": r.enum(*(f"{y}-{m:02d}" for y in range(2026, 2036) for m in range(1, 13))),
            "manual": r.count,
            "asks": r.count,
            "asks_unneeded": r.count,
            "roundtrips_3plus": r.count,
            "days_recorded": r.count,
        },
    ),
    "install_friction": (
        "Repeated fixes to {scope} in {window} days",
        "{count} fix pull requests touched {scope} within {window} days: {prs}. Repeated fixes "
        "to installation or update tooling point to friction that a first-time operator will "
        "also hit.",
        {
            "scope": r.scope,
            "count": r.count,
            "window": r.count,
            "prs": r.list_of(r.issue_number, 20),
        },
    ),
    "unreleased_fix": (
        "Merged fix #{pr}",
        "Fix #{pr} was merged on {merged}. The row's status says whether a release tag "
        "contains it yet (held: not yet, released: yes).",
        {"pr": r.issue_number, "merged": r.iso_date},
    ),
}


@dataclass
class Signal:
    signal: str
    key_parts: tuple[str, ...]
    seen: str  # ISO date (JST)
    fields: dict[str, Any]
    evidence: dict[str, Any]


@dataclass
class Result:
    rows: list[dict[str, Any]]
    added: int = 0
    updated: int = 0
    rejected: dict[str, int] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)


def dedupe(signal: str, parts: Iterable[str]) -> str:
    return hashlib.sha256("|".join((signal, *parts)).encode()).hexdigest()[:12]


def template_fields(signal: str, evidence: dict[str, Any]) -> dict[str, Any]:
    """The template values of a signal, derived only from its validated evidence."""
    if signal == "install_friction":
        prs = r.list_of(r.issue_number, 20)(evidence.get("prs"), "evidence.prs")
        return {
            "scope": evidence.get("scope"),
            "count": len(prs),
            "window": FRICTION_WINDOW_DAYS,
            "prs": [f"#{n}" for n in prs],
        }
    return dict(evidence)


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (str(k), *_strings(v))]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _strings(v)]
    return [str(value)]


def route(signal: str, evidence: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Destination and labels of a signal: the fixed ``ROUTES`` entry, except that a public
    signal whose evidence names the operator's stack goes to the business repository."""
    destination, labels = ROUTES[signal]
    if destination == "community-issue" and not r.is_public_safe(" ".join(_strings(evidence))):
        destination = "business-issue"
    return destination, labels


def public_ready(row: dict[str, Any], today: str) -> bool:
    """True once a public row may be filed: its fix is merged, or 7 days have passed."""
    if row["signal"] in FIX_MERGED_SIGNALS:
        return True
    ready = date.fromisoformat(row["first_seen"]) + timedelta(days=PUBLIC_DELAY_DAYS)
    return today >= ready.isoformat()


def render_texts(signal: str, evidence: dict[str, Any]) -> tuple[str, str]:
    """Title and summary rendered from the fixed templates and the row's evidence.

    This is the only text a row can carry: the filer re-renders it and refuses a row whose
    stored text differs, so an edited queue cannot smuggle free text out.
    """
    title_t, body_t, spec = TEMPLATES[signal]
    fields = template_fields(signal, r.redact(evidence, EVIDENCE_SPEC, "evidence"))
    if signal == "install_friction":
        spec = {**spec, "prs": r.list_of(_pr_ref, 20)}
    title = r.render(title_t, {k: spec[k] for k in _names(title_t)}, _pick(fields, title_t))
    body = r.render(body_t, spec, fields)
    return title, body


def check_row(row: Any, path: str = "$row") -> dict[str, Any]:
    """ROW_SPEC plus: the title and summary are exactly the rendering of the evidence, the
    destination and labels are the signal's fixed route, and the status fits the
    destination. Anything else is an edited queue and the row is refused."""
    clean = r.redact(row, ROW_SPEC, path)
    destination, labels = route(clean["signal"], clean["evidence"])
    if clean["proposed_destination"] != destination or tuple(clean["labels"]) != labels:
        raise r.RedactionError(f"untrusted_export:{path}:route_not_from_signal")
    if clean["status"] not in STATUSES_BY_DESTINATION[destination]:
        raise r.RedactionError(f"untrusted_export:{path}:status_not_for_destination")
    if (clean["title"], clean["redacted_summary"]) != render_texts(
        clean["signal"], clean["evidence"]
    ):
        raise r.RedactionError(f"untrusted_export:{path}:text_not_from_template")
    return clean


def build_row(sig: Signal) -> dict[str, Any]:
    title, body = render_texts(sig.signal, sig.evidence)
    destination, labels = route(sig.signal, sig.evidence)
    status = "proposed" if destination in FILABLE else "held"
    row = {
        "schema": SCHEMA,
        "dedupe_key": dedupe(sig.signal, sig.key_parts),
        "signal": sig.signal,
        "first_seen": sig.seen,
        "last_seen": sig.seen,
        "proposed_destination": destination,
        "labels": list(labels),
        "title": title,
        "redacted_summary": body,
        "status": status,
        "evidence": sig.evidence,
        "issue": None,
        "filed_at": None,
    }
    return check_row(row)


def _pr_ref(value: Any, path: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"#[0-9]{1,7}", value):
        raise r.RedactionError(f"untrusted_export:{path}:pr_ref")
    return value


def _names(template: str) -> list[str]:
    return re.findall(r"\{([a-z_0-9]+)\}", template)


def _pick(fields: dict[str, Any], template: str) -> dict[str, Any]:
    missing = [k for k in _names(template) if k not in fields]
    if missing:
        raise r.RedactionError(f"untrusted_export:$evidence.{missing[0]}:missing")
    return {k: fields[k] for k in _names(template)}


# --- sources -----------------------------------------------------------------------------------


def load_scores(directory: Path | None, now: datetime, result: Result) -> list[tuple[str, dict]]:
    """(JST date, record) of the last HISTORY_DAYS days, oldest first."""
    if directory is None:
        result.gaps.append("scores: not given")
        return []
    if not directory.is_dir():
        result.gaps.append("scores: directory missing")
        return []
    oldest = (now - timedelta(days=HISTORY_DAYS)).astimezone(files.JST).strftime("%Y%m%d")
    records = []
    for path in sorted(directory.iterdir()):
        match = SCORE_NAME.fullmatch(path.name)
        if not match or match.group(1) < oldest:
            continue
        try:
            record = files.read_json(path)
            moment = files.parse_time(record["generated_at"])
            if record.get("schema") != "hardshell.rsi-score/v0":
                raise ValueError("schema")
            records.append((files.jst_date(moment), record))
        except (OSError, ValueError, KeyError, TypeError):
            result.rejected["unreadable_score_record"] = (
                result.rejected.get("unreadable_score_record", 0) + 1
            )
    if not records:
        result.gaps.append("scores: no record in the last 30 days")
    return records


def _get(node: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _is_unknown(node: Any) -> bool:
    return not isinstance(node, dict) or node.get("value") == "unknown"


def alert_signals(day: str, volume: Any) -> list[Signal]:
    out = []
    if _is_unknown(volume):
        return out
    for group in volume.get("by_alert", []):
        try:
            episodes = int(group["episodes"])
            seconds = float(group["firing_seconds"])
            if episodes < CHRONIC_EPISODES_7D and seconds < CHRONIC_SECONDS:
                continue
            fields = {
                "alertname": group["alertname"],
                "severity": group.get("severity", "none"),
                "episodes_7d": episodes,
                "firing_hours_7d": round(seconds / 3600, 1),
            }
        except (KeyError, TypeError, ValueError):
            continue
        out.append(
            Signal(
                "chronic_alert",
                (str(fields["alertname"]),),
                day,
                fields,
                fields,
            )
        )
    return out


def score_signals(day: str, record: dict[str, Any]) -> list[Signal]:
    scores = record.get("scores", {})
    out = alert_signals(day, _get(scores, "alert_volume", "last_7d"))

    reversal = scores.get("case_reversal_rate")
    if not _is_unknown(reversal):
        flagged = reversal.get("flagged_cases", 0)
        for reason, n in (reversal.get("reversed_by_reason") or {}).items():
            if isinstance(n, int) and n > 0:
                fields = {"reason": reason, "reversed": n, "flagged": flagged}
                out.append(
                    Signal(
                        "case_reversal",
                        (str(reason),),
                        day,
                        fields,
                        fields,
                    )
                )

    silent = scores.get("scanner_silent_failure_cross_check") or {}
    for mode in ("daily", "weekly"):
        entry = silent.get(mode)
        if _is_unknown(entry):
            continue
        for suspect in entry.get("suspects", []):
            fields = {
                "scanner": suspect.get("scanner"),
                "mode": mode,
                "previous": suspect.get("previous"),
                "current": suspect.get("current"),
            }
            out.append(
                Signal(
                    "scanner_silent_failure",
                    (str(fields["scanner"]),),
                    day,
                    fields,
                    fields,
                )
            )

    ai = _get(scores, "ai_readiness_share", "last_7d")
    if not _is_unknown(ai):
        for provider, share in ai.items():
            if _is_unknown(share):
                continue
            value = share.get("share")
            if isinstance(value, int | float) and value < AI_READY_FLOOR:
                fields = {
                    "provider": provider,
                    "ready_share_7d": value,
                    "runs_7d": share.get("runs"),
                }
                out.append(
                    Signal(
                        "ai_unavailable",
                        (str(provider),),
                        day,
                        fields,
                        fields,
                    )
                )
    return out


def summarize_alerts(response: Any, now: datetime) -> dict[str, Any]:
    """by_alert from a Prometheus query_range response, counted like score_report.

    Episodes are counted per series (label set) and then summed per alert name and severity.
    """
    result = response["data"]["result"]
    step = 300
    # Only the seven days ending now: an old saved response or a longer query must not be
    # reported as recent firing.
    until = now.timestamp()
    since = until - ALERT_WINDOW_DAYS * 86400
    series_stamps = []
    for series in result:
        stamps = sorted(
            stamp
            for stamp in (float(sample[0]) for sample in series["values"])
            if since <= stamp <= until
        )
        if not stamps:
            continue
        gaps = [b - a for a, b in zip(stamps, stamps[1:], strict=False) if b > a]
        if gaps:
            step = min(step, int(min(gaps)))
        series_stamps.append((series["metric"], stamps))
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for labels, stamps in series_stamps:
        key = (labels.get("alertname", "unknown"), labels.get("severity", "none"))
        group = groups.setdefault(
            key, {"alertname": key[0], "severity": key[1], "episodes": 0, "firing_seconds": 0}
        )
        previous = None
        for stamp in stamps:
            if previous is None or stamp - previous > step * 1.5:
                group["episodes"] += 1
            previous = stamp
        group["firing_seconds"] += len(stamps) * step
    return {"by_alert": list(groups.values())}


def selfeval_signals(rows: list[Any], now: datetime) -> list[Signal]:
    out = []
    today = files.jst_date(now)
    recent_from = (now - timedelta(days=SELFEVAL_DAYS)).astimezone(files.JST).date().isoformat()
    months: dict[str, dict[str, int]] = {}
    # Misses are grouped by the ISO week they happened in, the week that keys the row, so a
    # miss never moves into another week's row as older observations leave the lookback.
    missed: dict[str, tuple[int, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        day = row.get("date")
        try:
            r.iso_date(day, "date")
        except r.RedactionError:
            continue
        if day > today:
            continue
        month = day[:7]
        tally = months.setdefault(
            month,
            {"manual": 0, "asks": 0, "asks_unneeded": 0, "roundtrips_3plus": 0, "days_recorded": 0},
        )
        tally["days_recorded"] += 1
        for key, source in (
            ("manual", "manual"),
            ("asks", "asks"),
            ("asks_unneeded", "asks_unneeded"),
            ("roundtrips_3plus", "owner_roundtrips_3plus"),
        ):
            value = row.get(source)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                tally[key] += value
        value = row.get("missed_proactive")
        if day >= recent_from and isinstance(value, int) and not isinstance(value, bool):
            if value > 0:
                iso = datetime.fromisoformat(day).isocalendar()
                week = f"{iso.year}-W{iso.week:02d}"
                # Dated by the week's latest miss, so a miss added for an earlier day of
                # the same week still refreshes the row's count.
                total, last = missed.get(week, (0, day))
                missed[week] = (total + value, max(last, day))
    this_month = today[:7]
    for month, tally in sorted(months.items()):
        # A month is reported once it is over: a running month would change every day.
        if month >= this_month or not any(tally[k] for k in ("manual", "asks", "roundtrips_3plus")):
            continue
        fields = {"month": month, **tally}
        out.append(
            Signal(
                "owner_burden",
                (month,),
                f"{month}-01",
                fields,
                fields,
            )
        )
    for week, (total, last) in sorted(missed.items()):
        fields = {"missed": total}
        out.append(
            Signal(
                "missed_proactive",
                (week,),
                last,
                fields,
                fields,
            )
        )
    return out


def pr_signals(prs: list[Any], released: set[int], now: datetime) -> list[Signal]:
    out = []
    fixes: list[tuple[datetime, int, str | None]] = []
    for pr in prs:
        try:
            number = r.issue_number(pr["number"], "pr")
            merged = files.parse_time(pr["mergedAt"])
            match = COMMIT_RE.match(str(pr["title"]))
        except (KeyError, TypeError, ValueError):
            continue
        if not match or match.group("type") != "fix":
            continue
        fixes.append((merged, number, match.group("scope")))
    for merged, number, _scope in fixes:
        if number in released:
            continue
        fields = {"pr": number, "merged": files.jst_date(merged)}
        out.append(
            Signal(
                "unreleased_fix",
                (str(number),),
                files.jst_date(merged),
                fields,
                fields,
            )
        )
    window = timedelta(days=FRICTION_WINDOW_DAYS)
    by_scope: dict[str, list[tuple[datetime, int]]] = {}
    for merged, number, scope in fixes:
        if scope in FRICTION_SCOPES and now - merged <= window:
            by_scope.setdefault(scope, []).append((merged, number))
    for scope, items in sorted(by_scope.items()):
        if len(items) < FRICTION_MIN_FIXES:
            continue
        items.sort()
        first = items[0][0]
        week = first.astimezone(files.JST).isocalendar()
        numbers = [n for _, n in items][:20]
        fields = {
            "scope": scope,
            "count": len(items),
            "window": FRICTION_WINDOW_DAYS,
            "prs": numbers,
        }
        out.append(
            Signal(
                "install_friction",
                (scope, f"{week.year}-W{week.week:02d}"),
                files.jst_date(items[-1][0]),
                fields,
                {"scope": scope, "prs": numbers},
            )
        )
    return out


def latest_release(
    repo: Path, run: Callable[..., Any] = subprocess.run
) -> tuple[str, datetime] | None:
    try:
        tags = run(
            ["git", "-C", str(repo), "tag", "--list", "v*", "--sort=-v:refname"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout.split()
        tag = next((t for t in tags if TAG_RE.fullmatch(t)), None)
        if tag is None:
            return None
        stamp = run(
            ["git", "-C", str(repo), "log", "-1", "--format=%cI", tag],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout.strip()
        return tag, files.parse_time(stamp)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def tag_contains(repo: Path, tag: str, run: Callable[..., Any] = subprocess.run):
    """``contains(oid)``: True/False by git ancestry, None when git cannot tell."""

    def contains(oid: str) -> bool | None:
        if not re.fullmatch(r"[0-9a-f]{40}", oid):
            return None
        try:
            done = run(
                ["git", "-C", str(repo), "merge-base", "--is-ancestor", oid, tag],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return {0: True, 1: False}.get(done.returncode)

    return contains


def fetch_merged_prs(run: Callable[..., Any] = subprocess.run) -> list[Any]:
    done = run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            COMMUNITY_REPO,
            "--state",
            "merged",
            "--limit",
            "200",
            "--json",
            "number,title,mergedAt,mergeCommit",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(done.stdout)


# --- merge -------------------------------------------------------------------------------------


def merge(existing: list[dict[str, Any]], signals: list[Signal], result: Result) -> None:
    by_key = {row["dedupe_key"]: row for row in existing}
    order = [row["dedupe_key"] for row in existing]
    for sig in sorted(signals, key=lambda s: s.seen):
        try:
            row = build_row(sig)
        except r.RedactionError as exc:
            reason = str(exc).rsplit(":", 1)[-1]
            name = f"{sig.signal}:{reason}"
            result.rejected[name] = result.rejected.get(name, 0) + 1
            continue
        old = by_key.get(row["dedupe_key"])
        if old is None:
            by_key[row["dedupe_key"]] = row
            order.append(row["dedupe_key"])
            result.added += 1
            continue
        old["first_seen"] = min(old["first_seen"], row["first_seen"])
        if row["last_seen"] < old["last_seen"]:
            continue
        # Same or later observation: an unfiled row takes the newest evidence (a count can
        # grow within the same week or month); a filed row keeps the text that was filed.
        changed = row["last_seen"] > old["last_seen"]
        old["last_seen"] = row["last_seen"]
        if old["status"] in ("proposed", "held") and old["evidence"] != row["evidence"]:
            old["title"] = row["title"]
            old["redacted_summary"] = row["redacted_summary"]
            old["evidence"] = row["evidence"]
            changed = True
        result.updated += changed
    result.rows = [by_key[k] for k in order]


def released_prs(
    prs: list[Any],
    release: tuple[str, datetime] | None,
    contains: Callable[[str], bool | None] | None = None,
) -> set[int]:
    """Numbers of merged PRs that the latest release tag contains.

    By ancestry when the PR's merge commit is known (``contains(oid)``); by comparing the
    merge time with the tag's commit time only when ancestry cannot be checked.
    """
    if release is None:
        return set()
    out = set()
    for pr in prs:
        try:
            number = r.issue_number(pr["number"], "pr")
            oid = (pr.get("mergeCommit") or {}).get("oid")
            inside = contains(oid) if contains and isinstance(oid, str) else None
            if inside is None:
                inside = files.parse_time(pr["mergedAt"]) <= release[1]
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if inside:
            out.add(number)
    return out


def mark_released(rows: list[dict[str, Any]], released: set[int]) -> None:
    """Held fix rows whose pull request is in the latest release tag."""
    for row in rows:
        if (
            row["signal"] == "unreleased_fix"
            and row["status"] == "held"
            and row["evidence"].get("pr") in released
        ):
            row["status"] = "released"


def generate(
    *,
    existing: list[Any],
    scores: list[tuple[str, dict]],
    selfeval: list[Any],
    prs: list[Any],
    alerts: Any | None,
    release: tuple[str, datetime] | None,
    now: datetime,
    result: Result,
    contains: Callable[[str], bool | None] | None = None,
) -> Result:
    checked = []
    for i, row in enumerate(existing):
        clean = r.redact(row, ROW_SPEC, f"$queue[{i}]")  # a bad queue stops the run
        if clean["status"] in ("proposed", "held"):
            # Unfiled rows are always derived from the evidence and the signal's fixed
            # route, never kept as stored (an edited or older queue is corrected here).
            clean["title"], clean["redacted_summary"] = render_texts(
                clean["signal"], clean["evidence"]
            )
            destination, labels = route(clean["signal"], clean["evidence"])
            clean["proposed_destination"], clean["labels"] = destination, list(labels)
            clean["status"] = "proposed" if destination in FILABLE else "held"
        checked.append(clean)
    released = released_prs(prs, release, contains)
    signals: list[Signal] = []
    for day, record in scores:
        signals.extend(score_signals(day, record))
    if alerts is not None:
        signals.extend(alert_signals(files.jst_date(now), summarize_alerts(alerts, now)))
    signals.extend(selfeval_signals(selfeval, now))
    signals.extend(pr_signals(prs, released, now))
    merge(checked, signals, result)
    mark_released(result.rows, released)
    return result


def main(argv: list[str] | None = None, *, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queue", type=Path, default=files.DEFAULT_HOME / "feedback-queue.jsonl")
    parser.add_argument("--scores", type=Path)
    parser.add_argument("--selfeval", type=Path)
    parser.add_argument("--merged-prs", help="JSON file, or 'gh' to ask GitHub (read-only)")
    parser.add_argument("--alerts", type=Path, help="Prometheus query_range JSON for ALERTS")
    parser.add_argument("--repo", type=Path, default=r.REPO_ROOT)
    parser.add_argument("--deny-terms", type=Path, default=r.DEFAULT_DENY_TERMS)
    parser.add_argument("--dry-run", action="store_true", help="print rows, do not write")
    args = parser.parse_args(argv)
    now = (now or datetime.now(UTC)).astimezone(UTC)
    result = Result(rows=[])
    try:
        r.use_deny_terms(r.load_deny_terms(args.deny_terms))
        queue = files.check_out_path(args.queue)
        with files.locked(queue):
            existing = files.read_jsonl(queue)
            scores = load_scores(args.scores, now, result)
            selfeval = files.read_jsonl(args.selfeval) if args.selfeval else []
            if not args.selfeval:
                result.gaps.append("selfeval: not given")
            if args.merged_prs == "gh":
                prs = fetch_merged_prs()
            elif args.merged_prs:
                prs = files.read_json(Path(args.merged_prs))
            else:
                prs = []
                result.gaps.append("merged PRs: not given")
            alerts = files.read_json(args.alerts) if args.alerts else None
            release = latest_release(args.repo)
            if release is None:
                result.gaps.append("release tag: none found")
            generate(
                contains=tag_contains(args.repo, release[0]) if release else None,
                existing=existing,
                scores=scores,
                selfeval=selfeval,
                prs=prs,
                alerts=alerts,
                release=release,
                now=now,
                result=result,
            )
            if args.dry_run:
                for row in result.rows:
                    print(json.dumps(row, ensure_ascii=False, sort_keys=True))
            else:
                files.write_jsonl(queue, result.rows)
    except r.RedactionError as exc:
        print(
            f"feedback-queue: existing queue failed validation, not rewritten: "
            f"{files.scrub_paths(exc)}",
            file=sys.stderr,
        )
        return 3
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"feedback-queue: {files.scrub_paths(exc)}", file=sys.stderr)
        return 2
    summary = {
        "rows": len(result.rows),
        "added": result.added,
        "updated": result.updated,
        "rejected": result.rejected,
        "gaps": result.gaps,
        "written": not args.dry_run,
    }
    print(json.dumps(summary, sort_keys=True), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
