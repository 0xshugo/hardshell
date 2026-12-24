"""Prometheus Pushgateway exposition for hardshell-watch early-warning reports."""

from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import httpx

_CASE_STATUSES = ("actionable", "potentially_affected", "needs_evidence", "not_affected")


def _parse_timestamp(value: Any, fallback: float) -> float:
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            pass
    return fallback


def _label(value: Any) -> str:
    return re.sub(r"[^a-z0-9_:]", "_", str(value).lower())[:64]


def _count(value: Any) -> int:
    return value if type(value) is int and value >= 0 else 0


def _ai_lines(report: dict[str, Any]) -> list[str]:
    """Cost-KPI series for AI triage. Empty when the run had AI disabled.

    ``ai_run_*`` are per watch run (the Pushgateway keeps the last push); the cumulative call
    counters come from the budget ledger, which is the billing source of truth.
    """
    triage = report.get("ai_triage")
    stats = triage.get("stats") if isinstance(triage, dict) else None
    if not isinstance(stats, dict):
        return []
    lines = [
        "# HELP hardshell_watch_ai_run_events AI provider calls in the last watch run",
        "# TYPE hardshell_watch_ai_run_events gauge",
    ]
    for provider, (calls, hits, failed) in {
        "llm": ("llm_runs", "llm_cache_hits", "llm_failed"),
        "haiku": ("haiku_calls", "haiku_cache_hits", "haiku_failed"),
    }.items():
        for event, key in (("call", calls), ("cache_hit", hits), ("failed", failed)):
            lines.append(
                f'hardshell_watch_ai_run_events{{provider="{provider}",event="{event}"}} '
                f"{_count(stats.get(key))}"
            )
    lines.extend(
        [
            "# HELP hardshell_watch_ai_run_skips AI calls skipped in the last watch run, by reason",
            "# TYPE hardshell_watch_ai_run_skips gauge",
        ]
    )
    for provider in ("llm", "haiku"):
        skips = stats.get(provider + "_skips")
        for reason, n in sorted((skips if isinstance(skips, dict) else {}).items()):
            lines.append(
                f'hardshell_watch_ai_run_skips{{provider="{provider}",reason="{_label(reason)}"}} '
                f"{_count(n)}"
            )
    lines.extend(
        [
            "# HELP hardshell_watch_ai_run_failures Failed AI calls in the last watch run, "
            "by reason (timeout, http_error, refusal, parse_error)",
            "# TYPE hardshell_watch_ai_run_failures gauge",
        ]
    )
    for provider in ("llm", "haiku"):
        reasons = stats.get(provider + "_fail_reasons")
        for reason, n in sorted((reasons if isinstance(reasons, dict) else {}).items()):
            labels = f'provider="{provider}",reason="{_label(reason)}"'
            lines.append(f"hardshell_watch_ai_run_failures{{{labels}}} {_count(n)}")
    lines.extend(
        [
            "# HELP hardshell_watch_ai_run_deferrals AI reviews deferred in last run, by reason",
            "# TYPE hardshell_watch_ai_run_deferrals gauge",
        ]
    )
    deferrals = stats.get("deferrals")
    for reason, n in sorted((deferrals if isinstance(deferrals, dict) else {}).items()):
        lines.append(f'hardshell_watch_ai_run_deferrals{{reason="{_label(reason)}"}} {_count(n)}')
    lines.extend(
        [
            "# HELP hardshell_watch_ai_rules_cases Cases the deterministic table decided "
            "(review) or passed on to a model (uncertain) in the last run",
            "# TYPE hardshell_watch_ai_rules_cases gauge",
            *(
                f'hardshell_watch_ai_rules_cases{{choice="{choice}"}} '
                f"{_count(stats.get('rules_' + choice))}"
                for choice in ("review", "uncertain")
            ),
        ]
    )
    deferred = triage.get("deferred")
    lines.extend(
        [
            "# HELP hardshell_watch_ai_deferred_cases Cases without AI review in the last run",
            "# TYPE hardshell_watch_ai_deferred_cases gauge",
            f"hardshell_watch_ai_deferred_cases {len(deferred) if type(deferred) is list else 0}",
        ]
    )
    usage = report.get("ai_budget_usage")
    if isinstance(usage, list):
        lines.extend(
            [
                "# HELP hardshell_watch_ai_calls_total Provider calls reserved in the ledger",
                "# TYPE hardshell_watch_ai_calls_total counter",
            ]
        )
        for row in usage:
            if isinstance(row, dict) and row.get("provider") in ("llm", "haiku"):
                lines.append(
                    f'hardshell_watch_ai_calls_total{{provider="{row["provider"]}"}} '
                    f"{_count(row.get('calls'))}"
                )
    return lines


def _ai_ready_lines(report: dict[str, Any]) -> list[str]:
    """``hardshell_watch_ai_ready{provider}`` 1/0 per provider readiness check.

    Empty when the run had AI disabled (no ``ai_readiness``), so a non-AI run never looks
    like an outage. The Pushgateway replaces the whole metric family on each push.
    """
    readiness = report.get("ai_readiness")
    if not isinstance(readiness, dict):
        return []
    rows = [
        (_label(provider), 1 if state.get("status") == "ready" else 0)
        for provider, state in sorted(readiness.items())
        if isinstance(state, dict)
    ]
    if not rows:
        return []
    return [
        "# HELP hardshell_watch_ai_ready 1 if the AI provider passed its readiness check "
        "in the last watch run",
        "# TYPE hardshell_watch_ai_ready gauge",
        *(f'hardshell_watch_ai_ready{{provider="{p}"}} {v}' for p, v in rows),
    ]


def _ai_unavailable_lines(report: dict[str, Any]) -> list[str]:
    """``hardshell_watch_ai_unavailable{provider,reason}``: why a provider is not ready.

    A ready provider is 0 with reason="none". Every run emits the family for every provider
    because the push keeps families it does not mention: an omitted reason would linger.
    """
    readiness = report.get("ai_readiness")
    if not isinstance(readiness, dict):
        return []
    rows = []
    for provider, state in sorted(readiness.items()):
        if not isinstance(state, dict):
            continue
        ready = state.get("status") == "ready"
        reason = "none" if ready else _label(state.get("reason") or "unknown")
        rows.append(
            f'hardshell_watch_ai_unavailable{{provider="{_label(provider)}",reason="{reason}"}} '
            f"{0 if ready else 1}"
        )
    if not rows:
        return []
    return [
        "# HELP hardshell_watch_ai_unavailable 1 with the reason while the provider is not ready",
        "# TYPE hardshell_watch_ai_unavailable gauge",
        *rows,
    ]


def format_watch_metrics(
    report: dict[str, Any], *, now: float | None = None, exit_status: int | None = None
) -> str:
    """Format an early-warning report dictionary into Prometheus text exposition.

    ``exit_status`` is the exit code the watch run is about to return (0 clean, 2 feed or
    coverage gaps, 3 AI unavailable or failed); it is omitted when unknown.
    """
    now_ts = time.time() if now is None else float(now)
    cases = [c for c in (report.get("cases") or []) if isinstance(c, dict)]
    counts = {status: 0 for status in _CASE_STATUSES}
    for case in cases:
        status = str(case.get("status") or "")
        if status in counts:
            counts[status] += 1

    feed_gaps = len(report.get("feed_gaps") or [])
    # A run whose inventory failed has no coverage gaps at all, which is not "none". Leaving the
    # gauge out keeps the last measured value in the Pushgateway (POST replaces only the metrics
    # it sends), so a failed run does not read as 0 and later runs as "more than a day ago".
    coverage_gaps = report.get("coverage_gaps")
    notification = report.get("notification")
    discord_failures = 0
    if isinstance(notification, dict):
        discord_failures = int(notification.get("consecutive_failures") or 0)
        if (
            notification.get("status") in {"failed", "skipped_unconfigured"}
            and discord_failures == 0
        ):
            discord_failures = 1

    last_run_ts = _parse_timestamp(report.get("generated_at"), now_ts)

    lines = [
        "# HELP hardshell_watch_cases_total Early-warning cases by status",
        "# TYPE hardshell_watch_cases_total gauge",
    ]
    for status in _CASE_STATUSES:
        lines.append(f'hardshell_watch_cases_total{{status="{status}"}} {counts[status]}')

    lines.extend(
        [
            "# HELP hardshell_watch_feed_gaps_total Official vendor feed gaps",
            "# TYPE hardshell_watch_feed_gaps_total gauge",
            f"hardshell_watch_feed_gaps_total {feed_gaps}",
        ]
    )
    if type(coverage_gaps) is list:
        lines.extend(
            [
                "# HELP hardshell_watch_coverage_gaps_total Asset coverage gaps",
                "# TYPE hardshell_watch_coverage_gaps_total gauge",
                f"hardshell_watch_coverage_gaps_total {len(coverage_gaps)}",
            ]
        )
    lines.extend(
        [
            "# HELP hardshell_watch_discord_failures Consecutive Discord watch delivery failures",
            "# TYPE hardshell_watch_discord_failures gauge",
            f"hardshell_watch_discord_failures {discord_failures}",
            "# HELP hardshell_watch_last_run_timestamp Unix timestamp of last watch run",
            "# TYPE hardshell_watch_last_run_timestamp gauge",
            f"hardshell_watch_last_run_timestamp {last_run_ts:.0f}",
        ]
    )
    if type(exit_status) is int and exit_status >= 0:
        lines.extend(
            [
                "# HELP hardshell_watch_exit_status Exit status of the last watch run "
                "(0 clean, 2 gaps, 3 AI unavailable or failed)",
                "# TYPE hardshell_watch_exit_status gauge",
                f"hardshell_watch_exit_status {exit_status}",
            ]
        )
    lines.extend(_ai_ready_lines(report))
    lines.extend(_ai_unavailable_lines(report))
    lines.extend(_ai_lines(report))
    return "\n".join(lines) + "\n"


async def push_watch_metrics(
    report: dict[str, Any],
    pushgateway_url: str,
    *,
    timeout: float = 3.0,
    exit_status: int | None = None,
) -> bool:
    """Best-effort push of watch metrics to Prometheus Pushgateway."""
    parsed = urlparse(pushgateway_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False

    endpoint = f"{pushgateway_url.strip().rstrip('/')}/metrics/job/hardshell_watch"
    payload = format_watch_metrics(report, exit_status=exit_status)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                endpoint,
                content=payload.encode("utf-8"),
                headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
            )
            return 200 <= resp.status_code < 300
    except Exception:
        return False
