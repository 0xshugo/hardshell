"""Heartbeat metrics for the event core and the job timers (Pushgateway, job hardshell_jobs).

Each task pushes its own group ``/metrics/job/hardshell_jobs/task/<task>``. A PUT replaces the
group, so the last success is carried in the task's own state and pushed again every run.
``HardshellScheduleStale`` compares it with the expected interval (docs/ops/event-core.md 7).
A task that never succeeded pushes its first run time as the last success, so a first run
that fails is still seen one interval later.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

import httpx

PUSH_ENV = "HARDSHELL_PUSHGATEWAY_URL"
PUSH_JOB = "hardshell_jobs"
_TASK = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
_LABEL_VALUE = re.compile(r"^[a-z0-9_:-]{1,64}$")


def format_task_metrics(
    *,
    last_run: float,
    last_success: float,
    exit_code: int,
    expected_interval: float,
    duration: float | None = None,
    stop_switch: bool = False,
    extra: Mapping[str, Mapping[str, float]] | None = None,
) -> str:
    """Exposition text for one task. ``extra`` maps metric -> {label value: number}.

    Extra series carry a single label ``kind`` whose values are fixed codes, never input.
    """
    lines = []

    def gauge(name: str, help_text: str, value: float) -> None:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {float(value):.3f}")

    gauge("hardshell_job_last_run_timestamp_seconds", "Start of the last run.", last_run)
    gauge(
        "hardshell_job_last_success_timestamp_seconds",
        "End of the last successful run (first run time until one succeeds).",
        last_success,
    )
    gauge("hardshell_job_last_exit_code", "Exit status of the last run.", exit_code)
    gauge(
        "hardshell_job_expected_interval_seconds",
        "How often the task is scheduled to succeed.",
        expected_interval,
    )
    gauge(
        "hardshell_job_stop_switch",
        "1 while the shared ops Stop Switch is engaged.",
        int(stop_switch),
    )
    if duration is not None:
        gauge("hardshell_job_duration_seconds", "Run time of the last run.", duration)
    for name, series in sorted((extra or {}).items()):
        if not name.startswith("hardshell_events_"):
            raise ValueError(f"unexpected metric name {name}")
        lines.append(f"# TYPE {name} gauge")
        for label, value in sorted(series.items()):
            if not _LABEL_VALUE.match(label):
                raise ValueError(f"unexpected label value for {name}")
            lines.append(f'{name}{{kind="{label}"}} {float(value):.3f}')
    return "\n".join(lines) + "\n"


def push_task_metrics(
    task: str, body: str, *, url: str | None = None, transport: httpx.BaseTransport | None = None
) -> bool:
    """PUT the group for ``task``; ``False`` (never raise) when unset or unreachable."""
    if not _TASK.match(task):
        raise ValueError("bad task name")
    base = url if url is not None else os.environ.get(PUSH_ENV, "")
    if not base:
        return False
    endpoint = f"{base.strip().rstrip('/')}/metrics/job/{PUSH_JOB}/task/{task}"
    try:
        with httpx.Client(timeout=10, transport=transport, follow_redirects=False) as client:
            resp = client.put(endpoint, content=body.encode("utf-8"))
            return resp.is_success
    except httpx.HTTPError:
        return False
