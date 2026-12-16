"""The route table: fixed in code, never read from a file (docs/ops/event-core.md 4.2).

A route says what the event core may do about an event: request one owner-approved tier A
verb through the ops queue, or only watch it and tell a person when judgement is needed.
The verbs and their targets are the ones ``hardshell.opsq.verbs`` already allows; the root
runner checks them again, so a route can never widen what runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from hardshell.opsq.verbs import RESTART_CONTAINERS

# Labels that tell one alert series from another for the same alert name. Others (pm2 app,
# instance, values) only describe it, so several series of one container stay one event.
KEY_LABELS = ("container", "name", "unit", "task", "mode", "job", "case")
RUNNER_RESIDUE = "RunnerResidue"  # synthetic alert name for the daily-report trigger
ACTIONABLE_ALERT = "HardshellActionableCase"
MINUTE = 60
HOUR = 3600
DAY = 86_400


@dataclass(frozen=True)
class Action:
    verb: str
    arg_label: str | None = None  # the request's single argument comes from this label

    def args(self, labels: dict[str, str]) -> list[str]:
        return [labels[self.arg_label]] if self.arg_label else []


@dataclass(frozen=True)
class Route:
    name: str
    action: Action | None = None
    # Follow-up of an action: look again this long after the request ran.
    verify_after: int = 15 * MINUTE
    max_attempts: int = 2
    cooldown: int = DAY  # the ops queue's own per-target cooldown
    # Notices (sent by the outbound sink): which kind once the event is old enough.
    notify_kind: str | None = None
    notify_after: int = 0
    notify_resolved: bool = True


APP_RESTART_LOOP = Route(name="app-restart-loop", action=Action("restart-container", "container"))
RUNNER_RESIDUE_ROUTE = Route(
    name="runner-residue",
    action=Action("runner-prune"),
    # Verified on the next daily report after the run; no sooner than this.
    verify_after=30 * MINUTE,
)
# One event per case_id of the shared early-warning report (core._ingest_cases).
ACTIONABLE_CASE = Route(name="actionable-case", notify_kind="approval_needed")
# The Alertmanager alert only counts cases; the cases themselves are followed above.
ACTIONABLE_SUMMARY = Route(name="actionable-summary", notify_resolved=False)
CRITICAL = Route(name="critical", notify_kind="new_critical", notify_after=15 * MINUTE)
WARNING = Route(name="warning", notify_resolved=False)
# Registered checks (hardshell events check add): no action, notices on pass and give-up.
CHECK = Route(name="check")
ROUTES = {
    r.name: r
    for r in (
        APP_RESTART_LOOP,
        RUNNER_RESIDUE_ROUTE,
        ACTIONABLE_CASE,
        ACTIONABLE_SUMMARY,
        CRITICAL,
        WARNING,
        CHECK,
    )
}
# Alert names the core knows by name (the outbound notice may carry these, nothing else).
NAMED_ALERTS = frozenset({"AppRestartLoop", ACTIONABLE_ALERT, RUNNER_RESIDUE, "RegisteredCheck"})


def route_for(alertname: str, labels: dict[str, Any], severity: str) -> Route:
    if alertname == "AppRestartLoop" and labels.get("container") in RESTART_CONTAINERS:
        return APP_RESTART_LOOP
    if alertname == RUNNER_RESIDUE:
        return RUNNER_RESIDUE_ROUTE
    if alertname == ACTIONABLE_ALERT:
        return ACTIONABLE_CASE if labels.get("case") else ACTIONABLE_SUMMARY
    if severity == "critical":
        return CRITICAL
    return WARNING
