"""One tick of the event core (``hardshell events tick``, every minute from a timer).

Order of a tick (docs/ops/event-core.md section 2):

1. Stop Switch: if engaged, do nothing but the heartbeat (exit 4).
2. Ingest: Alertmanager (loopback pull) and the inbox; the daily report for runner residue;
   the shared early-warning report for actionable cases (one event per case).
3. Route new events; request the route's tier A verb through the ops queue.
4. Collect results of earlier requests; write completion reports; resolve or escalate.
5. Queue notices for what needs judgement (sent by :mod:`hardshell.eventcore.notify`).
6. Save the state atomically under a lock, then remove the consumed inbox files.

The ops queue's guards (Stop Switch, 10 per hour, 24 h per target, resource guard) are the
binding ones; everything here is courtesy on top.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from hardshell.eventcore import followup as fu
from hardshell.eventcore import notify
from hardshell.eventcore import routes as rt
from hardshell.eventcore.ingest import (
    DEFAULT_ALERTMANAGER,
    IngestError,
    fetch_alertmanager,
    read_inbox,
)
from hardshell.eventcore.metrics import format_task_metrics
from hardshell.eventcore.stopswitch import EXIT_STOPPED, stop_engaged
from hardshell.feedback.files import iso, locked, parse_time, write_atomic
from hardshell.opsq.autoremediate import (
    RETRY_REASONS,
    parse_helper_report,
    render_failure,
    render_report,
    runner_evidence,
)
from hardshell.opsq.client import (
    DEFAULT_SPOOL,
    ClientError,
    ResultNotFoundError,
    read_result,
    submit_request,
)
from hardshell.opsq.verbs import build_request

STATE_SCHEMA = "hardshell.events/v1"
DEFAULT_STATE_DIR = Path("/var/lib/hardshell-events")
DEFAULT_REPORT = Path("/var/lib/hardshell-shared/daily-latest.json")
DEFAULT_EARLY_WARNING = fu.DEFAULT_EARLY_WARNING
REQUESTER = "orca-control"
TASK = "event-core"
_CASE_ID = re.compile(r"^[0-9a-f]{8,64}$")
TICK_INTERVAL = 60  # seconds; the timer's period (the watchdog's expected interval)
RESULT_TIMEOUT = 30 * 60  # no result this long after a request -> no_result
NOT_RUN_RETRY = 10 * 60  # a request that did not run is asked again after this
NOT_RUN_MAX = 6  # ... at most this many times in a row
NOT_RUN_WINDOW = 24 * 3600  # ... or for this long, then it is given up (one notice)
COOLDOWN_MARGIN = 5 * 60  # a retry waits this much past the runner's own cooldown
COOLDOWN_RECHECK = 60 * 60  # a retry refused by the cooldown is asked again after this
SUBMIT_ERRORS_MAX = 3
REPORT_WAIT = 48 * 3600  # runner residue: wait this long for a daily report after the run
KEEP_CLOSED = 30 * 86_400
HISTORY_MAX = 50
CHRONIC_WINDOW = 7 * 86_400
CHRONIC_EPISODES = 3
CHRONIC_FIRING = 72 * 3600
OPEN_STATES = frozenset(
    {"new", "requested", "verifying", "waiting_retry", "observing", "waiting_check"}
)
CLOSED_STATES = frozenset({"resolved", "given_up"})


def _promql_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "")


def _hash(*parts: str, size: int = 12) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:size]


def event_key(alertname: str, labels: dict[str, str]) -> str:
    parts = [alertname, *(f"{k}={labels.get(k, '')}" for k in rt.KEY_LABELS)]
    return _hash(*parts)


def load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    except (OSError, ValueError) as exc:
        # A broken state file would forget open remediations: refuse rather than start over.
        raise RuntimeError(f"state file unreadable: {type(exc).__name__}") from exc
    if data and data.get("schema") != STATE_SCHEMA:
        raise RuntimeError("state file has an unknown schema")
    data["schema"] = STATE_SCHEMA
    for key, empty in (
        ("events", {}),
        ("open", {}),
        ("episodes", {}),
        ("chronic_sent", {}),
        ("outbox", []),
        ("counters", {}),
        ("heartbeat", {}),
    ):
        data.setdefault(key, empty)
    return data


@dataclass
class TickResult:
    stopped: bool = False
    ingest_ok: bool | None = None
    new_events: list[str] = field(default_factory=list)
    requested: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    given_up: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)
    sent: list[str] = field(default_factory=list)
    sink_error: bool = False
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()}


@dataclass
class EventCore:
    state_dir: Path = DEFAULT_STATE_DIR
    spool_dir: Path = DEFAULT_SPOOL
    alertmanager: str | None = DEFAULT_ALERTMANAGER
    report: Path | None = DEFAULT_REPORT
    early_warning: Path | None = DEFAULT_EARLY_WARNING
    dry_run: bool = False
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    fetch: Callable[[str], list[dict[str, Any]]] = fetch_alertmanager
    stop: Callable[[], bool] = stop_engaged
    prometheus: str = fu.DEFAULT_PROMETHEUS
    jobs_state: Path | None = None  # the job timers' outbox, sent from here
    query: Callable[[str, str], list[Any]] | None = None
    sink: notify.Sink | None = None

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def inbox(self) -> Path:
        return self.state_dir / "inbox"

    @property
    def reports(self) -> Path:
        return self.state_dir / "reports"

    # ------------------------------------------------------------------ tick
    def tick(self) -> TickResult:
        result = TickResult()
        if self.stop():
            result.stopped = True
            self._stopped_heartbeat()
            return result
        with locked(self.state_path):
            state = load_state(self.state_path)
            now = self.now()
            batch = read_inbox(self.inbox)
            polled = self._ingest_alerts(state, now, batch.alerts, result)
            self._ingest_report(state, now, result)
            self._ingest_cases(state, now, result)
            self._ingest_checks(state, now, batch.checks, result)
            if batch.rejected:
                self._count(state, "inbox_rejected", batch.rejected)
            sources = fu.Sources(
                firing=polled,
                spool=self.spool_dir,
                early_warning=self.early_warning or DEFAULT_EARLY_WARNING,
                prometheus=self.prometheus,
                query=self.query,
            )
            for event_id in list(state["open"].values()):
                if self.stop():  # checked again before anything is requested
                    result.stopped = True
                    break
                event = state["events"][event_id]
                self._guarded(state, event, now, result, self._advance, sources)
            for event in list(state["events"].values()):
                # A request whose alert cleared before its result came: still collect it.
                if event["state"] == "requested" and event.get("cleared") and not result.stopped:
                    self._guarded(state, event, now, result, self._collect)
            self._notices(state, now, result)
            if self.sink is not None and not self.dry_run and not result.stopped:
                result.sent = self.sink.flush(state, now, state["counters"])
                if self.jobs_state is not None:
                    self._flush_jobs(state, now, result)
            else:
                notify.trim_outbox(state, state["counters"])
            self._prune(state, now)
            if not self.dry_run:
                beat = state["heartbeat"]
                beat.setdefault("first_run", iso(now))
                beat["last_tick"] = iso(now)
                if result.ingest_ok is not False:
                    beat["last_success"] = iso(now)
                write_atomic(self.state_path, json.dumps(state, indent=1, sort_keys=True))
                for path in batch.consumed:
                    path.unlink(missing_ok=True)
        return result

    def _flush_jobs(self, state: dict[str, Any], now: datetime, result: TickResult) -> None:
        """The job timers only queue; their notices go out here, on the same ledger (one
        6/h, 30/day budget and one dedupe window for both outboxes)."""
        from hardshell.eventcore.jobs import flush_outbox

        assert self.sink is not None and self.jobs_state is not None
        try:
            _, sent = flush_outbox(self.jobs_state, self.sink, now, ledger=state)
        except OSError as exc:
            result.errors.append(f"jobs outbox: {type(exc).__name__}")
            return
        result.sent += sent

    def _guarded(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        result: TickResult,
        step: Callable[..., None],
        *args: Any,
    ) -> None:
        """One bad event (a value the request builder refuses, a broken record) fails alone:
        the other events advance and the state is still saved."""
        try:
            step(state, event, now, result, *args)
        except (ValueError, KeyError, TypeError) as exc:  # RequestInvalid is a ValueError
            code = getattr(exc, "code", None) or type(exc).__name__
            event["state"] = "given_up"
            event["outcome"] = f"invalid:{code}"[:64]
            event["request_id"] = None
            event.pop("cleared", None)
            self._log(event, now, f"failed in the tick ({event['outcome']})")
            self._count(state, "event_errors")
            result.errors.append(f"{event.get('id', '?')}: {event['outcome']}")
            result.given_up.append(str(event.get("id", "?")))

    def _stopped_heartbeat(self) -> None:
        """Keep a stable first-run time while stopped: the watchdog sees a stop from the start."""
        if self.dry_run:
            return
        with locked(self.state_path):
            try:
                state = load_state(self.state_path)
            except RuntimeError:
                return
            beat = state["heartbeat"]
            if "first_run" in beat:
                return
            beat["first_run"] = iso(self.now())
            write_atomic(self.state_path, json.dumps(state, indent=1, sort_keys=True))

    # --------------------------------------------------------------- ingest
    def _ingest_alerts(
        self, state: dict[str, Any], now: datetime, inbox_alerts: list[dict], result: TickResult
    ) -> list[dict[str, Any]] | None:
        """Apply this tick's alerts; returns the pulled list (``None`` if it failed)."""
        polled: list[dict[str, Any]] | None = None
        if self.alertmanager:
            try:
                polled = self.fetch(self.alertmanager)
                result.ingest_ok = True
            except IngestError as exc:
                result.ingest_ok = False
                result.errors.append(f"alertmanager: {exc}")
                self._count(state, "ingest_errors")
        firing_keys: set[str] = set()
        for alert, via_poll in [(a, True) for a in polled or []] + [
            (a, False) for a in inbox_alerts
        ]:
            labels = alert["labels"]
            name = labels["alertname"]
            key = event_key(name, labels)
            if alert["status"] == "resolved":
                self._resolve_key(state, key, now, "alert_resolved", result)
                continue
            if via_poll:
                firing_keys.add(key)
            self._fire(state, key, name, labels, alert["startsAt"], now, via_poll, result)
        if polled is None:
            return None  # an unreadable source resolves nothing
        for key, event_id in list(state["open"].items()):
            event = state["events"][event_id]
            if event.get("via_poll") and key not in firing_keys:
                self._resolve_key(state, key, now, "alert_cleared", result)
        return polled

    def _ingest_checks(
        self, state: dict[str, Any], now: datetime, payloads: list[dict], result: TickResult
    ) -> None:
        """Registered checks become events of route ``check`` (docs/ops/event-core.md 4.3)."""
        for payload in payloads:
            try:
                spec = fu.parse_check(payload)
            except fu.CheckInvalid:
                self._count(state, "inbox_rejected")
                continue
            event_id = spec.check_id
            if event_id in state["events"]:
                continue  # the same registration twice is one check
            created = parse_time(spec.created_at)
            first = max(created + timedelta(seconds=spec.after), now)
            deadline = first + timedelta(seconds=2 * spec.every * spec.tries)
            key = f"check:{event_id}"
            event = {
                "id": event_id,
                "key": key,
                "source": "check",
                "alertname": "RegisteredCheck",
                "severity": "none",
                "labels": {},
                "route": "check",
                "state": "waiting_check",
                "attempts": 0,
                "max_attempts": spec.tries,
                "next_check_at": iso(first),
                "cooldown_until": None,
                "deadline": iso(deadline),
                "request_id": None,
                "request_at": None,
                "outcome": None,
                "first_seen": iso(now),
                "last_seen": iso(now),
                "resolved_at": None,
                "via_poll": False,
                "notified": [],
                "history": [],
                "check": spec.as_payload(),
            }
            self._log(event, now, f"check registered: {spec.describe()}")
            state["events"][event_id] = event
            state["open"][key] = event_id
            result.new_events.append(event_id)

    def _fire(
        self,
        state: dict[str, Any],
        key: str,
        name: str,
        labels: dict[str, str],
        starts_at: str,
        now: datetime,
        via_poll: bool,
        result: TickResult,
        **extra: Any,
    ) -> dict[str, Any]:
        open_id = state["open"].get(key)
        if open_id is not None:
            event = state["events"][open_id]
            event["last_seen"] = iso(now)
            event["via_poll"] = event.get("via_poll", False) or via_poll
            event.update(extra)
            return event
        try:
            started = iso(parse_time(starts_at))
        except ValueError:
            started = iso(now)
        severity = labels.get("severity", "none")
        route = rt.route_for(name, labels, severity)
        event_id = _hash(key, started, size=16)
        if event_id in state["events"]:  # same episode seen before and closed: a new one
            event_id = _hash(key, started, iso(now), size=16)
        event = {
            "id": event_id,
            "key": key,
            "source": extra.pop("source", "alertmanager"),
            "alertname": name,
            "severity": severity if severity in ("critical", "warning") else "none",
            "labels": {k: labels[k] for k in sorted(labels)},
            "route": route.name,
            "state": "new" if route.action else "observing",
            "attempts": 0,
            "max_attempts": route.max_attempts if route.action else 0,
            "next_check_at": iso(now),
            "cooldown_until": None,
            "request_id": None,
            "request_at": None,
            "outcome": None,
            "first_seen": started,
            "last_seen": iso(now),
            "resolved_at": None,
            "via_poll": via_poll,
            "notified": [],
            "history": [],
            **extra,
        }
        self._log(event, now, f"fired route={route.name}")
        state["events"][event_id] = event
        state["open"][key] = event_id
        episodes = state["episodes"].setdefault(key, [])
        episodes.append(started)
        result.new_events.append(event_id)
        return event

    def _ingest_report(self, state: dict[str, Any], now: datetime, result: TickResult) -> None:
        """Runner residue in a new daily report opens an event; a clean report resolves it."""
        if self.report is None:
            return
        try:
            mtime = self.report.stat().st_mtime
        except OSError:
            return
        if float(state.get("report_mtime", 0)) >= mtime:
            return
        try:
            evidence = runner_evidence(self.report)
        except (OSError, ValueError) as exc:
            result.errors.append(f"report: {type(exc).__name__}")
            return
        key = event_key(rt.RUNNER_RESIDUE, {})
        reported = datetime.fromtimestamp(mtime, UTC)
        if evidence.due():
            roots = ", ".join(f"{r}={c['total']}" for r, c in sorted(evidence.roots.items()))
            self._fire(
                state,
                key,
                rt.RUNNER_RESIDUE,
                {"alertname": rt.RUNNER_RESIDUE, "severity": "warning"},
                iso(reported),
                now,
                False,
                result,
                source="report",
                evidence=f"daily report の runner 残骸: {roots}",
                counts=evidence.roots,
                report_at=iso(reported),
            )
        else:
            self._resolve_key(state, key, now, "report_clean", result)
        if not self.dry_run:
            state["report_mtime"] = mtime

    def _ingest_cases(self, state: dict[str, Any], now: datetime, result: TickResult) -> None:
        """One event per actionable case of the shared early-warning report.

        ``HardshellActionableCase`` counts cases, so a second case while the first is still
        actionable is no new alert. Cases are followed by ``case_id`` here instead; an
        unreadable report resolves nothing.
        """
        if self.early_warning is None:
            return
        try:
            mtime = self.early_warning.stat().st_mtime
        except OSError:
            return
        if float(state.get("cases_mtime", 0)) >= mtime:
            return
        try:
            data = json.loads(self.early_warning.read_text(encoding="utf-8"))
            cases = data["cases"]
            if not isinstance(cases, list):
                raise ValueError("cases")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            result.errors.append(f"early-warning: {type(exc).__name__}")
            return
        name = rt.ACTIONABLE_ALERT
        current: set[str] = set()
        for case in cases:
            if not isinstance(case, dict) or case.get("status") != "actionable":
                continue
            case_id = case.get("case_id")
            if not isinstance(case_id, str) or not _CASE_ID.match(case_id):
                continue
            labels = {"alertname": name, "severity": "critical", "case": case_id}
            key = event_key(name, labels)
            current.add(key)
            self._fire(
                state, key, name, labels, iso(now), now, False, result, source="early-warning"
            )
        for key, event_id in list(state["open"].items()):
            event = state["events"][event_id]
            if event.get("source") == "early-warning" and key not in current:
                self._resolve_key(state, key, now, "case_cleared", result)
        if not self.dry_run:
            state["cases_mtime"] = mtime

    # -------------------------------------------------------------- advance
    def _advance(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        result: TickResult,
        sources: fu.Sources,
    ) -> None:
        """Everything time-driven happens here, from the one timer (next_check_at)."""
        if event["state"] == "requested":
            self._collect(state, event, now, result)
            return
        if parse_time(event["next_check_at"]) > now:
            return
        if event["state"] in ("new", "waiting_retry"):
            self._request(state, event, now, result)
        elif event["state"] == "verifying":
            self._verify(state, event, now, result)
        elif event["state"] == "waiting_check":
            self._check(state, event, now, result, sources)

    def _verify(
        self, state: dict[str, Any], event: dict[str, Any], now: datetime, result: TickResult
    ) -> None:
        """The event is still open at its verify time: did the action work?

        An alert route resolves on its own when the alert clears (ingest), so still being
        open here means it did not. Runner residue waits for a daily report newer than the
        run (at most 48 h); a newer report that still has residue is a failure.
        """
        if event["route"] == rt.RUNNER_RESIDUE_ROUTE.name:
            report_at = event.get("report_at")
            ran_at = parse_time(event.get("ran_at") or event["request_at"])
            if not report_at or parse_time(report_at) <= ran_at:
                if (now - ran_at).total_seconds() < REPORT_WAIT:
                    event["next_check_at"] = iso(now + timedelta(hours=1))
                    return
                self._failed(state, event, now, "no_new_report", None, result)
                return
        self._failed(state, event, now, "verify_failed", None, result)

    def _check(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        result: TickResult,
        sources: fu.Sources,
    ) -> None:
        spec = fu.parse_check(event["check"])
        verdict = fu.evaluate(spec, sources)
        self._log(event, now, f"check: {verdict}")
        if verdict == "pass":
            event["outcome"] = "check_passed"
            self._resolve_key(state, event["key"], now, "check_passed", result)
            return
        if verdict == "unknown":
            if now >= parse_time(event["deadline"]):
                event["outcome"] = "unverifiable"
                self._close_check(state, event, now, result)
            else:
                event["next_check_at"] = iso(now + timedelta(seconds=fu.UNKNOWN_RETRY))
            return
        event["attempts"] += 1
        event["outcome"] = "check_failed"
        if event["attempts"] >= event["max_attempts"]:
            self._close_check(state, event, now, result)
        else:
            event["next_check_at"] = iso(now + timedelta(seconds=spec.every))

    def _close_check(
        self, state: dict[str, Any], event: dict[str, Any], now: datetime, result: TickResult
    ) -> None:
        state["open"].pop(event["key"], None)
        event["state"] = "given_up"
        event["resolved_at"] = iso(now)
        self._log(event, now, f"check given up ({event['outcome']})")
        self._write_report(event, render_check(event, "打ち切り"))
        self._queue_notice(state, event, "check_failed", now, result)
        result.given_up.append(event["id"])

    def _request(
        self, state: dict[str, Any], event: dict[str, Any], now: datetime, result: TickResult
    ) -> None:
        route = rt.ROUTES[event["route"]]
        assert route.action is not None
        args = route.action.args(event["labels"])
        evidence = (
            event.get("evidence") or f"{event['alertname']} firing since {event['first_seen']}"
        )
        request = build_request(
            route.action.verb,
            args,
            requested_by=REQUESTER,
            reason=evidence[:500],
            ref=f"event-core {event['id']} ({route.name})",
        )
        if event.get("source") == "alertmanager" and not self._confirmed(event, route):
            # Alertmanager takes alerts from anyone who can reach it; only Prometheus's own
            # ALERTS series may trigger a remediation.
            self._not_run(state, event, now, "unconfirmed", result)
            return
        if self.dry_run:
            result.requested.append(f"{event['id']}:dry-run")
            return
        if not (self.spool_dir / "requests").is_dir():
            self._give_up(state, event, now, "queue_unavailable", result)
            return
        try:
            request_id, _ = submit_request(request, self.spool_dir)
        except ClientError as exc:
            event["submit_errors"] = int(event.get("submit_errors", 0)) + 1
            result.errors.append(f"{event['id']}: {exc}")
            if event["submit_errors"] >= SUBMIT_ERRORS_MAX:
                self._give_up(state, event, now, "queue_unavailable", result)
            return
        event["submit_errors"] = 0
        event["attempts"] += 1
        event["request_id"] = request_id
        event["request_at"] = iso(now)
        event["state"] = "requested"
        self._log(event, now, f"requested {route.action.verb} id={request_id}")
        result.requested.append(event["id"])

    def _confirmed(self, event: dict[str, Any], route: rt.Route) -> bool:
        """The alert is firing in Prometheus (ALERTS, alertstate="firing") with the label the
        action takes its target from, as hardshell ops auto-remediate checks it."""
        assert route.action is not None
        matchers = [f'alertname="{_promql_value(event["alertname"])}"', 'alertstate="firing"']
        if route.action.arg_label:
            value = event["labels"].get(route.action.arg_label, "")
            matchers.append(f'{route.action.arg_label}="{_promql_value(value)}"')
        query = self.query or fu.prometheus_query
        try:
            series = query(self.prometheus, "ALERTS{" + ",".join(matchers) + "}")
        except (httpx.HTTPError, ValueError, AttributeError, TypeError):
            return False
        return bool(series)

    def _not_run(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        reason: str,
        result: TickResult,
    ) -> None:
        """Nothing ran (not confirmed, deferred, rate limited, expired, busy): not an attempt.
        Asked again later, but at most NOT_RUN_MAX times or NOT_RUN_WINDOW, then given up."""
        event["not_run"] = int(event.get("not_run", 0)) + 1
        since = event.setdefault("not_run_since", iso(now))
        event["request_id"] = None
        event["outcome"] = f"not_run:{reason}"
        waited = (now - parse_time(since)).total_seconds()
        if event["not_run"] >= NOT_RUN_MAX or waited >= NOT_RUN_WINDOW:
            self._give_up(state, event, now, f"not_run:{reason}", result)
            return
        event["state"] = "new" if event["attempts"] == 0 else "waiting_retry"
        event["next_check_at"] = iso(now + timedelta(seconds=NOT_RUN_RETRY))
        self._log(event, now, f"not run ({reason}), retry later")

    def _collect(
        self, state: dict[str, Any], event: dict[str, Any], now: datetime, result: TickResult
    ) -> None:
        try:
            res = read_result(event["request_id"], self.spool_dir)
        except ResultNotFoundError:
            if (now - parse_time(event["request_at"])).total_seconds() >= RESULT_TIMEOUT:
                self._failed(state, event, now, "no_result", None, result)
            return
        except ClientError as exc:
            result.errors.append(f"{event['id']}: {exc}")
            return
        helper = parse_helper_report(res.get("output_tail"))
        reason = str(res.get("reason"))
        route = rt.ROUTES[event["route"]]
        assert route.action is not None
        entry = {
            "verb": route.action.verb,
            "args": route.action.args(event["labels"]),
            "evidence": event.get("evidence", event["alertname"]),
            "counts": event.get("counts", {}),
        }
        if reason in RETRY_REASONS or helper.get("stage") == "runner_busy":
            if event.get("cleared"):  # nothing ran and nothing is left to fix
                event["attempts"] -= 1
                self._close_cleared(state, event, now, event["cleared"], result)
                return
            # Nothing ran: not an attempt. Ask again a little later (bounded).
            event["attempts"] -= 1
            self._not_run(
                state, event, now, reason if reason in RETRY_REASONS else "runner_busy", result
            )
            return
        if reason == "cooldown" and event["attempts"] > 1:
            # A retry that met our own first run's cooldown: nothing ran, wait for it to end.
            event["attempts"] -= 1
            event["state"] = "waiting_retry"
            event["request_id"] = None
            event["outcome"] = "not_run:cooldown"
            event["next_check_at"] = iso(now + timedelta(seconds=COOLDOWN_RECHECK))
            self._log(event, now, "retry met the cooldown; asking again later")
            return
        event.pop("not_run", None)
        event.pop("not_run_since", None)
        # The runner's start, not our submission: its cooldown counts from there.
        try:
            event["ran_at"] = iso(parse_time(res.get("started_at")))
        except ValueError:
            event["ran_at"] = iso(now)
        if reason == "cooldown":
            # The same target ran within 24 h through another path: verify instead.
            self._ran(state, event, now, "cooldown", None, result)
            return
        ok = res.get("outcome") == "ok" and helper.get("ok") is True
        if ok:
            self._ran(state, event, now, "ok", render_report(entry, res), result)
        else:
            self._failed(state, event, now, reason, render_failure(entry, res, helper), result)

    # ---------------------------------------------------------------- outcomes
    def _ran(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        outcome: str,
        report: str | None,
        result: TickResult,
    ) -> None:
        if event.get("cleared"):
            if report:
                self._write_report(event, report)
            self._close_cleared(state, event, now, outcome, result)
            return
        event["state"] = "verifying"
        event["outcome"] = outcome
        route = rt.ROUTES[event["route"]]
        event["next_check_at"] = iso(now + timedelta(seconds=route.verify_after))
        self._log(event, now, f"ran ({outcome}); verifying")
        if report:
            self._write_report(event, report)

    def _failed(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        outcome: str,
        report: str | None,
        result: TickResult,
    ) -> None:
        """A run that did not fix it: retry after the cooldown, or give up after K tries."""
        if report:
            self._write_report(event, report)
        if event.get("cleared"):
            # The alert went away, but the run failed: keep the failure as the outcome.
            self._close_cleared(state, event, now, outcome, result)
            return
        route = rt.ROUTES[event["route"]]
        if event["attempts"] >= event["max_attempts"]:
            self._give_up(state, event, now, outcome, result)
            return
        ran = event.get("ran_at") or event.get("request_at")
        ran_at = parse_time(ran) if ran else now
        retry_at = max(now, ran_at + timedelta(seconds=route.cooldown + COOLDOWN_MARGIN))
        event["state"] = "waiting_retry"
        event["outcome"] = outcome
        event["request_id"] = None
        event["cooldown_until"] = iso(retry_at)
        event["next_check_at"] = iso(retry_at)
        self._log(event, now, f"failed ({outcome}); retry at {iso(retry_at)}")

    def _give_up(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        outcome: str,
        result: TickResult,
    ) -> None:
        event["state"] = "given_up"
        event["outcome"] = outcome
        event["request_id"] = None
        self._log(event, now, f"given up ({outcome})")
        self._queue_notice(state, event, "remediation_failed", now, result)
        result.given_up.append(event["id"])

    def _resolve_key(
        self, state: dict[str, Any], key: str, now: datetime, why: str, result: TickResult
    ) -> None:
        event_id = state["open"].pop(key, None)
        if event_id is None:
            return
        event = state["events"][event_id]
        was = event["state"]
        if was == "requested":
            # The result is still to come: collect it, then close (see _close_cleared).
            event["cleared"] = why
            event["resolved_at"] = iso(now)
            self._log(event, now, f"{why} while requested; collecting the result")
            return
        event["state"] = "resolved"
        event["resolved_at"] = iso(now)
        if was != "given_up":
            event["outcome"] = event.get("outcome") or why
        self._log(event, now, f"resolved ({why}) from {was}")
        result.resolved.append(event_id)
        route = rt.ROUTES[event["route"]]
        if event["route"] == rt.CHECK.name:
            self._write_report(event, render_check(event, "合格"))
            self._queue_notice(state, event, "resolved", now, result)
            return
        if route.action is not None or event["notified"]:
            self._write_report(event, render_resolution(event, why))
        if event["notified"] and route.notify_resolved:
            self._queue_notice(state, event, "resolved", now, result)

    def _close_cleared(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        now: datetime,
        outcome: str,
        result: TickResult,
    ) -> None:
        why = event.pop("cleared")
        event["state"] = "resolved"
        event["outcome"] = outcome
        event["request_id"] = None
        self._log(event, now, f"resolved ({why}) after the result ({outcome})")
        result.resolved.append(event["id"])
        self._write_report(event, render_resolution(event, why))
        route = rt.ROUTES[event["route"]]
        if event["notified"] and route.notify_resolved:
            self._queue_notice(state, event, "resolved", now, result)

    # ----------------------------------------------------------------- notices
    def _notices(self, state: dict[str, Any], now: datetime, result: TickResult) -> None:
        for event_id in list(state["open"].values()):
            event = state["events"][event_id]
            route = rt.ROUTES[event["route"]]
            age = (now - parse_time(event["first_seen"])).total_seconds()
            if route.notify_kind and age >= route.notify_after:
                self._queue_notice(state, event, route.notify_kind, now, result)
            if self._chronic(state, event, now, age):
                state["chronic_sent"][event["key"]] = iso(now)
                self._queue_notice(state, event, "chronic_alert", now, result, once=False)

    def _chronic(
        self, state: dict[str, Any], event: dict[str, Any], now: datetime, age: float
    ) -> bool:
        last = state["chronic_sent"].get(event["key"])
        if last and (now - parse_time(last)).total_seconds() < CHRONIC_WINDOW:
            return False
        if age >= CHRONIC_FIRING:
            return True
        since = now - timedelta(seconds=CHRONIC_WINDOW)
        recent = [t for t in state["episodes"].get(event["key"], []) if parse_time(t) >= since]
        return len(recent) >= CHRONIC_EPISODES

    def _queue_notice(
        self,
        state: dict[str, Any],
        event: dict[str, Any],
        kind: str,
        now: datetime,
        result: TickResult,
        *,
        once: bool = True,
    ) -> None:
        if once and kind in event["notified"]:
            return
        if kind not in event["notified"]:
            event["notified"].append(kind)
        dedupe = _hash(kind, event["key"], event["id"] if kind == "resolved" else "")
        if any(n["dedupe_key"] == dedupe and n.get("status") == "queued" for n in state["outbox"]):
            return
        state["outbox"].append(
            {
                "kind": kind,
                "event_id": event["id"],
                "dedupe_key": dedupe,
                "created_at": iso(now),
                "status": "queued",
                "tries": 0,
            }
        )
        self._log(event, now, f"notice queued: {kind}")
        result.notices.append(f"{kind}:{event['id']}")

    # ------------------------------------------------------------------ misc
    def _write_report(self, event: dict[str, Any], text: str) -> None:
        if self.dry_run:
            return
        self.reports.mkdir(mode=0o750, parents=True, exist_ok=True)
        path = self.reports / f"{event['id']}.md"
        previous = path.read_text(encoding="utf-8") if path.exists() else ""
        write_atomic(path, previous + text.rstrip("\n") + "\n\n")

    def _prune(self, state: dict[str, Any], now: datetime) -> None:
        cutoff = now - timedelta(seconds=KEEP_CLOSED)
        keep_events = {}
        for event_id, event in state["events"].items():
            ended = event["state"] in CLOSED_STATES or event.get("source") == "job"
            closed = ended and event["id"] not in state["open"].values()
            stamp = event.get("resolved_at") or event["last_seen"]
            if closed and parse_time(stamp) < cutoff:
                continue
            keep_events[event_id] = event
        state["events"] = keep_events
        since = now - timedelta(seconds=CHRONIC_WINDOW)
        state["episodes"] = {
            k: [t for t in v if parse_time(t) >= since]
            for k, v in state["episodes"].items()
            if any(parse_time(t) >= since for t in v)
        }
        state["outbox"] = [
            n
            for n in state["outbox"]
            if n.get("status") == "queued" or parse_time(n["created_at"]) >= cutoff
        ]

    @staticmethod
    def _log(event: dict[str, Any], now: datetime, what: str) -> None:
        event["history"] = [*event["history"], {"at": iso(now), "what": what}][-HISTORY_MAX:]

    @staticmethod
    def _count(state: dict[str, Any], name: str, by: int = 1) -> None:
        state["counters"][name] = int(state["counters"].get(name, 0)) + by


def exit_code(result: TickResult) -> int:
    if result.stopped:
        return EXIT_STOPPED
    return 1 if result.ingest_ok is False or result.sink_error else 0


def heartbeat_metrics(
    state_dir: Path, result: TickResult, *, started: datetime, now: datetime
) -> str:
    """The event core's heartbeat for HardshellScheduleStale (read after the tick saved)."""
    try:
        state = load_state(state_dir / "state.json")
    except RuntimeError:
        state = {"heartbeat": {}, "open": {}, "events": {}, "outbox": []}
    beat = state["heartbeat"]
    success = beat.get("last_success") or beat.get("first_run") or iso(started)
    open_by_route: dict[str, float] = {name: 0 for name in rt.ROUTES}
    for event_id in state["open"].values():
        route = state["events"].get(event_id, {}).get("route")
        if route in open_by_route:
            open_by_route[route] += 1
    queued = sum(1 for n in state["outbox"] if n.get("status") == "queued")
    counters = state.get("counters", {})
    return format_task_metrics(
        last_run=started.timestamp(),
        last_success=parse_time(success).timestamp(),
        exit_code=exit_code(result),
        expected_interval=TICK_INTERVAL,
        duration=(now - started).total_seconds(),
        stop_switch=result.stopped,
        extra={
            "hardshell_events_open": {k.replace("-", "_"): v for k, v in open_by_route.items()},
            "hardshell_events_outbox": {
                "queued": queued,
                "failing": notify.failing(state),
                "sink_misconfigured": int(result.sink_error),
            },
            "hardshell_events_notices": {
                k.removeprefix("notify_"): v
                for k, v in sorted(counters.items())
                if k.startswith("notify_")
            },
        },
    )


def render_check(event: dict[str, Any], verdict: str) -> str:
    """Host-side completion note of a registered check (``ref`` stays on the host)."""
    spec = fu.parse_check(event["check"])
    lines = [
        f"### 登録チェック {event['id']} {verdict}: {spec.describe()}",
        f"- 結果: {event.get('outcome')} / 不合格: {event['attempts']} / 上限: {spec.tries}",
        f"- 登録: {spec.created_at} → 終了: {event.get('resolved_at') or '-'}",
    ]
    if spec.ref:
        lines.append(f"- 参照: {spec.ref}")
    return "\n".join(lines) + "\n"


def render_resolution(event: dict[str, Any], why: str) -> str:
    """Short host-side completion note when an event closes."""
    lines = [
        f"### イベント {event['id']} 解消: {event['alertname']}（経路 {event['route']}）",
        f"- 理由: {why} / 最後の結果: {event.get('outcome') or '-'} / 試行: {event['attempts']}",
        f"- 発火: {event['first_seen']} → 解消: {event['resolved_at']}",
    ]
    return "\n".join(lines) + "\n"


def show(event_id: str, state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any] | None:
    """One event with its history and report, for the receiver of a notice (host only)."""
    state = load_state(state_dir / "state.json")
    event = state["events"].get(event_id)
    if event is None:
        return None
    report = state_dir / "reports" / f"{event_id}.md"
    return {**event, "report": report.read_text(encoding="utf-8") if report.exists() else None}


def status(state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    """Open events and the outbox, for ``hardshell events status`` (read-only)."""
    state = load_state(state_dir / "state.json")
    open_events = [state["events"][i] for i in state["open"].values()]
    return {
        "last_tick": state["heartbeat"].get("last_tick"),
        "open": [
            {
                k: e.get(k)
                for k in (
                    "id",
                    "alertname",
                    "route",
                    "state",
                    "attempts",
                    "next_check_at",
                    "outcome",
                )
            }
            for e in sorted(open_events, key=lambda e: e["first_seen"])
        ],
        "outbox_queued": sum(1 for n in state["outbox"] if n.get("status") == "queued"),
        "counters": state["counters"],
    }
