"""Outbound notices: a generic webhook sink, only for what needs judgement or the owner.

docs/ops/event-core.md section 5. Rules:

- The address, the signing key and the optional deny terms are systemd credentials
  (``LoadCredential=`` from root-only files in ``/etc/hardshell-events``), read from
  ``$CREDENTIALS_DIRECTORY`` by the notifier only: never from the environment, so child
  processes (git, gh, the job scripts) do not inherit them. Neither is logged or stored.
  A credential that cannot be read refuses the sink (nothing is sent, the tick goes on,
  ``hardshell_events_outbox{kind="sink_misconfigured"}``). ``https://`` anywhere, or
  ``http://`` to loopback only; no credentials in the URL; no redirects followed.
- The payload is rebuilt from the event through an allowlist (``hardshell.feedback.redact``):
  fixed keys, each value checked for its kind, and the summary rendered from a fixed template
  and checked as text. Labels, container names, paths and the check reference never leave.
  A notice that fails is not sent (fail closed) and is counted.
- One notice per dedupe key per 24 h; at most 6 per hour and 30 per day. What does not fit
  waits in the outbox, highest priority first. A failed send is retried with backoff for
  24 h, then dropped and counted.
- ``X-Hardshell-Signature: t=<unix>,v1=<hex HMAC-SHA256(key, "<t>.<body>")>`` when a key is
  set. Receivers should refuse a ``t`` older than 5 minutes.
- The Stop Switch is checked before every send.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from hardshell.eventcore import routes as rt
from hardshell.eventcore.alerts import RULE_ALERTS
from hardshell.feedback import redact as r
from hardshell.feedback.files import iso, parse_time

NOTICE_SCHEMA = "hardshell.event-notice/v1"
# systemd credential names (LoadCredential=<name>:/etc/hardshell-events/<name>).
CRED_URL = "notify-url"
CRED_KEY = "notify-key"
CRED_DENY_TERMS = "notify-deny-terms"
CRED_DIR_ENV = "CREDENTIALS_DIRECTORY"
CRED_MAX = 64 * 1024
# Never passed to a child process (see child_env).
SECRET_ENV_PREFIXES = ("HARDSHELL_EVENTS_",)
SECRET_ENV_NAMES = frozenset({CRED_DIR_ENV})
MIN_KEY_LEN = 16
PER_HOUR = 6
PER_DAY = 30
# Failed sends per flush: an unreachable receiver (10 s timeout each) must not hold the
# state lock for the whole outbox.
FAILURES_PER_FLUSH = 2
DEDUPE_WINDOW = 24 * 3600
GIVE_UP_AFTER = 24 * 3600
OUTBOX_MAX = 200
TIMEOUT = 10
# Lower number = sent first, dropped last.
PRIORITY = {
    "approval_needed": 0,
    "remediation_failed": 0,
    "new_critical": 0,
    "check_failed": 1,
    "job_failed": 1,
    "chronic_alert": 2,
    "review_due": 3,
    "resolved": 4,
}
KINDS = tuple(PRIORITY)
STATES = ("new", "requested", "verifying", "waiting_retry", "observing", "waiting_check",
          "resolved", "given_up")  # fmt: skip
OUTCOMES = ("none", "ok", "cooldown", "verify_failed", "no_result", "queue_unavailable",
            "no_new_report", "not_run", "check_passed", "check_failed", "unverifiable",
            "alert_cleared", "alert_resolved", "report_clean", "run_failed", "job_failed",
            "due")  # fmt: skip
VERBS = ("none", "restart-container", "runner-prune")
SUBJECTS = ("none", "daily_selfeval", "weekly_review", "weekly_merged_pr_review")
_EVENT_ID = re.compile(r"[0-9a-f]{16}")
_TASK = re.compile(r"[a-z][a-z0-9-]{1,40}")

TEMPLATES = {
    "remediation_failed": "{alertname}: automatic remediation ({verb}) did not fix it after "
    "{attempts} of {max_attempts} tries (last outcome {outcome}). Owner decision needed.",
    "new_critical": "{alertname} is critical and has been firing for {firing_minutes} minutes "
    "with no automatic remediation. Triage needed.",
    "chronic_alert": "{alertname} is chronic (firing {firing_minutes} minutes in this episode, "
    "or 3 or more episodes in 7 days). Root cause needed.",
    "approval_needed": "{alertname}: a remediation playbook needs owner approval.",
    "check_failed": "Registered check {event_id} gave up after {attempts} of {max_attempts} "
    "failed tries (outcome {outcome}).",
    "job_failed": "Scheduled job {task} failed (outcome {outcome}).",
    "review_due": "Review step due: {subject}.",
    "resolved": "{alertname} ({route}) is resolved (outcome {outcome}).",
}


class SinkMisconfigured(ValueError):  # noqa: N818 - a verdict
    """The sink address or key is not acceptable; nothing is sent."""


def check_url(url: str) -> str:
    """Accept https anywhere, http to loopback only; never credentials in the URL."""
    if len(url) > 2048 or any(ch.isspace() for ch in url):
        raise SinkMisconfigured("url")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port  # raises on a bad port
    except ValueError as exc:  # unbalanced brackets and the like: never echo the value
        raise SinkMisconfigured("url") from exc
    if parts.username or parts.password or not host:
        raise SinkMisconfigured("url")
    if parts.scheme == "https":
        return url
    if parts.scheme == "http":
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if loopback:
            return url
    raise SinkMisconfigured("url")


def sign(key: bytes, body: bytes, timestamp: int) -> str:
    mac = hmac.new(key, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def exported_alert(name: str) -> str:
    """The alert name if it may leave the host, else ``unlisted``."""
    if name not in RULE_ALERTS and name not in rt.NAMED_ALERTS:
        return "unlisted"
    try:
        r.check_text(name)
    except r.RedactionError:
        return "unlisted"
    return name


def _runbook(alertname: str) -> str:
    if alertname in RULE_ALERTS:
        return f"docs/ops/runbook-alerts.md#{alertname.lower()}"
    return "docs/ops/event-core.md"


def _outcome(value: Any) -> str:
    text = str(value or "none")
    if text.startswith("not_run"):
        return "not_run"
    return text if text in OUTCOMES else "run_failed"


SPEC = r.obj(
    {
        "schema": r.enum(NOTICE_SCHEMA),
        "kind": r.enum(*KINDS),
        "dedupe_key": r.dedupe_key,
        "event_id": r._pattern(_EVENT_ID, "event_id", 16),
        "alertname": r.member("alert_name", RULE_ALERTS | rt.NAMED_ALERTS | {"unlisted"}),
        "severity": r.enum("critical", "warning", "none"),
        "route": r.enum(*rt.ROUTES, "job"),
        "state": r.enum(*STATES),
        "attempts": r.count,
        "max_attempts": r.count,
        "outcome": r.enum(*OUTCOMES),
        "verb": r.enum(*VERBS),
        "task": r._pattern(_TASK, "task", 41),
        "subject": r.enum(*SUBJECTS),
        "first_seen": r.iso_time,
        "last_change": r.iso_time,
        "firing_seconds": r.seconds,
        "runbook": r.enum(
            "docs/ops/event-core.md",
            *(f"docs/ops/runbook-alerts.md#{a.lower()}" for a in RULE_ALERTS),
        ),
        "summary": lambda value, path: r.check_text(value),
        "sent_at": r.iso_time,
    }
)


JOB_KINDS = frozenset({"review_due", "job_failed"})


def materialize_event(entry: dict[str, Any], book: dict[str, Any], now: datetime) -> str:
    """Give a job notice a real event row (source ``job``) and return its 16-hex id.

    The job timers queue with ``event_id: None`` because the event state belongs to the
    event core. The row is made here, on the ledger the receiver reads with
    ``hardshell events show``, before anything is sent: no row, no notice.
    """
    events = book.setdefault("events", {})
    event_id = hashlib.sha256(
        "\x1f".join(("job", entry["kind"], entry["dedupe_key"])).encode("utf-8")
    ).hexdigest()[:16]
    stamp = iso(now)
    events.setdefault(
        event_id,
        {
            "id": event_id, "key": entry["dedupe_key"], "source": "job",
            "alertname": "unlisted", "severity": "none", "labels": {},
            "route": "job", "state": "observing", "attempts": 0, "max_attempts": 0,
            "outcome": entry.get("outcome"), "task": entry.get("task", ""),
            "subject": entry.get("subject", ""), "kind": entry["kind"],
            "first_seen": entry["created_at"], "last_seen": stamp, "resolved_at": None,
            "history": [{"at": stamp, "what": f"{entry['kind']} queued by job"}],
        },
    )  # fmt: skip
    return event_id


def build_notice(entry: dict[str, Any], state: dict[str, Any], now: datetime) -> dict[str, Any]:
    """The payload for one outbox entry; raises ``RedactionError`` if anything is off."""
    kind = entry["kind"]
    if not entry.get("event_id"):
        raise r.RedactionError("untrusted_export:event:missing")  # never a placeholder id
    event = state["events"].get(entry["event_id"], {})
    if not event:
        raise r.RedactionError("untrusted_export:event:missing")
    first_seen = event.get("first_seen") or entry["created_at"]
    last = (event.get("history") or [{"at": entry["created_at"]}])[-1]["at"]
    firing = max(0.0, (now - parse_time(first_seen)).total_seconds())
    route = rt.ROUTES.get(event.get("route", ""))
    verb = route.action.verb if route and route.action else "none"
    alertname = exported_alert(event.get("alertname", "")) if event else "unlisted"
    fields = {
        "alertname": alertname,
        "verb": verb,
        "attempts": int(event.get("attempts", 0)),
        "max_attempts": int(event.get("max_attempts", 0)),
        "outcome": _outcome(entry.get("outcome") or event.get("outcome")),
        "firing_minutes": int(firing // 60),
        "event_id": entry["event_id"],
        "task": entry.get("task", "none-task"),
        "subject": entry.get("subject", "none"),
        "route": event.get("route", "job"),
    }
    summary = r.render(TEMPLATES[kind], _template_spec(kind), _template_fields(kind, fields))
    notice = {
        "schema": NOTICE_SCHEMA,
        "kind": kind,
        "dedupe_key": entry["dedupe_key"],
        "event_id": fields["event_id"],
        "alertname": alertname,
        "severity": event.get("severity", "none"),
        "route": fields["route"],
        "state": event.get("state", "resolved" if kind == "resolved" else "observing"),
        "attempts": fields["attempts"],
        "max_attempts": fields["max_attempts"],
        "outcome": fields["outcome"],
        "verb": verb,
        "task": fields["task"],
        "subject": fields["subject"],
        "first_seen": iso(parse_time(first_seen)),
        "last_change": iso(parse_time(last)),
        "firing_seconds": round(firing, 0),
        "runbook": _runbook(alertname),
        "summary": summary,
        "sent_at": iso(now),
    }
    return r.redact(notice, SPEC)


_FIELD_SPECS = {
    "alertname": r.member("alert_name", RULE_ALERTS | rt.NAMED_ALERTS | {"unlisted"}),
    "verb": r.enum(*VERBS),
    "attempts": r.count,
    "max_attempts": r.count,
    "outcome": r.enum(*OUTCOMES),
    "firing_minutes": r.count,
    "event_id": r._pattern(_EVENT_ID, "event_id", 16),
    "task": r._pattern(_TASK, "task", 41),
    "subject": r.enum(*SUBJECTS),
    "route": r.enum(*rt.ROUTES, "job"),
}


def _template_names(kind: str) -> list[str]:
    return re.findall(r"\{([a-z_]+)\}", TEMPLATES[kind])


def _template_spec(kind: str) -> dict[str, r.Validator]:
    return {name: _FIELD_SPECS[name] for name in _template_names(kind)}


def _template_fields(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    return {name: fields[name] for name in _template_names(kind)}


# ------------------------------------------------------------------------------ sending
Poster = Callable[[str, bytes, dict[str, str]], int]


def http_post(url: str, body: bytes, headers: dict[str, str]) -> int:
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False) as client:
        return client.post(url, content=body, headers=headers).status_code


@dataclass
class Sink:
    url: str | None
    key: bytes | None = None
    post: Poster = http_post
    stop: Callable[[], bool] = lambda: False
    deny_terms: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        self._require_key()

    def _require_key(self) -> None:
        """Fail closed: a sink with an address but no signing key would send unsigned notices."""
        if self.url is not None and not self.key:
            raise SinkMisconfigured("key missing")

    @classmethod
    def load(cls, stop: Callable[[], bool], directory: Path | None = None) -> Sink:
        """Read the sink from the systemd credentials. A bad or unreadable one raises
        ``SinkMisconfigured`` (fail closed: nothing is sent); the caller reports it."""
        if directory is None:
            env = os.environ.get(CRED_DIR_ENV)
            directory = Path(env) if env else None
        if directory is None:
            return cls(url=None, stop=stop)  # a manual run: notices stay queued
        url = _credential(directory, CRED_URL) or None
        key_text = _credential(directory, CRED_KEY)
        if url is not None:
            check_url(url)
        if key_text and len(key_text) < MIN_KEY_LEN:
            raise SinkMisconfigured("key too short")
        terms_text = _credential(directory, CRED_DENY_TERMS, strip=False)
        terms = tuple(
            line.strip()
            for line in terms_text.splitlines()
            if line.strip() and not line.strip().startswith("#") and len(line.strip()) >= 3
        )
        return cls(url=url, key=key_text.encode() or None, stop=stop, deny_terms=terms)

    def flush(
        self,
        state: dict[str, Any],
        now: datetime,
        counters: dict[str, int],
        ledger: dict[str, Any] | None = None,
    ) -> list[str]:
        """Send what is due; returns ``"<kind>:<dedupe>"`` of each sent notice.

        ``ledger`` holds the dedupe log and the send times (default: ``state``). The event
        core passes its own state for the jobs outbox too, so both share one 6/h, 30/day
        budget and one dedupe window.
        """
        book = state if ledger is None else ledger
        sent_log: dict[str, str] = book.setdefault("sent", {})
        times: list[str] = book.setdefault("sent_times", [])
        day_ago = now - timedelta(days=1)
        times[:] = [t for t in times if parse_time(t) >= day_ago]
        for key in [k for k, t in sent_log.items() if parse_time(t) < day_ago]:
            del sent_log[key]
        trim_outbox(state, counters)
        if self.url is None:
            return []
        self._require_key()  # never send an unsigned notice, even if the key was cleared since
        if self.deny_terms:
            r.use_deny_terms(self.deny_terms)
        sent: list[str] = []
        failures = 0
        queued = [n for n in state["outbox"] if n.get("status") == "queued"]
        queued.sort(key=lambda n: (PRIORITY.get(n["kind"], 9), n["created_at"]))
        for entry in queued:
            last = sent_log.get(entry["dedupe_key"])
            if last and (now - parse_time(last)).total_seconds() < DEDUPE_WINDOW:
                entry["status"] = "deduped"
                _bump(counters, "notify_deduped")
                continue
            if entry.get("next_try_at") and parse_time(entry["next_try_at"]) > now:
                continue
            if (now - parse_time(entry["created_at"])).total_seconds() > GIVE_UP_AFTER:
                entry["status"] = "dropped"
                _bump(counters, "notify_dropped")
                continue
            hour = sum(1 for t in times if (now - parse_time(t)).total_seconds() < 3600)
            if hour >= PER_HOUR or len(times) >= PER_DAY:
                _bump(counters, "notify_rate_limited")
                break  # the rest waits for the next window, highest priority first
            try:
                # The id is deterministic, so a row lost to an interrupted tick is made again.
                if entry["kind"] in JOB_KINDS and entry.get("event_id") not in book.get(
                    "events", {}
                ):
                    entry["event_id"] = materialize_event(entry, book, now)
                notice = build_notice(entry, book, now)
            except (r.RedactionError, KeyError, ValueError):
                entry["status"] = "rejected"
                _bump(counters, "notify_rejected")
                continue
            if self.stop():
                break
            body = json.dumps(notice, sort_keys=True, separators=(",", ":")).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "hardshell-events/1",
                "X-Hardshell-Event": notice["kind"],
                "X-Hardshell-Delivery": f"{entry['dedupe_key']}-{entry.get('tries', 0)}",
            }
            headers["X-Hardshell-Signature"] = sign(self.key, body, int(now.timestamp()))
            entry["tries"] = int(entry.get("tries", 0)) + 1
            try:
                status = self.post(self.url, body, headers)
            except httpx.HTTPError:
                status = 0
            if 200 <= status < 300:
                entry["status"] = "sent"
                entry["sent_at"] = iso(now)
                sent_log[entry["dedupe_key"]] = iso(now)
                times.append(iso(now))
                _bump(counters, "notify_sent")
                sent.append(f"{entry['kind']}:{entry['dedupe_key']}")
            else:
                backoff = min(60, 2 ** (entry["tries"] - 1))
                entry["next_try_at"] = iso(now + timedelta(minutes=backoff))
                entry["last_status"] = status
                _bump(counters, "notify_failed")
                failures += 1
                if failures >= FAILURES_PER_FLUSH:
                    break  # the receiver is down: the rest waits for the next tick
        return sent


def trim_outbox(state: dict[str, Any], counters: dict[str, int]) -> None:
    """Keep at most ``OUTBOX_MAX`` queued notices: drop the lowest priority, oldest first."""
    queued = [n for n in state["outbox"] if n.get("status") == "queued"]
    excess = len(queued) - OUTBOX_MAX
    if excess <= 0:
        return
    queued.sort(key=lambda n: (-PRIORITY.get(n["kind"], 9), n["created_at"]))
    for entry in queued[:excess]:
        entry["status"] = "dropped"
        _bump(counters, "notify_dropped")


def _credential(directory: Path, name: str, *, strip: bool = True) -> str:
    """One credential file; absent is empty, unreadable or oversized refuses the sink."""
    path = directory / name
    try:
        with open(path, "rb") as handle:
            data = handle.read(CRED_MAX + 1)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise SinkMisconfigured(f"{name} unreadable") from exc
    if len(data) > CRED_MAX:
        raise SinkMisconfigured(f"{name} too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SinkMisconfigured(f"{name} not text") from exc
    return text.strip() if strip else text


def child_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for a child process, without anything the notifier may read."""
    env = dict(os.environ if base is None else base)
    for name in list(env):
        if name in SECRET_ENV_NAMES or name.startswith(SECRET_ENV_PREFIXES):
            del env[name]
    return env


def failing(state: dict[str, Any]) -> int:
    """Queued notices whose send failed three times or more (HardshellEventNotifyFailing)."""
    return sum(
        1 for n in state["outbox"] if n.get("status") == "queued" and int(n.get("tries", 0)) >= 3
    )


def _bump(counters: dict[str, int], name: str) -> None:
    counters[name] = int(counters.get(name, 0)) + 1
