"""hardshell.eventcore.notify: allowlisted payload, signature, dedupe, rate limits, Stop Switch."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from hardshell.cli import app
from hardshell.eventcore import notify
from hardshell.eventcore.alerts import RULE_ALERTS
from hardshell.feedback.files import iso
from tests import test_eventcore as base
from tests.test_eventcore import POSTIZ, T0, Alerts, Clock, alert, make, state

spool = base.spool
no_stop = base.no_stop
ROOT = Path(__file__).resolve().parents[1]
KEY = b"k" * 32


class Poster:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.calls: list[tuple[str, bytes, dict[str, str]]] = []

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> int:
        self.calls.append((url, body, headers))
        return self.status

    def bodies(self) -> list[dict]:
        return [json.loads(b) for _, b, _ in self.calls]


def sink(poster: Poster, **kw) -> notify.Sink:
    kw.setdefault("key", KEY)
    return notify.Sink(url="https://sink.invalid/hook", post=poster, **kw)


def queue_entry(kind: str, key: str, created: str, event_id: str | None = None) -> dict:
    return {"kind": kind, "event_id": event_id, "dedupe_key": key, "created_at": created,
            "status": "queued", "tries": 0}  # fmt: skip


def review_state(n: int, kind: str = "review_due") -> dict:
    return {
        "events": {},
        "outbox": [
            dict(queue_entry(kind, f"{i:012x}", iso(T0)), subject="daily_selfeval")
            for i in range(n)
        ],
    }


# --- vocabulary -----------------------------------------------------------------------------


def test_rule_alerts_match_the_rule_files() -> None:
    names = set()
    for path in (ROOT / "operations" / "monitoring" / "rules").glob("*.yml"):
        for group in yaml.safe_load(path.read_text())["groups"]:
            names |= {rule["alert"] for rule in group["rules"] if "alert" in rule}
    assert names == RULE_ALERTS


def test_exported_alert_names() -> None:
    assert notify.exported_alert("AppRestartLoop") == "AppRestartLoop"
    assert notify.exported_alert("HardshellActionableCase") == "HardshellActionableCase"
    # Names that spell a chat or tracker service never leave, nor do unknown ones.
    assert notify.exported_alert("OrcaServerOOMKill") == "unlisted"
    assert notify.exported_alert("HardshellDiscordNotifyFailing") == "unlisted"
    assert notify.exported_alert("SomeoneElsesAlert") == "unlisted"


# --- payload --------------------------------------------------------------------------------


def test_payload_is_allowlisted_and_carries_no_labels(tmp_path: Path, spool: Path) -> None:
    poster = Poster()
    alerts, clock = Alerts(), Clock()
    alerts.current = [
        alert("HostRootDiskHigh", "critical", instance="10.0.0.7:9100", name="db-server-01",
              container="secret-app-7f3a9", mountpoint="/var/lib/docker")
    ]  # fmt: skip
    core = make(tmp_path, spool, alerts=alerts, clock=clock, sink=sink(poster))
    core.tick()
    clock.advance(minutes=16)
    res = core.tick()
    ((url, body, headers),) = poster.calls
    assert url == "https://sink.invalid/hook" and len(res.sent) == 1
    text = body.decode()
    for leak in ("10.0.0.7", "db-server-01", "secret-app", "/var/lib", "kkkk"):
        assert leak not in text
    notice = json.loads(body)
    assert set(notice) == {
        "schema", "kind", "dedupe_key", "event_id", "alertname", "severity", "route", "state",
        "attempts", "max_attempts", "outcome", "verb", "task", "subject", "first_seen",
        "last_change", "firing_seconds", "runbook", "summary", "sent_at",
    }  # fmt: skip
    assert notice["kind"] == "new_critical" and notice["alertname"] == "HostRootDiskHigh"
    assert notice["runbook"] == "docs/ops/runbook-alerts.md#hostrootdiskhigh"
    assert notice["summary"] == (
        "HostRootDiskHigh is critical and has been firing for 16 minutes with no automatic "
        "remediation. Triage needed."
    )
    assert headers["X-Hardshell-Event"] == "new_critical"


def test_restart_failure_notice_names_the_verb_not_the_container(
    tmp_path: Path, spool: Path
) -> None:
    poster = Poster()
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, tmp_path / "no-spool", alerts=alerts, sink=sink(poster))
    core.tick()
    (notice,) = poster.bodies()
    assert notice["kind"] == "remediation_failed" and notice["verb"] == "restart-container"
    assert notice["outcome"] == "queue_unavailable"
    assert POSTIZ not in json.dumps(notice) and "postiz" not in json.dumps(notice).lower()


def test_leaky_text_is_rejected_not_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    poster = Poster()
    st = review_state(1)
    monkeypatch.setitem(notify.TEMPLATES, "review_due", "Review at 203.0.113.9: {subject}.")
    counters: dict[str, int] = {}
    assert sink(poster).flush(st, T0, counters) == []
    assert poster.calls == [] and st["outbox"][0]["status"] == "rejected"
    assert counters == {"notify_rejected": 1}


def test_notice_for_a_pruned_event_is_rejected() -> None:
    st = {"events": {}, "outbox": [queue_entry("resolved", "a" * 12, iso(T0), "f" * 16)]}
    counters: dict[str, int] = {}
    sink(Poster()).flush(st, T0, counters)
    assert counters == {"notify_rejected": 1}


def creds(tmp_path: Path, **files: str) -> Path:
    directory = tmp_path / "creds"
    directory.mkdir(exist_ok=True)
    for name, text in files.items():
        (directory / name.replace("_", "-")).write_text(text)
    return directory


def test_deny_terms_credential_adds_names(tmp_path: Path) -> None:
    directory = creds(tmp_path, notify_url="https://sink.invalid/x\n", notify_key=KEY.decode(),
                      notify_deny_terms="# local names\nselfeval\n")  # fmt: skip
    s = notify.Sink.load(stop=lambda: False, directory=directory)
    poster = Poster()
    s.post = poster
    counters: dict[str, int] = {}
    try:
        s.flush(review_state(1), T0, counters)
    finally:
        notify.r.use_deny_terms(())
    assert poster.calls == [] and counters == {"notify_rejected": 1}


# --- signature ------------------------------------------------------------------------------


def test_signature_is_hmac_over_timestamp_and_body() -> None:
    poster = Poster()
    sink(poster).flush(review_state(1), T0, {})
    ((_, body, headers),) = poster.calls
    match = re.fullmatch(r"t=(\d+),v1=([0-9a-f]{64})", headers["X-Hardshell-Signature"])
    assert match and int(match.group(1)) == int(T0.timestamp())
    expected = hmac.new(KEY, f"{match.group(1)}.".encode() + body, hashlib.sha256).hexdigest()
    assert match.group(2) == expected
    assert KEY.decode() not in body.decode()


def test_a_sink_without_a_key_is_refused_and_sends_nothing() -> None:
    poster = Poster()
    with pytest.raises(notify.SinkMisconfigured, match="key missing"):
        sink(poster, key=None)
    with pytest.raises(notify.SinkMisconfigured, match="key missing"):
        sink(poster, key=b"")
    assert poster.calls == []


def test_flush_fails_closed_if_the_key_is_cleared_after_construction() -> None:
    poster = Poster()
    s = sink(poster)
    s.key = None
    st = review_state(1)
    with pytest.raises(notify.SinkMisconfigured, match="key missing"):
        s.flush(st, T0, {})
    assert poster.calls == [] and st["outbox"][0]["status"] == "queued"


def test_a_url_credential_without_a_key_credential_is_refused(tmp_path: Path) -> None:
    for files in ({"notify_url": "https://sink.invalid/x"},
                  {"notify_url": "https://sink.invalid/x", "notify_key": "\n"}):  # fmt: skip
        directory = creds(tmp_path, **files)
        with pytest.raises(notify.SinkMisconfigured, match="key missing") as err:
            notify.Sink.load(stop=lambda: False, directory=directory)
        assert "https://" not in str(err.value)


def test_no_url_and_no_key_is_a_quiet_sink(tmp_path: Path) -> None:
    s = notify.Sink.load(stop=lambda: False, directory=creds(tmp_path))
    assert s.url is None and s.flush(review_state(1), T0, {}) == []


# --- sink configuration ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/hook",
        "http://127.0.0.1:8080/hook",
        "http://[::1]/hook",
        "http://localhost:9000/x",
    ],
)
def test_accepted_urls(url: str) -> None:
    assert notify.check_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.invalid/hook",  # plain http off-host
        "http://10.0.0.5/hook",
        "https://user:pass@example.invalid/hook",  # credentials in the URL
        "ftp://example.invalid/x",
        "https:///nohost",
        "https://example.invalid/a b",
    ],
)
def test_refused_urls(url: str) -> None:
    with pytest.raises(notify.SinkMisconfigured):
        notify.check_url(url)


def test_short_key_is_refused(tmp_path: Path) -> None:
    directory = creds(tmp_path, notify_url="https://sink.invalid/x", notify_key="short")
    with pytest.raises(notify.SinkMisconfigured):
        notify.Sink.load(stop=lambda: False, directory=directory)


def test_credentials_are_read_from_files_not_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(notify.CRED_DIR_ENV, raising=False)
    monkeypatch.setenv("HARDSHELL_EVENTS_WEBHOOK_URL", "https://sink.invalid/env")
    assert notify.Sink.load(stop=lambda: False).url is None  # the environment is ignored
    directory = creds(tmp_path, notify_url="https://sink.invalid/x\n", notify_key=KEY.decode())
    monkeypatch.setenv(notify.CRED_DIR_ENV, str(directory))
    s = notify.Sink.load(stop=lambda: False)
    assert s.url == "https://sink.invalid/x" and s.key == KEY
    assert notify.Sink.load(stop=lambda: False, directory=tmp_path / "none").url is None


def test_unreadable_deny_terms_refuse_the_sink_without_crashing(tmp_path: Path) -> None:
    directory = creds(tmp_path, notify_url="https://sink.invalid/x", notify_key=KEY.decode())
    (directory / notify.CRED_DENY_TERMS).mkdir()  # reading it fails (IsADirectoryError)
    with pytest.raises(notify.SinkMisconfigured) as err:
        notify.Sink.load(stop=lambda: False, directory=directory)
    assert "https://" not in str(err.value)


def test_child_env_drops_the_notifier_settings() -> None:
    env = notify.child_env(
        {"PATH": "/usr/bin", "HOME": "/h", "CREDENTIALS_DIRECTORY": "/run/credentials/x",
         "HARDSHELL_EVENTS_WEBHOOK_URL": "u", "HARDSHELL_EVENTS_ANY": "v",
         "HARDSHELL_JOBS_DATA": "/d"}
    )  # fmt: skip
    assert env == {"PATH": "/usr/bin", "HOME": "/h", "HARDSHELL_JOBS_DATA": "/d"}


def test_no_url_sends_nothing_but_keeps_the_queue() -> None:
    st = review_state(3)
    assert notify.Sink(url=None).flush(st, T0, {}) == []
    assert all(n["status"] == "queued" for n in st["outbox"])


def test_cli_never_prints_the_refused_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_url = "http://203.0.113.5/hook-abcdef"
    monkeypatch.setenv(notify.CRED_DIR_ENV, str(creds(tmp_path, notify_url=secret_url)))
    out = CliRunner().invoke(
        app, ["events", "tick", "--state-dir", str(tmp_path / "s"), "--alertmanager", "",
              "--report", str(tmp_path / "none.json"), "--spool", str(tmp_path / "spool")],
    )  # fmt: skip
    assert out.exit_code == 1
    assert "sink refused" in out.output and secret_url not in out.output
    assert "203.0.113.5" not in out.output


# --- dedupe, rate limits, priority, retries -------------------------------------------------


def test_same_dedupe_key_is_sent_once_per_24h() -> None:
    poster = Poster()
    s = sink(poster)
    st = {"events": {}, "outbox": [dict(queue_entry("review_due", "a" * 12, iso(T0)),
                                        subject="daily_selfeval")]}  # fmt: skip
    counters: dict[str, int] = {}
    s.flush(st, T0, counters)
    st["outbox"].append(dict(st["outbox"][0], status="queued", created_at=iso(T0)))
    s.flush(st, T0 + timedelta(hours=1), counters)
    assert len(poster.calls) == 1 and st["outbox"][1]["status"] == "deduped"
    fresh = iso(T0 + timedelta(hours=25))
    st["outbox"].append(dict(st["outbox"][0], status="queued", created_at=fresh))
    s.flush(st, T0 + timedelta(hours=25), counters)
    assert len(poster.calls) == 2


def test_rate_limits_per_hour_and_per_day() -> None:
    poster = Poster()
    s = sink(poster)
    st = review_state(40)
    counters: dict[str, int] = {}
    s.flush(st, T0, counters)
    assert len(poster.calls) == 6 and counters["notify_rate_limited"] == 1
    s.flush(st, T0 + timedelta(minutes=30), counters)
    assert len(poster.calls) == 6
    for hour in range(1, 8):
        s.flush(st, T0 + timedelta(hours=hour, minutes=1), counters)
    assert len(poster.calls) == 30  # the daily cap
    st["outbox"] = [n for n in st["outbox"] if n["status"] == "queued"]
    for n in st["outbox"]:
        n["created_at"] = iso(T0 + timedelta(hours=23))  # still fresh enough to send
    s.flush(st, T0 + timedelta(hours=24, minutes=2), counters)
    assert len(poster.calls) == 36


def test_priority_order_under_the_rate_limit() -> None:
    poster = Poster()
    st = review_state(6, kind="review_due")
    st["events"] = {"e" * 16: {
        "id": "e" * 16, "key": "k", "alertname": "HardshellActionableCase",
        "severity": "critical", "route": "actionable-case", "state": "observing",
        "attempts": 0, "max_attempts": 0, "first_seen": iso(T0), "history": [], "outcome": None,
    }}  # fmt: skip
    later = iso(T0 + timedelta(minutes=5))
    st["outbox"].append(queue_entry("approval_needed", "b" * 12, later, "e" * 16))
    sink(poster).flush(st, T0 + timedelta(minutes=5), {})
    assert poster.bodies()[0]["kind"] == "approval_needed"
    assert len(poster.calls) == 6


def test_failed_sends_back_off_then_drop_after_24h() -> None:
    poster = Poster(status=503)
    s = sink(poster)
    st = review_state(1)
    counters: dict[str, int] = {}
    s.flush(st, T0, counters)
    entry = st["outbox"][0]
    assert entry["tries"] == 1 and entry["next_try_at"] == iso(T0 + timedelta(minutes=1))
    s.flush(st, T0 + timedelta(seconds=30), counters)
    assert len(poster.calls) == 1  # waits for the backoff
    for minutes in (1, 3, 7):
        s.flush(st, T0 + timedelta(minutes=minutes), counters)
    assert entry["tries"] == 4 and notify.failing(st) == 1
    s.flush(st, T0 + timedelta(hours=25), counters)
    assert entry["status"] == "dropped" and counters["notify_dropped"] == 1


def test_stop_switch_is_checked_before_each_send() -> None:
    poster = Poster()
    flips = iter([False, True])
    sink(poster, stop=lambda: next(flips, True)).flush(review_state(3), T0, {})
    assert len(poster.calls) == 1


def test_outbox_is_bounded() -> None:
    st = review_state(notify.OUTBOX_MAX + 5)
    st["outbox"].append(queue_entry("approval_needed", "c" * 12, iso(T0)))
    counters: dict[str, int] = {}
    notify.trim_outbox(st, counters)
    queued = [n for n in st["outbox"] if n["status"] == "queued"]
    assert len(queued) == notify.OUTBOX_MAX and counters["notify_dropped"] == 6
    assert any(n["kind"] == "approval_needed" for n in queued)  # high priority stays


def test_stopped_tick_sends_nothing(tmp_path: Path, spool: Path) -> None:
    (tmp_path / "STOP").touch()
    poster = Poster()
    make(tmp_path, spool, sink=sink(poster)).tick()
    assert poster.calls == []


def test_heartbeat_reports_the_outbox(tmp_path: Path, spool: Path) -> None:
    poster = Poster(status=500)
    report = base._early_warning(tmp_path / "ew.json", "a" * 16)
    core = make(tmp_path, spool, early_warning=report, sink=sink(poster))
    res = core.tick()
    body = base.ec.heartbeat_metrics(core.state_dir, res, started=T0, now=T0)
    assert 'hardshell_events_outbox{kind="queued"} 1.000' in body
    assert 'hardshell_events_notices{kind="failed"} 1.000' in body
    assert state(tmp_path)["outbox"][0]["last_status"] == 500


def test_unparsable_url_is_a_configuration_error() -> None:
    for url in ("https://[broken/hook", "https://[::1", "http://[zz]/x"):
        with pytest.raises(notify.SinkMisconfigured):
            notify.check_url(url)


def test_a_failing_receiver_costs_a_bounded_number_of_attempts(tmp_path: Path, spool: Path) -> None:
    poster = Poster(status=503)
    st = {"outbox": [], "sent": {}, "sent_times": [], "events": {}}
    for i in range(20):
        st["outbox"].append(
            {"kind": "job_failed", "dedupe_key": f"{i:012x}", "status": "queued",
             "created_at": notify.iso(T0), "task": "evidence-pack", "outcome": "exit_1"}
        )  # fmt: skip
    counters: dict[str, int] = {}
    sink(poster).flush(st, T0, counters)
    # One outage must not hold the state lock for every queued notice.
    assert len(poster.calls) == notify.FAILURES_PER_FLUSH
    assert counters["notify_failed"] == notify.FAILURES_PER_FLUSH


def test_job_notice_gets_a_real_event_row_and_never_the_zero_id() -> None:
    poster = Poster()
    st = review_state(1)  # review_due queued by a job timer: event_id is None
    ledger: dict = {"events": {}}
    sink(poster).flush(st, T0 + timedelta(minutes=1), {}, ledger=ledger)
    (body,) = poster.bodies()
    assert re.fullmatch(r"[0-9a-f]{16}", body["event_id"]) and body["event_id"] != "0" * 16
    event = ledger["events"][body["event_id"]]  # what `hardshell events show` reads
    assert event["source"] == "job" and event["subject"] == "daily_selfeval"
    assert st["outbox"][0]["event_id"] == body["event_id"]


def test_notice_without_an_event_is_rejected_not_sent_with_a_placeholder() -> None:
    poster = Poster()
    st = review_state(1, kind="resolved")  # not a job kind: no row can be made for it
    counters: dict[str, int] = {}
    sink(poster).flush(st, T0 + timedelta(minutes=1), counters)
    assert poster.calls == [] and st["outbox"][0]["status"] == "rejected"


def test_job_event_row_lost_before_the_ledger_was_saved_is_made_again() -> None:
    poster = Poster(status=503)
    st = review_state(1)
    ledger: dict = {"events": {}}
    s = sink(poster)
    s.flush(st, T0 + timedelta(minutes=1), {}, ledger=ledger)
    event_id = st["outbox"][0]["event_id"]
    ledger["events"].clear()  # the tick died before state.json was written
    poster.status = 200
    s.flush(st, T0 + timedelta(minutes=5), {}, ledger=ledger)
    assert poster.bodies()[-1]["event_id"] == event_id and event_id in ledger["events"]
    assert st["outbox"][0]["status"] == "sent"
