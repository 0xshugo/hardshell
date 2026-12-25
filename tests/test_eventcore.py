"""hardshell.eventcore: ingest, routing, requests through the ops queue, reports, Stop Switch."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from hardshell.eventcore import core as ec
from hardshell.eventcore import ingest, routes, stopswitch
from hardshell.eventcore.metrics import format_task_metrics, push_task_metrics
from hardshell.opsq.verbs import RESTART_CONTAINERS, parse_request

POSTIZ = RESTART_CONTAINERS[0]
T0 = datetime(2026, 12, 16, 3, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.at = T0

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **kw: float) -> None:
        self.at += timedelta(**kw)


class Alerts:
    """Stand-in for the Alertmanager pull."""

    def __init__(self) -> None:
        self.current: list[dict] = []
        self.fail = False

    def __call__(self, url: str) -> list[dict]:
        if self.fail:
            raise ingest.IngestError("ConnectError")
        return [ingest.normalise_alert(a) for a in self.current]


def alert(
    alertname: str, /, severity: str = "critical", starts: datetime = T0, **labels: str
) -> dict:
    return {
        "labels": {"alertname": alertname, "severity": severity, **labels},
        "startsAt": starts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "status": {"state": "active"},
        "fingerprint": "abc123",
    }


@pytest.fixture
def spool(tmp_path: Path) -> Path:
    for name in ("requests", "results"):
        (tmp_path / "spool" / name).mkdir(parents=True)
    return tmp_path / "spool"


@pytest.fixture(autouse=True)
def no_stop(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(stopswitch, "STOP_FILE", tmp_path / "STOP")
    monkeypatch.delenv(stopswitch.STOP_ENV, raising=False)


class Prometheus:
    """Stand-in for Prometheus: ALERTS holds what Alertmanager holds, unless told otherwise."""

    def __init__(self, alerts: Alerts) -> None:
        self.alerts = alerts
        self.missing: set[str] = set()  # alert names Prometheus does not have
        self.queries: list[str] = []

    def __call__(self, url: str, expr: str) -> list:
        self.queries.append(expr)
        if not expr.startswith("ALERTS{"):
            return []
        want = dict(re.findall(r'(\w+)="([^"]*)"', expr))
        assert want.pop("alertstate") == "firing"
        hits = []
        for raw in self.alerts.current:
            labels = raw["labels"]
            if labels["alertname"] in self.missing:
                continue
            if all(labels.get(k) == v for k, v in want.items()):
                hits.append({"metric": labels, "value": [0, "1"]})
        return hits


def make(tmp_path: Path, spool: Path, **kw) -> ec.EventCore:
    kw.setdefault("report", None)
    kw.setdefault("early_warning", None)
    kw.setdefault("alertmanager", "http://127.0.0.1:9093")
    alerts = kw.pop("alerts", Alerts())
    kw.setdefault("query", Prometheus(alerts))
    core = ec.EventCore(
        state_dir=tmp_path / "state",
        spool_dir=spool,
        now=kw.pop("clock", Clock()),
        fetch=alerts,
        **kw,
    )
    return core


def requests(spool: Path) -> list[tuple[str, dict]]:
    return [
        (p.stem, parse_request(p.read_bytes()).as_dict())
        for p in sorted((spool / "requests").glob("*.json"))
    ]


def answer(spool: Path, request_id: str, outcome: str, reason: str, helper: dict | None) -> None:
    (spool / "requests" / f"{request_id}.json").unlink()
    tail = None if helper is None else "REPORT " + json.dumps(helper)
    (spool / "results" / f"{request_id}.json").write_text(
        json.dumps(
            {
                "outcome": outcome,
                "reason": reason,
                "started_at": "2026-12-16T03:01:00+00:00",
                "output_tail": tail,
                "log_ref": f"opsd.jsonl#id={request_id}",
            }
        )
    )


def state(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "state" / "state.json").read_text())


RESTART_OK = {
    "verb": "restart-container", "container": POSTIZ, "ok": True, "stage": "verified",
    "before": "true healthy", "after_120s": "true healthy",
    "pm2_60s": [{"name": "orchestrator", "restarts": 0}],
    "pm2_120s": [{"name": "orchestrator", "restarts": 0}],
}  # fmt: skip


# --- routing --------------------------------------------------------------------------------


def test_route_table_is_fixed_and_only_uses_approved_verbs() -> None:
    assert routes.route_for("AppRestartLoop", {"container": POSTIZ}, "warning").name == (
        "app-restart-loop"
    )
    # Another container's loop is only watched: restart-container allows postiz only.
    assert routes.route_for("AppRestartLoop", {"container": "task-api"}, "warning").name == (
        "warning"
    )
    assert routes.route_for("HardshellActionableCase", {}, "critical").name == "actionable-summary"
    case = {"case": "a" * 16}
    assert routes.route_for("HardshellActionableCase", case, "critical").name == "actionable-case"
    assert routes.route_for("HostRootDiskHigh", {}, "critical").name == "critical"
    assert routes.route_for("HostRootDiskHigh", {}, "warning").name == "warning"
    verbs = {r.action.verb for r in routes.ROUTES.values() if r.action}
    assert verbs == {"restart-container", "runner-prune"}


def test_firing_loop_requests_one_restart_and_collects_the_report(
    tmp_path: Path, spool: Path
) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [
        alert("AppRestartLoop", "warning", container=POSTIZ, app="orchestrator"),
        alert("AppRestartLoop", "warning", container=POSTIZ, app="worker"),
        alert("AppRestartLoop", "warning", container="task-api", app="x"),
    ]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    res = core.tick()
    assert len(res.new_events) == 2  # postiz (two apps, one key) and task-api
    ((request_id, body),) = requests(spool)
    assert body["verb"] == "restart-container" and body["args"] == [POSTIZ]
    assert body["requested_by"] == "orca-control" and body["ref"].startswith("event-core ")
    core.tick()  # no second request while one is pending
    assert len(requests(spool)) == 1
    answer(spool, request_id, "ok", "ok", RESTART_OK)
    clock.advance(minutes=2)
    core.tick()
    st = state(tmp_path)
    (event,) = [e for e in st["events"].values() if e["route"] == "app-restart-loop"]
    assert event["state"] == "verifying" and event["outcome"] == "ok" and event["attempts"] == 1
    text = (tmp_path / "state" / "reports" / f"{event['id']}.md").read_text()
    assert text.startswith(f"### ✅ 自動修復完了: {POSTIZ} をコンテナ単位で再起動")
    # The alert clears: the event resolves and the report gets a closing note.
    alerts.current = [alerts.current[2]]
    clock.advance(minutes=5)
    res = core.tick()
    assert event["id"] in res.resolved
    event = state(tmp_path)["events"][event["id"]]
    assert event["state"] == "resolved" and event["resolved_at"]
    assert (
        "解消: AppRestartLoop" in (tmp_path / "state" / "reports" / f"{event['id']}.md").read_text()
    )


def test_result_is_collected_after_the_alert_cleared(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((request_id, _),) = requests(spool)
    alerts.current = []  # the restart cleared the alert before the next tick
    clock.advance(minutes=1)
    res = core.tick()
    assert res.resolved == []
    (event,) = state(tmp_path)["events"].values()
    assert event["state"] == "requested" and event["cleared"] == "alert_cleared"
    answer(spool, request_id, "failed", "exit_1", {"ok": False, "stage": "restart"})
    clock.advance(minutes=1)
    res = core.tick()
    assert res.resolved == [event["id"]] and res.given_up == []
    event = state(tmp_path)["events"][event["id"]]
    assert event["state"] == "resolved" and event["outcome"] == "exit_1"
    assert "cleared" not in event
    text = (tmp_path / "state" / "reports" / f"{event['id']}.md").read_text()
    assert "解消: AppRestartLoop" in text and POSTIZ in text


def test_not_run_results_are_not_attempts_and_are_asked_again(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((request_id, _),) = requests(spool)
    answer(spool, request_id, "rejected", "deferred_resource_guard", None)
    core.tick()
    (event,) = state(tmp_path)["events"].values()
    assert event["state"] == "new" and event["attempts"] == 0
    assert event["outcome"] == "not_run:deferred_resource_guard"
    core.tick()
    assert requests(spool) == []  # waits 10 minutes
    clock.advance(minutes=10)
    core.tick()
    assert len(requests(spool)) == 1


def test_missing_queue_escalates_at_once(tmp_path: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, tmp_path / "no-spool", alerts=alerts)
    res = core.tick()
    (event,) = state(tmp_path)["events"].values()
    assert event["state"] == "given_up" and event["outcome"] == "queue_unavailable"
    assert res.notices == [f"remediation_failed:{event['id']}"]
    core.tick()  # still firing: no second notice, no new event
    st = state(tmp_path)
    assert len(st["events"]) == 1 and len(st["outbox"]) == 1


def test_no_result_counts_as_a_failure(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    clock.advance(minutes=31)
    core.tick()
    (event,) = state(tmp_path)["events"].values()
    assert event["outcome"] == "no_result"
    assert event["state"] in ("given_up", "waiting_retry")


def test_cooldown_result_means_it_ran_elsewhere(tmp_path: Path, spool: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts)
    core.tick()
    ((request_id, _),) = requests(spool)
    answer(spool, request_id, "rejected", "cooldown", None)
    core.tick()
    (event,) = state(tmp_path)["events"].values()
    assert event["state"] == "verifying" and event["outcome"] == "cooldown"


# --- ingest ---------------------------------------------------------------------------------


def test_unreadable_alertmanager_resolves_nothing(tmp_path: Path, spool: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("HostRootDiskHigh")]
    core = make(tmp_path, spool, alerts=alerts)
    core.tick()
    alerts.fail = True
    res = core.tick()
    assert res.ingest_ok is False and ec.exit_code(res) == 1
    assert len(state(tmp_path)["open"]) == 1
    alerts.fail = False
    alerts.current = []
    core.tick()
    assert state(tmp_path)["open"] == {}


def test_inbox_webhook_payload_is_ingested_and_consumed(tmp_path: Path, spool: Path) -> None:
    core = make(tmp_path, spool, alertmanager=None)
    inbox = tmp_path / "state" / "inbox"
    inbox.mkdir(parents=True)
    payload = {"version": "4", "status": "firing", "alerts": [
        {"status": "firing", "labels": {"alertname": "HostRootDiskHigh", "severity": "critical"},
         "startsAt": "2026-12-16T02:00:00Z"},
        {"status": "firing", "labels": {"no": "alertname"}, "startsAt": "2026-12-16T02:00:00Z"},
    ]}  # fmt: skip
    (inbox / "a.json").write_text(json.dumps(payload))
    (inbox / ".partial.json").write_text("{")
    (inbox / "junk.json").write_text("not json")
    core.tick()
    st = state(tmp_path)
    assert len(st["open"]) == 1
    assert st["counters"]["inbox_rejected"] == 2
    assert sorted(p.name for p in inbox.iterdir()) == [".partial.json"]
    # A resolved payload closes it (no pull: inbox-only events are closed by the inbox).
    payload["alerts"] = [dict(payload["alerts"][0], status="resolved")]
    (inbox / "b.json").write_text(json.dumps(payload))
    core.tick()
    assert state(tmp_path)["open"] == {}


def test_inbox_refuses_links(tmp_path: Path, spool: Path) -> None:
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"version": "4", "alerts": []}))
    os.symlink(target, inbox / "link.json")
    batch = ingest.read_inbox(inbox)
    assert batch.rejected == 1 and batch.alerts == []


def test_normalise_alert_rejects_bad_shapes() -> None:
    good = alert("X")
    assert ingest.normalise_alert(good)["status"] == "firing"
    assert ingest.normalise_alert(dict(good, startsAt="yesterday")) is None
    assert ingest.normalise_alert(dict(good, labels={"alertname": "X", "bad-name": "v"})) is None
    assert ingest.normalise_alert(dict(good, labels={"alertname": "X", "a": "v" * 300})) is None
    assert ingest.normalise_alert(dict(good, fingerprint="../etc")) is None


def test_fetch_alertmanager_uses_v2_active_only() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, json=[alert("X"), {"labels": "bad"}])

    got = ingest.fetch_alertmanager(transport=httpx.MockTransport(handler))
    assert len(got) == 1
    assert seen["url"].startswith("http://127.0.0.1:9093/api/v2/alerts?")
    assert "silenced=false" in seen["url"] and "inhibited=false" in seen["url"]

    def broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://example.com"})

    with pytest.raises(ingest.IngestError):
        ingest.fetch_alertmanager(transport=httpx.MockTransport(broken))

    def too_many(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[alert("X")] * (ingest.MAX_ALERTS + 1))

    # A cut list would resolve the alerts left out: the poll counts as unreadable.
    with pytest.raises(ingest.IngestError, match="too_many_alerts"):
        ingest.fetch_alertmanager(transport=httpx.MockTransport(too_many))


# --- runner residue from the daily report ---------------------------------------------------


def _report(tmp_path: Path, locations: list[str]) -> Path:
    path = tmp_path / "daily-latest.json"
    findings = [{"id": f"CVE-{i}", "location": loc, "severity": "high"} for i, loc in
                enumerate(locations)]  # fmt: skip
    path.write_text(json.dumps({"summary": {}, "findings": findings}))
    return path


def test_runner_residue_requests_prune_and_clean_report_resolves(
    tmp_path: Path, spool: Path
) -> None:
    report = _report(tmp_path, ["home/r/actions-runner/_work/_update/externals/z"])
    core = make(tmp_path, spool, report=report)
    core.tick()
    ((request_id, body),) = requests(spool)
    assert body["verb"] == "runner-prune" and "_work/_update=1" in body["reason"]
    helper = {"verb": "runner-prune", "ok": True, "stage": "pruned", "bytes": 1,
              "removed": ["_work/_update"], "current_externals": "externals.2.338.2"}  # fmt: skip
    answer(spool, request_id, "ok", "ok", helper)
    core.tick()
    (event,) = state(tmp_path)["events"].values()
    assert event["state"] == "verifying"
    later = os.stat(report).st_mtime + 86_400
    _report(tmp_path, ["usr/lib/other"])
    os.utime(report, (later, later))
    core.tick()
    event = state(tmp_path)["events"][event["id"]]
    assert event["state"] == "resolved" and event["outcome"] == "ok"


# --- notices --------------------------------------------------------------------------------


def test_new_critical_waits_15_minutes_and_resolved_follows(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("HostRootDiskHigh", starts=T0)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    assert core.tick().notices == []
    clock.advance(minutes=15)
    res = core.tick()
    assert [n.split(":")[0] for n in res.notices] == ["new_critical"]
    assert core.tick().notices == []
    alerts.current = []
    res = core.tick()
    assert [n.split(":")[0] for n in res.notices] == ["resolved"]


def test_warnings_are_quiet_until_chronic(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    kinds = []
    for episode in range(3):
        alerts.current = [alert("HostMemoryAvailableLow", "warning", starts=clock.at)]
        kinds += [n.split(":")[0] for n in core.tick().notices]
        alerts.current = []
        clock.advance(hours=1)
        kinds += [n.split(":")[0] for n in core.tick().notices]
        clock.advance(hours=10)
    assert kinds == ["chronic_alert"]  # third episode within 7 days
    # Continuous firing for 72 h is chronic too, once per 7 days per key.
    alerts.current = [alert("HostRootDiskHigh", "warning", starts=clock.at)]
    core.tick()
    clock.advance(hours=72)
    assert [n.split(":")[0] for n in core.tick().notices] == ["chronic_alert"]
    clock.advance(hours=24)
    assert core.tick().notices == []


def _early_warning(path: Path, *case_ids: str, at: datetime = T0) -> Path:
    cases = [{"case_id": c, "status": "actionable", "product": "nginx"} for c in case_ids]
    cases.append({"case_id": "f" * 16, "status": "potentially_affected"})
    path.write_text(json.dumps({"cases": cases}))
    os.utime(path, (at.timestamp(), at.timestamp()))
    return path


def test_each_actionable_case_needs_its_own_approval(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    # The aggregate alert only counts cases: it is watched, never announced.
    alerts.current = [alert("HardshellActionableCase", status="actionable")]
    report = _early_warning(tmp_path / "ew.json", "a" * 16)
    core = make(tmp_path, spool, alerts=alerts, clock=clock, early_warning=report)
    res = core.tick()
    assert [n.split(":")[0] for n in res.notices] == ["approval_needed"]
    assert requests(spool) == []
    # A second case while the first is still actionable: a second approval.
    clock.advance(minutes=30)
    _early_warning(report, "a" * 16, "b" * 16, at=clock())
    res = core.tick()
    assert [n.split(":")[0] for n in res.notices] == ["approval_needed"]
    st = state(tmp_path)
    routes = sorted(e["route"] for e in st["events"].values())
    assert routes == ["actionable-case", "actionable-case", "actionable-summary"]
    # The first case is fixed: only its event resolves (and tells the receiver).
    clock.advance(minutes=30)
    _early_warning(report, "b" * 16, at=clock())
    res = core.tick()
    assert [n.split(":")[0] for n in res.notices] == ["resolved"]
    assert len(res.resolved) == 1


def test_unreadable_early_warning_resolves_no_case(tmp_path: Path, spool: Path) -> None:
    clock = Clock()
    report = _early_warning(tmp_path / "ew.json", "a" * 16)
    core = make(tmp_path, spool, clock=clock, early_warning=report)
    core.tick()
    clock.advance(minutes=5)
    report.write_text("{broken")
    os.utime(report, (clock().timestamp(), clock().timestamp()))
    res = core.tick()
    assert res.resolved == [] and res.errors == ["early-warning: JSONDecodeError"]


# --- Stop Switch ----------------------------------------------------------------------------


def test_stop_switch_stops_everything(tmp_path: Path, spool: Path) -> None:
    (tmp_path / "STOP").touch()
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts)
    res = core.tick()
    assert res.stopped and ec.exit_code(res) == stopswitch.EXIT_STOPPED
    assert requests(spool) == []
    # Only the heartbeat's first run is kept, so the watchdog counts a stop from the start.
    saved = state(tmp_path)
    assert saved["events"] == {} and saved["heartbeat"] == {"first_run": ec.iso(T0)}
    core.now.advance(minutes=30)
    core.tick()
    assert state(tmp_path)["heartbeat"] == {"first_run": ec.iso(T0)}
    body = ec.heartbeat_metrics(core.state_dir, res, started=core.now(), now=core.now())
    assert f"hardshell_job_last_success_timestamp_seconds {T0.timestamp():.3f}" in body


def test_stop_switch_override_only_adds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    extra = tmp_path / "extra.STOP"
    monkeypatch.setenv(stopswitch.STOP_ENV, str(extra))
    assert stopswitch.stop_files()[0] == tmp_path / "STOP"  # the shared file stays first
    assert not stopswitch.stop_engaged()
    extra.touch()
    assert stopswitch.stop_engaged()
    extra.unlink()
    (tmp_path / "STOP").touch()
    assert stopswitch.stop_engaged()


def test_stop_switch_engaged_mid_tick_stops_requests(tmp_path: Path, spool: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    calls = iter([False, True])
    core = make(tmp_path, spool, alerts=alerts, stop=lambda: next(calls, True))
    res = core.tick()
    assert res.stopped and requests(spool) == []


def test_unreadable_stop_file_counts_as_engaged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_lstat = os.lstat

    def denied(path: object, *args: object, **kwargs: object) -> os.stat_result:
        # Only the stop file is unreadable; pytest's own tmp_path cleanup still needs lstat.
        if Path(str(path)) == tmp_path / "STOP":
            raise PermissionError
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(stopswitch.os, "lstat", denied)
    assert stopswitch.stop_engaged()


# --- state, dry run, metrics ----------------------------------------------------------------


def test_dry_run_requests_and_saves_nothing(tmp_path: Path, spool: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    res = make(tmp_path, spool, alerts=alerts, dry_run=True).tick()
    assert res.requested and res.requested[0].endswith(":dry-run")
    assert requests(spool) == [] and not (tmp_path / "state" / "state.json").exists()


def test_broken_state_is_refused_not_reset(tmp_path: Path, spool: Path) -> None:
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "state.json").write_text("{broken")
    with pytest.raises(RuntimeError):
        make(tmp_path, spool).tick()
    assert (tmp_path / "state" / "state.json").read_text() == "{broken"


def test_closed_events_are_pruned_after_30_days(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("HostRootDiskHigh", "warning")]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    alerts.current = []
    core.tick()
    clock.advance(days=31)
    core.tick()
    assert state(tmp_path)["events"] == {}


def test_heartbeat_metrics(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("HostRootDiskHigh")]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    res = core.tick()
    body = ec.heartbeat_metrics(core.state_dir, res, started=T0, now=T0 + timedelta(seconds=2))
    assert f"hardshell_job_last_success_timestamp_seconds {T0.timestamp():.3f}" in body
    assert "hardshell_job_expected_interval_seconds 60.000" in body
    assert 'hardshell_events_open{kind="critical"} 1.000' in body
    assert "hardshell_job_stop_switch 0.000" in body


def test_push_task_metrics_url_and_failures() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["method"] = request.method
        return httpx.Response(200)

    body = format_task_metrics(last_run=1, last_success=1, exit_code=0, expected_interval=60)
    assert push_task_metrics(
        "event-core", body, url="http://127.0.0.1:9091/", transport=httpx.MockTransport(handler)
    )
    assert seen == {
        "url": "http://127.0.0.1:9091/metrics/job/hardshell_jobs/task/event-core",
        "method": "PUT",
    }
    assert not push_task_metrics("event-core", body, url="")
    with pytest.raises(ValueError):
        push_task_metrics("../x", body, url="http://127.0.0.1:9091")
    with pytest.raises(ValueError):
        format_task_metrics(
            last_run=1, last_success=1, exit_code=0, expected_interval=1,
            extra={"other_metric": {"a": 1}},
        )  # fmt: skip


# --- review S1 / S4 / N1 --------------------------------------------------------------------


def test_alert_only_in_alertmanager_requests_nothing(tmp_path: Path, spool: Path) -> None:
    """A forged AppRestartLoop (POSTed to Alertmanager, never evaluated by Prometheus)."""
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    prom = Prometheus(alerts)
    prom.missing.add("AppRestartLoop")
    core = make(tmp_path, spool, alerts=alerts, clock=clock, query=prom)
    res = core.tick()
    assert requests(spool) == [] and res.requested == []
    assert prom.queries == [
        f'ALERTS{{alertname="AppRestartLoop",alertstate="firing",container="{POSTIZ}"}}'
    ]
    (event,) = state(tmp_path)["events"].values()
    assert event["outcome"] == "not_run:unconfirmed" and event["attempts"] == 0


def test_unreachable_prometheus_confirms_nothing(tmp_path: Path, spool: Path) -> None:
    alerts = Alerts()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]

    def down(url: str, expr: str) -> list:
        raise httpx.ConnectError("down")

    make(tmp_path, spool, alerts=alerts, query=down).tick()
    assert requests(spool) == []


def test_not_run_is_asked_again_at_most_six_times_then_given_up(
    tmp_path: Path, spool: Path
) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    notices = []
    for _ in range(ec.NOT_RUN_MAX):
        res = core.tick()
        ((request_id, _),) = requests(spool)
        answer(spool, request_id, "deferred", "deferred_resource_guard", None)
        clock.advance(minutes=1)
        res = core.tick()
        notices += res.notices
        clock.advance(minutes=10)
    event = list(state(tmp_path)["events"].values())[0]
    assert event["state"] == "given_up" and event["attempts"] == 0
    assert event["outcome"] == "not_run:deferred_resource_guard"
    assert [n.split(":")[0] for n in notices] == ["remediation_failed"]
    clock.advance(hours=1)
    core.tick()
    assert requests(spool) == []  # given up: no more requests while it fires


def test_one_bad_event_does_not_stop_the_tick(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((request_id, _),) = requests(spool)
    # Break the stored record: the collect step raises KeyError for this event only.
    st = state(tmp_path)
    (event,) = st["events"].values()
    del event["request_at"]
    event["request_id"] = "req-999999"
    (tmp_path / "state" / "state.json").write_text(json.dumps(st))
    alerts.current.append(alert("HostRootDiskHigh"))
    clock.advance(minutes=40)
    res = core.tick()
    st = state(tmp_path)
    broken = st["events"][event["id"]]
    assert broken["state"] == "given_up" and broken["outcome"] == "invalid:KeyError"
    assert len(st["events"]) == 2  # the other alert was still ingested and saved
    assert st["counters"]["event_errors"] == 1 and res.errors
