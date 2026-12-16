"""hardshell.eventcore follow-ups: verify, retry after the cooldown, give up; registered checks."""

from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hardshell.cli import app
from hardshell.eventcore import followup as fu
from tests import test_eventcore as base
from tests.test_eventcore import (
    POSTIZ,
    RESTART_OK,
    T0,
    Alerts,
    Clock,
    alert,
    answer,
    make,
    requests,
    state,
)

# Shared fixtures (the Stop Switch is pointed at tmp_path for every test).
spool = base.spool
no_stop = base.no_stop


def kinds(res) -> list[str]:
    return [n.split(":")[0] for n in res.notices]


def only_event(tmp_path: Path) -> dict:
    (event,) = state(tmp_path)["events"].values()
    return event


# --- remediation: verify, retry, give up ----------------------------------------------------


def test_restart_that_does_not_help_is_retried_once_after_the_cooldown_then_given_up(
    tmp_path: Path, spool: Path
) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((first, _),) = requests(spool)
    answer(spool, first, "ok", "ok", RESTART_OK)
    clock.advance(minutes=1)
    core.tick()
    assert only_event(tmp_path)["state"] == "verifying"
    clock.advance(minutes=14)
    core.tick()
    assert only_event(tmp_path)["state"] == "verifying"  # 15 minutes after the run
    clock.advance(minutes=1)
    core.tick()
    event = only_event(tmp_path)
    assert event["state"] == "waiting_retry" and event["outcome"] == "verify_failed"
    # The retry waits for the ops queue's 24 h cooldown from the runner's start (03:01),
    # plus a margin, not from our submission.
    assert event["ran_at"] == "2026-12-16T03:01:00Z"
    assert event["next_check_at"] == "2026-12-17T03:06:00Z"
    clock.advance(hours=23)
    core.tick()
    assert requests(spool) == []
    clock.advance(hours=1, minutes=6)
    core.tick()
    ((second, _),) = requests(spool)
    assert only_event(tmp_path)["attempts"] == 2
    answer(spool, second, "ok", "ok", RESTART_OK)
    core.tick()
    clock.advance(minutes=16)
    res = core.tick()
    event = only_event(tmp_path)
    assert event["state"] == "given_up" and event["outcome"] == "verify_failed"
    assert kinds(res) == ["remediation_failed"]
    clock.advance(days=2)
    core.tick()
    assert requests(spool) == []  # given up: no third request while it keeps firing
    # When it finally clears, the person who was told hears that too.
    alerts.current = []
    assert kinds(core.tick()) == ["resolved"]


def test_a_retry_that_meets_the_cooldown_is_not_an_attempt(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((first, _),) = requests(spool)
    answer(spool, first, "error", "exit_1", {"ok": False, "stage": "restart"})
    core.tick()
    clock.advance(hours=25)
    core.tick()
    ((second, _),) = requests(spool)
    answer(spool, second, "rejected", "cooldown", None)
    clock.advance(minutes=1)
    res = core.tick()
    event = only_event(tmp_path)
    assert event["state"] == "waiting_retry" and event["attempts"] == 1
    assert event["outcome"] == "not_run:cooldown" and res.given_up == []
    clock.advance(hours=1)
    core.tick()
    assert len(requests(spool)) == 1  # asked again; the second try is still to come


def test_alert_that_clears_before_the_verify_time_resolves(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    core.tick()
    ((request_id, _),) = requests(spool)
    answer(spool, request_id, "ok", "ok", RESTART_OK)
    core.tick()
    alerts.current = []
    clock.advance(minutes=5)
    res = core.tick()
    assert res.notices == []  # nothing was escalated, so nothing to tell
    event = only_event(tmp_path)
    assert event["state"] == "resolved" and event["attempts"] == 1


def test_failed_run_is_retried_then_given_up(tmp_path: Path, spool: Path) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("AppRestartLoop", "warning", container=POSTIZ)]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    for _ in range(2):
        core.tick()
        ((request_id, _),) = requests(spool)
        answer(spool, request_id, "error", "exit_1", {"ok": False, "stage": "verify_failed"})
        res = core.tick()
        clock.advance(hours=25)  # past the cooldown from the runner's start
    event = only_event(tmp_path)
    assert event["state"] == "given_up" and event["attempts"] == 2
    assert kinds(res) == ["remediation_failed"]
    report = (tmp_path / "state" / "reports" / f"{event['id']}.md").read_text()
    assert report.count("### ❌ 自動修復が完了しなかった") == 2


def _report(path: Path, residue: bool, mtime: float) -> None:
    location = "home/r/actions-runner/_work/_update/x" if residue else "usr/lib/x"
    path.write_text(json.dumps({"findings": [{"location": location, "severity": "high"}]}))
    os.utime(path, (mtime, mtime))


def test_runner_prune_waits_for_a_newer_report(tmp_path: Path, spool: Path) -> None:
    clock = Clock()
    report = tmp_path / "daily-latest.json"
    _report(report, True, T0.timestamp() - 3600)
    core = make(tmp_path, spool, clock=clock, report=report)
    core.tick()
    ((request_id, _),) = requests(spool)
    answer(spool, request_id, "ok", "ok", {"ok": True, "stage": "pruned", "removed": ["x"]})
    core.tick()
    clock.advance(hours=1)
    core.tick()
    assert only_event(tmp_path)["state"] == "verifying"  # no newer report yet: wait
    # The next daily report still has residue: the prune did not work.
    _report(report, True, clock.at.timestamp())
    clock.advance(hours=1)
    core.tick()
    event = only_event(tmp_path)
    assert event["state"] == "waiting_retry" and event["outcome"] == "verify_failed"


def test_runner_prune_without_any_newer_report_fails_after_48h(tmp_path: Path, spool: Path) -> None:
    clock = Clock()
    report = tmp_path / "daily-latest.json"
    _report(report, True, T0.timestamp() - 3600)
    core = make(tmp_path, spool, clock=clock, report=report)
    core.tick()
    ((request_id, _),) = requests(spool)
    answer(spool, request_id, "ok", "ok", {"ok": True, "stage": "pruned", "removed": ["x"]})
    core.tick()
    for _ in range(49):
        clock.advance(hours=1)
        core.tick()
    assert only_event(tmp_path)["outcome"] == "no_new_report"


# --- registered checks ----------------------------------------------------------------------


def register(tmp_path: Path, *args: str) -> str:
    out = CliRunner().invoke(
        app, ["events", "check", "add", "--state-dir", str(tmp_path / "state"), *args]
    )
    assert out.exit_code == 0, out.output
    return out.output.strip()


def test_alert_cleared_check_passes_and_reports(
    tmp_path: Path, spool: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alerts, clock = Alerts(), Clock()
    alerts.current = [alert("ContainerDown", "warning", name="factory-nginx")]
    core = make(tmp_path, spool, alerts=alerts, clock=clock)
    check_id = register(
        tmp_path, "--kind", "alert-cleared", "--alert", "ContainerDown",
        "--label", "name=factory-nginx", "--after", "1h", "--every", "6h", "--tries", "2",
        "--ref", "PR #999 / item 120",
    )  # fmt: skip
    clock.at = fu_now()
    core.tick()
    event = state(tmp_path)["events"][check_id]
    assert event["state"] == "waiting_check" and event["route"] == "check"
    assert not list((tmp_path / "state" / "inbox").glob("*.json"))  # consumed
    clock.advance(hours=1)
    core.tick()
    assert state(tmp_path)["events"][check_id]["attempts"] == 1  # still firing: one fail
    alerts.current = []
    clock.advance(hours=6)
    res = core.tick()
    assert res.notices == [f"resolved:{check_id}"]
    event = state(tmp_path)["events"][check_id]
    assert event["state"] == "resolved" and event["outcome"] == "check_passed"
    text = (tmp_path / "state" / "reports" / f"{check_id}.md").read_text()
    assert "合格: alert-cleared: ContainerDown" in text and "参照: PR #999 / item 120" in text


def fu_now():
    from datetime import UTC, datetime

    return datetime.now(UTC).replace(microsecond=0)


def test_check_gives_up_after_its_tries(tmp_path: Path, spool: Path) -> None:
    clock = Clock()
    core = make(tmp_path, spool, clock=clock, alertmanager=None, query=lambda url, expr: [{"v": 1}])
    check_id = register(
        tmp_path, "--kind", "promql-empty", "--expr", 'up{job="db"} == 0',
        "--after", "30m", "--every", "1h", "--tries", "3",
    )  # fmt: skip
    clock.at = fu_now()
    notices = []
    for _ in range(4 * 60):
        clock.advance(minutes=1)
        notices += core.tick().notices
    event = state(tmp_path)["events"][check_id]
    assert event["state"] == "given_up" and event["attempts"] == 3
    assert notices == [f"check_failed:{check_id}"]
    assert check_id not in state(tmp_path)["open"].values()


def test_unknown_is_not_a_try_but_has_a_deadline(tmp_path: Path, spool: Path) -> None:
    def down(url: str, expr: str) -> list:
        raise ValueError("connection refused")

    clock = Clock()
    core = make(tmp_path, spool, clock=clock, alertmanager=None, query=down)
    check_id = register(
        tmp_path, "--kind", "promql-empty", "--expr", "x", "--after", "1m", "--every", "5m",
        "--tries", "1",
    )  # fmt: skip
    clock.at = fu_now()
    core.tick()
    clock.advance(minutes=1)
    core.tick()
    event = state(tmp_path)["events"][check_id]
    assert event["attempts"] == 0 and event["state"] == "waiting_check"
    notices = []
    for _ in range(4):
        clock.advance(minutes=10)
        notices += core.tick().notices
    event = state(tmp_path)["events"][check_id]
    assert event["outcome"] == "unverifiable" and notices == [f"check_failed:{check_id}"]


def test_opsq_ok_and_case_cleared_checks(tmp_path: Path, spool: Path) -> None:
    ew = tmp_path / "early-warning.json"
    ew.write_text(json.dumps({"cases": [{"case_id": "nginx:CVE-1:asset", "status": "fixed"}]}))
    (spool / "results" / "req-000001.json").write_text(
        json.dumps({"outcome": "ok", "reason": "ok", "output_tail": 'REPORT {"ok": true}'})
    )
    sources = fu.Sources(firing=[], spool=spool, early_warning=ew)
    spec = lambda **kw: fu.parse_check(  # noqa: E731
        {"schema": fu.CHECK_SCHEMA, "after": 60, "every": 300, "tries": 1,
         "created_at": "2026-12-16T00:00:00Z", **kw}
    )  # fmt: skip
    assert fu.evaluate(spec(kind="opsq-ok", request="req-000001"), sources) == "pass"
    assert fu.evaluate(spec(kind="opsq-ok", request="req-000002"), sources) == "unknown"
    assert fu.evaluate(spec(kind="case-cleared", case="nginx:CVE-1:asset"), sources) == "pass"
    ew.write_text(json.dumps({"cases": [{"case_id": "nginx:CVE-1:asset", "status": "affected"}]}))
    assert fu.evaluate(spec(kind="case-cleared", case="nginx:CVE-1:asset"), sources) == "fail"
    assert fu.evaluate(spec(kind="case-cleared", case="other"), sources) == "pass"
    ew.write_text("{broken")
    assert fu.evaluate(spec(kind="case-cleared", case="other"), sources) == "unknown"
    no_pull = fu.Sources(firing=None, spool=spool)
    assert fu.evaluate(spec(kind="alert-cleared", alert="Xy"), no_pull) == "unknown"


def test_same_registration_twice_is_one_check(tmp_path: Path, spool: Path) -> None:
    core = make(tmp_path, spool, alertmanager=None)
    inbox = tmp_path / "state" / "inbox"
    inbox.mkdir(parents=True)
    payload = {"schema": fu.CHECK_SCHEMA, "kind": "opsq-ok", "request": "req-000001",
               "after": 60, "every": 300, "tries": 1, "created_at": "2026-12-16T00:00:00Z",
               "ref": ""}  # fmt: skip
    (inbox / "a.json").write_text(json.dumps(payload))
    (inbox / "b.json").write_text(json.dumps(payload))
    core.tick()
    assert len(state(tmp_path)["events"]) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "rm-rf"},
        {"extra": 1},
        {"after": 10},
        {"every": 10**9},
        {"tries": 0},
        {"tries": True},
        {"request": "../../etc/passwd"},
        {"alert": "X"},  # alert does not belong to opsq-ok
        {"ref": "line\nbreak"},
        {"created_at": "today"},
        {"created_at": "2026-99-99T00:00:00Z"},
    ],
)
def test_parse_check_rejects(change: dict) -> None:
    payload = {"schema": fu.CHECK_SCHEMA, "kind": "opsq-ok", "request": "req-000001",
               "after": 60, "every": 300, "tries": 1,
               "created_at": "2026-12-16T00:00:00Z"}  # fmt: skip
    fu.parse_check(payload)
    with pytest.raises(fu.CheckInvalid):
        fu.parse_check({**payload, **change})


def test_invalid_registration_in_the_inbox_is_dropped(tmp_path: Path, spool: Path) -> None:
    core = make(tmp_path, spool, alertmanager=None)
    inbox = tmp_path / "state" / "inbox"
    inbox.mkdir(parents=True)
    (inbox / "bad.json").write_text(json.dumps({"schema": fu.CHECK_SCHEMA, "kind": "rm"}))
    bad_date = {"schema": fu.CHECK_SCHEMA, "kind": "opsq-ok", "request": "req-000001",
                "after": 60, "every": 300, "tries": 1,
                "created_at": "2026-99-99T00:00:00Z"}  # fmt: skip
    (inbox / "date.json").write_text(json.dumps(bad_date))
    core.tick()
    st = state(tmp_path)
    assert st["events"] == {} and st["counters"]["inbox_rejected"] == 2
    assert list(inbox.iterdir()) == []  # consumed, so the next tick does not trip on it
    core.tick()


def test_cli_rejects_bad_durations(tmp_path: Path) -> None:
    out = CliRunner().invoke(
        app, ["events", "check", "add", "--state-dir", str(tmp_path), "--kind", "opsq-ok",
              "--request", "req-000001", "--after", "soon"],
    )  # fmt: skip
    assert out.exit_code == 2 and not (tmp_path / "inbox").exists()
    assert fu.parse_duration("90m") == 5400
    assert timedelta(seconds=fu.parse_duration("2d")) == timedelta(days=2)
