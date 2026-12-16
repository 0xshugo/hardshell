"""hardshell.eventcore.jobs: the fixed job table, the runner, its units and heartbeat."""

from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hardshell.eventcore import jobs, notify, stopswitch

ROOT = Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "operations" / "systemd"
# 2026-12-16 is a Wednesday; 00:00 UTC is 09:00 JST.
WED = datetime(2026, 12, 16, 0, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def no_stop(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(stopswitch, "STOP_FILE", tmp_path / "STOP")
    monkeypatch.delenv(stopswitch.STOP_ENV, raising=False)


class FakeRun:
    """Records argv; git status is clean unless told otherwise; scripts exit as told."""

    def __init__(self, exits: dict[str, int] | None = None, dirty: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.exits = exits or {}
        self.dirty = dirty

    def __call__(self, argv: list[str], **kw) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        if argv[:2] == ["git", "clone"]:
            Path(argv[-1], ".git").mkdir(parents=True)
        out = " M x\n" if self.dirty and "status" in argv else ""
        code = next((c for name, c in self.exits.items() if any(name in a for a in argv)), 0)
        return subprocess.CompletedProcess(argv, code, out, "")

    def scripts(self) -> list[str]:
        return [Path(c[2]).name for c in self.calls if c[0].endswith("python3")]


def runner(tmp_path: Path, run: FakeRun, now: datetime = WED, **kw) -> jobs.JobRunner:
    return jobs.JobRunner(
        state_dir=tmp_path / "jobs", data_dir=tmp_path / "data", run=run, now=lambda: now, **kw
    )


# --- the table ------------------------------------------------------------------------------


def test_job_table_keeps_the_scripts_own_limits() -> None:
    assert set(jobs.JOBS) == {
        "score-report", "feedback-queue", "feedback-filer", "evidence-pack", "upstream-metrics",
        "release-prep", "review-weekly",
    }  # fmt: skip
    flat = [" ".join(step) for job in jobs.JOBS.values() for step in job.steps]
    filer = next(s for s in flat if "filer.py" in s)
    assert filer.endswith("--apply")
    # The log goes to the writable data dir, not $HOME (ProtectSystem=strict).
    assert "--log {data}/feedback/filer.log" in filer
    for forbidden in ("--max", "--daily-max", "--stop-file", "--write", "--merge"):
        assert not any(forbidden in s.split() for s in flat), forbidden
    assert not any("/home/shugo" in s for s in flat)
    release = [s for s in flat if "prepare_release.py" in s]
    assert release == [
        "{py} -I {checkout}/scripts/release/prepare_release.py",
        "{py} -I {checkout}/scripts/release/prepare_release.py --open-pr",
    ]
    assert all(s.startswith("{py} -I {checkout}/scripts/") for s in flat)
    for job in jobs.JOBS.values():
        for step in job.steps:
            script = ROOT / step[2].replace("{checkout}/", "")
            assert script.is_file(), script


def test_every_job_has_a_timer_and_every_timer_a_job() -> None:
    prefix, suffix = len("hardshell-job-"), len(".timer")
    timers = {p.name[prefix:-suffix] for p in SYSTEMD.glob("hardshell-job-*.timer")}
    assert timers == set(jobs.JOBS)
    for task in timers:
        text = (SYSTEMD / f"hardshell-job-{task}.timer").read_text()
        assert f"Unit=hardshell-job@{task}.service" in text
        assert re.search(r"^OnCalendar=.+ Asia/Tokyo$", text, re.M)
        assert "Persistent=true" in text


def test_job_service_is_hardened_and_inert() -> None:
    text = (SYSTEMD / "hardshell-job@.service").read_text()
    for line in (
        "User=orca-control", "NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true",
        "CapabilityBoundingSet=", "ConditionPathExists=/etc/hardshell-events/jobs.env",
        "EnvironmentFile=-/etc/hardshell-events/notify.env", "SuccessExitStatus=4",
        "ExecStart=/opt/hardshell-executor/venv/bin/hardshell jobs run %i",
    ):  # fmt: skip
        assert re.search(rf"^{re.escape(line)}$", text, re.M), line
    assert "/home/shugo" not in text.split("[Service]")[1]


def test_first_weekday_of_month() -> None:
    jst = lambda *a: datetime(*a, 1, 0, tzinfo=UTC)  # noqa: E731 - 10:00 JST
    assert jobs.first_weekday_of_month(jst(2027, 1, 1))  # Friday the 1st
    assert not jobs.first_weekday_of_month(jst(2027, 1, 4))
    assert not jobs.first_weekday_of_month(jst(2026, 11, 1))  # Sunday
    assert jobs.first_weekday_of_month(jst(2026, 11, 2))  # Monday the 2nd
    assert not jobs.first_weekday_of_month(jst(2026, 11, 3))
    assert jobs.first_weekday_of_month(jst(2027, 5, 3))  # Saturday 1st -> Monday 3rd


# --- the runner -----------------------------------------------------------------------------


def test_successful_job_clones_syncs_runs_and_records(tmp_path: Path) -> None:
    run = FakeRun()
    r = runner(tmp_path, run)
    result = r.run_job("feedback-queue")
    assert result.exit_code == 0 and result.outcome == "ok"
    checkout = str(tmp_path / "jobs" / "checkout")
    assert run.calls[0][:3] == ["git", "clone", "--quiet"]
    assert ["git", "-C", checkout, "switch", "--quiet", "--detach", "origin/main"] in run.calls
    (script,) = [c for c in run.calls if c[0].endswith("python3")]
    assert script[:3] == [
        "/usr/bin/python3",
        "-I",
        f"{checkout}/scripts/feedback/feedback_queue.py",
    ]
    assert f"{tmp_path}/data/feedback/feedback-queue.jsonl" in script
    status = r.status("feedback-queue")
    assert status["last_success"] == "2026-12-16T00:00:00Z" and status["last_exit_code"] == 0


def test_dirty_checkout_is_refused(tmp_path: Path) -> None:
    (tmp_path / "jobs" / "checkout" / ".git").mkdir(parents=True)
    run = FakeRun(dirty=True)
    result = runner(tmp_path, run).run_job("evidence-pack")
    assert result.outcome == "checkout" and result.exit_code == 2 and run.scripts() == []


def test_stop_switch_runs_nothing(tmp_path: Path) -> None:
    (tmp_path / "STOP").touch()
    run = FakeRun()
    r = runner(tmp_path, run)
    result = r.run_job("feedback-filer")
    assert result.exit_code == stopswitch.EXIT_STOPPED and run.calls == []
    assert "last_success" not in r.status("feedback-filer")
    assert "hardshell_job_stop_switch 1.000" in r.metrics("feedback-filer", result)


def test_script_that_stopped_itself_is_not_a_success(tmp_path: Path) -> None:
    run = FakeRun(exits={"evidence_pack.py": 4})
    result = runner(tmp_path, run).run_job("evidence-pack")
    assert result.outcome == "stopped" and result.exit_code == 4


def test_filer_needs_todays_queue(tmp_path: Path) -> None:
    run = FakeRun()
    r = runner(tmp_path, run)
    assert r.run_job("feedback-filer").outcome == "dependency"
    assert run.scripts() == []
    r.run_job("feedback-queue")
    assert r.run_job("feedback-filer").outcome == "ok"
    assert run.scripts() == ["feedback_queue.py", "filer.py"]
    # Yesterday's queue does not count.
    later = runner(tmp_path, run, now=WED + timedelta(days=1))
    assert later.run_job("feedback-filer").outcome == "dependency"


def test_release_prep_only_on_the_first_weekday(tmp_path: Path) -> None:
    run = FakeRun()
    result = runner(tmp_path, run).run_job("release-prep")  # 16 December
    assert result.outcome == "skipped_day" and run.calls == []
    first = datetime(2027, 1, 1, 0, 30, tzinfo=UTC)
    result = runner(tmp_path, run, now=first).run_job("release-prep")
    assert result.outcome == "ok"
    assert run.scripts() == ["prepare_release.py", "prepare_release.py"]
    assert run.calls[-1][-1] == "--open-pr"


def test_release_prep_stops_after_a_failed_dry_run(tmp_path: Path) -> None:
    run = FakeRun(exits={"prepare_release.py": 2})
    first = datetime(2027, 1, 1, 0, 30, tzinfo=UTC)
    result = runner(tmp_path, run, now=first).run_job("release-prep")
    assert result.outcome == "step_failed" and run.scripts() == ["prepare_release.py"]


class Poster:
    def __init__(self, status: int = 200) -> None:
        self.bodies: list[dict] = []
        self.status = status

    def __call__(self, url: str, body: bytes, headers: dict) -> int:
        self.bodies.append(json.loads(body))
        return self.status


def test_a_failed_notice_is_retried_by_the_next_flush(tmp_path: Path) -> None:
    poster = Poster(status=503)
    sink = notify.Sink(url="https://sink.invalid/x", post=poster)
    r = runner(tmp_path, FakeRun(), sink=sink)
    r.run_job("score-report")  # review_due, first send fails
    assert len(poster.bodies) == 1
    # A job without its own notice still flushes, and so does every event-core tick.
    poster.status = 200
    later = WED + timedelta(minutes=5)
    assert jobs.flush_outbox(r.state_dir, sink, later) == []
    assert [b["kind"] for b in poster.bodies] == ["review_due", "review_due"]
    outbox = json.loads((r.state_dir / "outbox.json").read_text())["outbox"]
    assert [n["status"] for n in outbox] == ["sent"]
    # Nothing queued: nothing sent, nothing rewritten.
    assert jobs.flush_outbox(r.state_dir, sink, later) == []
    assert len(poster.bodies) == 2


def test_jobs_share_one_checkout_lock(tmp_path: Path) -> None:
    seen: list[str] = []

    class Spy(FakeRun):
        def __call__(self, argv: list[str], **kw) -> subprocess.CompletedProcess:
            lock = tmp_path / "jobs" / ".checkout.state.lock"
            if lock.exists():
                fd = os.open(lock, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    seen.append("free")
                except BlockingIOError:
                    seen.append("held")
                finally:
                    os.close(fd)
            return super().__call__(argv, **kw)

    runner(tmp_path, Spy()).run_job("evidence-pack")
    assert seen and set(seen) == {"held"}  # sync and the script run under the lock


def test_failure_sends_job_failed_once_a_day(tmp_path: Path) -> None:
    poster = Poster()
    sink = notify.Sink(url="https://sink.invalid/x", post=poster)
    run = FakeRun(exits={"upstream_metrics.py": 1})
    r = runner(tmp_path, run, sink=sink)
    r.run_job("upstream-metrics")
    r.run_job("upstream-metrics")
    (notice,) = poster.bodies
    assert notice["kind"] == "job_failed" and notice["task"] == "upstream-metrics"
    assert notice["summary"] == "Scheduled job upstream-metrics failed (outcome job_failed)."
    assert notice["route"] == "job" and notice["alertname"] == "unlisted"
    assert str(tmp_path) not in json.dumps(notice)


def test_score_report_makes_the_review_due(tmp_path: Path) -> None:
    poster = Poster()
    sink = notify.Sink(url="https://sink.invalid/x", post=poster)
    runner(tmp_path, FakeRun(), sink=sink).run_job("score-report")
    monday = datetime(2026, 12, 21, 0, 0, tzinfo=UTC)
    runner(tmp_path, FakeRun(), now=monday, sink=sink).run_job("score-report")
    assert [(b["kind"], b["subject"]) for b in poster.bodies] == [
        ("review_due", "daily_selfeval"),
        ("review_due", "weekly_review"),
    ]


def test_review_weekly_needs_no_checkout(tmp_path: Path) -> None:
    run = FakeRun()
    poster = Poster()
    sink = notify.Sink(url="https://sink.invalid/x", post=poster)
    result = runner(tmp_path, run, sink=sink).run_job("review-weekly")
    assert result.outcome == "ok" and run.calls == []
    assert poster.bodies[0]["subject"] == "weekly_merged_pr_review"


def test_notices_wait_in_the_outbox_without_a_sink(tmp_path: Path) -> None:
    runner(tmp_path, FakeRun(exits={"score_report.py": 1})).run_job("score-report")
    outbox = json.loads((tmp_path / "jobs" / "outbox.json").read_text())
    assert [n["kind"] for n in outbox["outbox"]] == ["job_failed"]


def test_heartbeat_uses_first_run_until_a_success(tmp_path: Path) -> None:
    run = FakeRun(exits={"score_report.py": 1})
    r = runner(tmp_path, run)
    result = r.run_job("score-report")
    body = r.metrics("score-report", result)
    assert f"hardshell_job_last_success_timestamp_seconds {WED.timestamp():.3f}" in body
    assert "hardshell_job_last_exit_code 1.000" in body
    assert "hardshell_job_expected_interval_seconds 86400.000" in body


def test_cli_rejects_unknown_tasks() -> None:
    from typer.testing import CliRunner

    from hardshell.cli import app

    out = CliRunner().invoke(app, ["jobs", "run", "rm-rf"])
    assert out.exit_code == 2
