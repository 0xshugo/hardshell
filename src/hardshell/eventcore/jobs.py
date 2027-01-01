"""Deterministic scheduled jobs, run by systemd timers (``hardshell jobs run <task>``).

docs/ops/event-core.md section 6. The command lines are fixed here; each script keeps its own
caps, dry-run defaults and Stop Switch check (the filer's 5 per run and 5 per day are not
passed and cannot be raised from here). The runner adds:

- the shared Stop Switch before anything runs (exit 4, not a success);
- a dedicated clone of the public repository, fast-forwarded to ``origin/main``; leftovers of a
  failed run are discarded with a warning step (never the production tree);
- a heartbeat per task for ``HardshellScheduleStale`` and, on failure, a ``job_failed``
  notice; after some tasks a ``review_due`` notice that starts the judgement step.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hardshell.eventcore import notify
from hardshell.eventcore.metrics import format_task_metrics, push_task_metrics
from hardshell.eventcore.stopswitch import EXIT_STOPPED, stop_engaged
from hardshell.feedback import redact
from hardshell.feedback.files import JST, iso, locked, parse_time, scrub_paths, write_atomic

DAY = 86_400
DEFAULT_STATE_DIR = Path("/var/lib/hardshell-jobs")
DEFAULT_REPO = "https://github.com/0xshugo/hardshell.git"
DATA_ENV = "HARDSHELL_JOBS_DATA"
REPO_ENV = "HARDSHELL_JOBS_REPO"
STEP_TIMEOUT = 1800
STDERR_LINES = 40  # lines of a failed step's stderr kept in the journal summary
STDERR_CHARS = 4000
DIRTY_PATHS = 40  # dirty paths of the job clone kept in a heal warning


def stderr_tail(text: str | None) -> list[str]:
    """The last lines of a failed step's stderr, safe for the journal.

    Host paths become ``<path>``, control characters go, and the lines must pass the deny
    list (``check_text``); otherwise only the reason is kept. Empty stderr gives ``[]``.
    """
    lines = (text or "").splitlines()[-STDERR_LINES:]
    cleaned = "\n".join("".join(c if c.isprintable() else " " for c in ln) for ln in lines)
    cleaned = scrub_paths(cleaned).strip()[-STDERR_CHARS:]
    if not cleaned:
        return []
    try:
        redact.check_text(cleaned)
    except redact.RedactionError as exc:
        return [f"[stderr withheld: {str(exc).rsplit(':', 1)[-1]}]"]
    return cleaned.splitlines()


@dataclass(frozen=True)
class Job:
    name: str
    interval: int  # expected interval between successes (the watchdog's yardstick)
    steps: tuple[tuple[str, ...], ...] = ()  # argv templates: {py} {checkout} {data}
    needs_checkout: bool = True
    after: str | None = None  # this task must have succeeded today (JST) first
    review: Callable[[datetime], str] | None = None  # review_due subject after success
    when: Callable[[datetime], bool] | None = None  # run only on these days (JST)


def _daily_review(now: datetime) -> str:
    return "weekly_review" if now.astimezone(JST).weekday() == 0 else "daily_selfeval"


def first_weekday_of_month(now: datetime) -> bool:
    """True on the month's first Monday-to-Friday day (JST)."""
    day = now.astimezone(JST).date()
    if day.weekday() >= 5:
        return False
    first = day.replace(day=1)
    while first.weekday() >= 5:
        first += timedelta(days=1)
    return day == first


S = "{checkout}/scripts"
QUEUE = "{data}/feedback/feedback-queue.jsonl"
SCORES = "{data}/rsi/scores"
SELFEVAL = "{data}/rsi/selfeval.jsonl"
JOBS: dict[str, Job] = {
    j.name: j
    for j in (
        Job(
            "score-report",
            DAY,
            (("{py}", "-I", f"{S}/rsi/score_report.py", "--out", SCORES),),
            review=_daily_review,
        ),
        Job(
            "feedback-queue",
            DAY,
            (
                (
                    "{py}",
                    "-I",
                    f"{S}/feedback/feedback_queue.py",
                    "--queue",
                    QUEUE,
                    "--scores",
                    SCORES,
                    "--selfeval",
                    SELFEVAL,
                    "--merged-prs",
                    "gh",
                ),
            ),
        ),  # fmt: skip
        Job(
            "feedback-filer",
            DAY,
            (
                (
                    "{py}",
                    "-I",
                    f"{S}/feedback/filer.py",
                    "--queue",
                    QUEUE,
                    "--log",
                    "{data}/feedback/filer.log",
                    "--apply",
                ),
            ),
            after="feedback-queue",
        ),
        Job(
            "evidence-pack",
            DAY,
            (
                (
                    "{py}",
                    "-I",
                    f"{S}/feedback/evidence_pack.py",
                    "--scores",
                    SCORES,
                    "--selfeval",
                    SELFEVAL,
                    "--out",
                    "{data}/feedback/evidence",
                ),
            ),
        ),  # fmt: skip
        Job(
            "upstream-metrics",
            DAY,
            (
                (
                    "{py}",
                    "-I",
                    f"{S}/rsi/upstream_metrics.py",
                    "--queue",
                    QUEUE,
                    "--evidence",
                    "{data}/feedback/evidence",
                    "--out",
                    "{data}/rsi-upstream",
                ),
            ),
        ),  # fmt: skip
        Job(
            "release-prep",
            31 * DAY,
            (
                ("{py}", "-I", f"{S}/release/prepare_release.py"),
                ("{py}", "-I", f"{S}/release/prepare_release.py", "--open-pr"),
            ),
            when=first_weekday_of_month,
        ),
        Job(
            "review-weekly",
            7 * DAY,
            needs_checkout=False,
            review=lambda now: "weekly_merged_pr_review",
        ),
    )
}


@dataclass
class JobResult:
    task: str
    exit_code: int = 0
    outcome: str = "ok"  # ok | skipped_day | stopped | dependency | checkout | step_failed
    steps: list[dict[str, Any]] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)


Run = Callable[..., subprocess.CompletedProcess]


@dataclass
class JobRunner:
    state_dir: Path = DEFAULT_STATE_DIR
    data_dir: Path | None = None
    repo: str = DEFAULT_REPO
    python: str = "/usr/bin/python3"
    run: Run = subprocess.run
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    stop: Callable[[], bool] = stop_engaged
    sink: notify.Sink | None = None

    @property
    def checkout(self) -> Path:
        return self.state_dir / "checkout"

    @property
    def checkout_lock(self) -> Path:
        return self.state_dir / "checkout.state"

    def _status_path(self, task: str) -> Path:
        return self.state_dir / "status" / f"{task}.json"

    def status(self, task: str) -> dict[str, Any]:
        try:
            return json.loads(self._status_path(task).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    # -------------------------------------------------------------------- run
    def run_job(self, task: str) -> JobResult:
        job = JOBS[task]
        started = self.now()
        result = JobResult(task)
        with locked(self._status_path(task)):
            status = self.status(task)
            status.setdefault("first_run", iso(started))
            status["last_run"] = iso(started)
            if self.stop():
                result.exit_code, result.outcome = EXIT_STOPPED, "stopped"
            elif job.when is not None and not job.when(started):
                result.outcome = "skipped_day"  # not this task's day: nothing due
            elif job.after and not self._succeeded_today(job.after, started):
                result.exit_code, result.outcome = 3, "dependency"
            elif job.needs_checkout:
                # One clone for every task: sync and scripts never overlap across tasks.
                with locked(self.checkout_lock):
                    self._steps(job, result)
            else:
                self._steps(job, result)
            if result.outcome in ("ok", "skipped_day"):
                if result.outcome == "ok":
                    status["last_success"] = iso(self.now())
                elif "last_success" not in status:
                    status["last_success"] = iso(self.now())
            status["last_exit_code"] = result.exit_code
            status["last_outcome"] = result.outcome
            status["last_duration"] = (self.now() - started).total_seconds()
            write_atomic(self._status_path(task), json.dumps(status, indent=1, sort_keys=True))
        self._queue_notices(job, result, started)
        return result

    def _succeeded_today(self, task: str, now: datetime) -> bool:
        last = self.status(task).get("last_success")
        if not last:
            return False
        return parse_time(last).astimezone(JST).date() == now.astimezone(JST).date()

    def _steps(self, job: Job, result: JobResult) -> None:
        if job.needs_checkout and not self._sync_checkout(result):
            result.exit_code, result.outcome = 2, "checkout"
            return
        values = {
            "py": self.python,
            "checkout": str(self.checkout),
            "data": str(self.data_dir or Path(os.environ.get("HOME", "/nonexistent"))),
        }
        for template in job.steps:
            if self.stop():  # checked again before each step
                result.exit_code, result.outcome = EXIT_STOPPED, "stopped"
                return
            argv = [part.format_map(values) for part in template]
            done = self._call(argv, cwd=self.checkout)
            entry: dict[str, Any] = {
                "step": Path(argv[2]).name if len(argv) > 2 else argv[0],
                "exit": done.returncode,
            }
            if done.returncode != 0:
                entry["stderr_tail"] = stderr_tail(done.stderr)
            result.steps.append(entry)
            if done.returncode != 0:
                # A script that stopped for the Stop Switch exits 4 itself (filer, release).
                result.exit_code = done.returncode
                result.outcome = "stopped" if done.returncode == EXIT_STOPPED else "step_failed"
                return

    def _sync_checkout(self, result: JobResult) -> bool:
        """A dedicated clone at origin/main, clean (never the production tree).

        Nothing else uses the clone, so what a failed run left in it (changes, untracked files,
        a branch) is discarded and recorded as a warning step. Ignored files stay (no
        ``clean -x``): they do not make the tree dirty. Fails only when a git step fails or the
        tree is still dirty afterwards.
        """
        if not (self.checkout / ".git").exists():
            self.checkout.parent.mkdir(parents=True, exist_ok=True)
            done = self._call(["git", "clone", "--quiet", self.repo, str(self.checkout)])
            if done.returncode != 0:
                result.steps.append({"step": "git clone", "exit": done.returncode,
                                     "stderr_tail": stderr_tail(done.stderr)})  # fmt: skip
                return False
        status = self._git(result, "status", "--porcelain")
        head = self._git(result, "branch", "--show-current") if status else None
        if status is None or head is None:
            return False
        # Names relative to the clone. Not through stderr_tail: its deny list reads
        # "CHANGELOG.md" as a host name and would withhold the whole list.
        dirty = [
            "".join(c if c.isprintable() else " " for c in line[3:])[:200]
            for line in status.stdout.splitlines()
        ]
        branch = head.stdout.strip()  # empty when detached; a fresh clone is on main
        heal = bool(dirty) or branch not in ("", "main")
        if heal:
            result.steps.append({"step": "checkout heal", "exit": 0, "warning": True,
                                 "branch": branch or "(detached)",
                                 "dirty": dirty[:DIRTY_PATHS]})  # fmt: skip
            if not self._git(result, "reset", "--quiet", "--hard"):
                return False
            if not self._git(result, "clean", "--quiet", "-fd"):
                return False
        if not self._git(result, "fetch", "--quiet", "origin", "main"):
            return False
        if not self._git(result, "switch", "--quiet", "--detach", "origin/main"):
            return False
        # Local release branches with nothing of their own would block the next release-prep.
        stale = self._git(result, "for-each-ref", "--merged=origin/main",
                          "--format=%(refname:short)", "refs/heads/release/")  # fmt: skip
        if stale is None:
            return False
        for name in stale.stdout.split():
            if not self._git(result, "branch", "--quiet", "-D", name):
                return False
        if heal:
            left = self._git(result, "status", "--porcelain")
            if left is None:
                return False
            if left.stdout.strip():
                result.steps.append({"step": "git status", "exit": 1, "stderr_tail": []})
                return False
        return True

    def _git(self, result: JobResult, *args: str) -> subprocess.CompletedProcess | None:
        """One git command in the clone; a failure is recorded and gives None."""
        done = self._call(["git", "-C", str(self.checkout), *args])
        if done.returncode == 0:
            return done
        result.steps.append({"step": f"git {args[0]}", "exit": done.returncode,
                             "stderr_tail": stderr_tail(done.stderr)})  # fmt: skip
        return None

    def _call(self, argv: Sequence[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
        try:
            # The notifier's credentials never reach git, gh or the job scripts.
            return self.run(
                list(argv), cwd=cwd, capture_output=True, text=True, timeout=STEP_TIMEOUT,
                check=False, env=notify.child_env(),
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError) as exc:
            return subprocess.CompletedProcess(list(argv), 127, "", type(exc).__name__)

    # --------------------------------------------------------------- notices
    def _queue_notices(self, job: Job, result: JobResult, started: datetime) -> None:
        """job_failed after a failure, review_due after a success; sent through the sink."""
        entries = []
        day = started.astimezone(JST).date().isoformat()
        if result.outcome in ("stopped", "skipped_day"):
            pass
        elif result.outcome == "ok" and job.review is not None:
            subject = job.review(started)
            entries.append(("review_due", f"{subject}:{day}", {"subject": subject}))
        elif result.outcome != "ok":
            entries.append(("job_failed", f"{job.name}:{day}", {"outcome": "job_failed"}))
        if not entries and self.sink is None:
            return
        added, _ = flush_outbox(self.state_dir, self.sink, self.now(), add=entries, task=job.name)
        result.notices.extend(added)

    def metrics(self, task: str, result: JobResult) -> str:
        status = self.status(task)
        success = status.get("last_success") or status.get("first_run") or iso(self.now())
        return format_task_metrics(
            last_run=parse_time(status.get("last_run", iso(self.now()))).timestamp(),
            last_success=parse_time(success).timestamp(),
            exit_code=result.exit_code,
            expected_interval=JOBS[task].interval,
            duration=float(status.get("last_duration", 0.0)),
            stop_switch=result.outcome == "stopped",
        )


def flush_outbox(
    state_dir: Path,
    sink: notify.Sink | None,
    now: datetime,
    *,
    add: Sequence[tuple[str, str, dict[str, Any]]] = (),
    task: str = "",
    ledger: dict[str, Any] | None = None,
) -> tuple[list[str], list[str]]:
    """Queue ``add`` and, with a sink, send what is due; returns (queued, sent) keys.

    The job timers only queue (they hold no credentials). The event core flushes this
    outbox every minute with its own state as the ledger, so events and jobs share one
    rate limit and one dedupe window, and a failed send is retried within minutes.
    """
    path = state_dir / "outbox.json"
    if not add and not path.exists():
        return [], []
    queued: list[str] = []
    sent: list[str] = []
    with locked(path):
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            state = {}
        except (OSError, ValueError):
            return [], []  # never overwrite an outbox that cannot be read
        state.setdefault("events", {})
        state.setdefault("outbox", [])
        counters = state.setdefault("counters", {})
        for kind, key, extra in add:
            dedupe = notify_key(kind, key)
            if any(n["dedupe_key"] == dedupe for n in state["outbox"]):
                continue
            state["outbox"].append(
                {"kind": kind, "event_id": None, "dedupe_key": dedupe, "task": task,
                 "created_at": iso(now), "status": "queued", "tries": 0, **extra}
            )  # fmt: skip
            queued.append(f"{kind}:{dedupe}")
        if not add and not any(n.get("status") == "queued" for n in state["outbox"]):
            return [], []
        if sink is not None:
            sent = sink.flush(state, now, counters, ledger=ledger)
        cutoff = now - timedelta(days=30)
        state["outbox"] = [
            n for n in state["outbox"]
            if n["status"] == "queued" or parse_time(n["created_at"]) >= cutoff
        ]  # fmt: skip
        write_atomic(path, json.dumps(state, indent=1, sort_keys=True))
    return queued, sent


def notify_key(kind: str, key: str) -> str:
    return hashlib.sha256(f"{kind}\x1f{key}".encode()).hexdigest()[:12]


def push(task: str, body: str) -> bool:
    return push_task_metrics(task, body)
