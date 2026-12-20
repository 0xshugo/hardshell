"""Issue filer: stop switch, dry run, cap, dedupe, private business repo, redacted text only.

No real GitHub call is made: ``gh`` is replaced by a fake runner.
"""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from hardshell.feedback import feedback_queue as fq
from hardshell.feedback import filer
from hardshell.feedback import redact as r

NOW = datetime(2026, 12, 15, 1, 0, 0, tzinfo=UTC)
DEFAULT_STOP = Path("/etc/aoifuture/hardshell-ops.STOP")
STOP_FILE_AT_IMPORT = filer.STOP_FILE


@pytest.fixture(autouse=True)
def default_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The always-checked default stop file, moved into tmp_path for the test."""
    path = tmp_path / "default-hardshell-ops.STOP"
    monkeypatch.setattr(filer, "STOP_FILE", path)
    monkeypatch.delenv(filer.STOP_ENV, raising=False)
    return path


def make_row(signal: str, fields: dict, day: str) -> dict:
    sig = fq.Signal(signal, (json.dumps(fields, sort_keys=True),), day, fields, fields)
    return fq.build_row(sig)


def chronic(name: str, day: str = "2026-12-10") -> dict:
    """A business row: chronic alerts go to the private repository only."""
    fields = {"alertname": name, "severity": "warning", "episodes_7d": 5, "firing_hours_7d": 3.0}
    return make_row("chronic_alert", fields, day)


REASONS = sorted(r.vocabulary()["reasons"])


def reversal(i: int = 0, day: str = "2026-12-01") -> dict:
    """A community row, past the public delay on 2026-12-15 unless ``day`` is recent."""
    fields = {"reason": REASONS[i], "reversed": 2, "flagged": 30}
    return make_row("case_reversal", fields, day)


def burden() -> dict:
    fields = {
        "month": "2026-11",
        "manual": 2,
        "asks": 4,
        "asks_unneeded": 1,
        "roundtrips_3plus": 1,
        "days_recorded": 2,
    }
    return make_row("owner_burden", fields, "2026-11-01")


ALERTS = [
    "HardshellAIUnavailable",
    "HardshellFeedGaps",
    "HardshellScanStale",
    "HardshellWatchStale",
    "HardshellNewKEV",
    "HardshellSharedStale",
    "HardshellScannerFailed",
]


class FakeGh:
    def __init__(self, *, open_markers=(), open_titles=(), private=True, fail_create=False) -> None:
        self.calls: list[list[str]] = []
        self.stdin: list[str | None] = []
        self.open_markers = dict(open_markers)
        self.open_titles = dict(open_titles)
        self.private = private
        self.fail_create = fail_create
        self.next_number = 200

    def __call__(self, cmd, *, input=None, **_kw):
        assert cmd[0] == "gh"
        self.calls.append(cmd)
        self.stdin.append(input)
        sub = cmd[1:3]
        if sub == ["repo", "view"]:
            vis = "PRIVATE" if self.private else "PUBLIC"
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"visibility": vis}), "")
        if sub == ["issue", "list"]:
            assert cmd[cmd.index("--author") + 1] == "@me"
            if cmd[cmd.index("--state") + 1] == "open":
                hits = [{"number": n, "title": t} for t, n in self.open_titles.items()]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(hits), "")
            assert cmd[cmd.index("--state") + 1] == "all"
            search = cmd[cmd.index("--search") + 1]
            hits = [
                {"number": n, "body": f"x <!-- {m} -->"}
                for m, n in self.open_markers.items()
                if m in search
            ]
            return subprocess.CompletedProcess(cmd, 0, json.dumps(hits), "")
        if sub == ["issue", "create"]:
            if self.fail_create:
                return subprocess.CompletedProcess(cmd, 1, "", "label not found")
            self.next_number += 1
            repo = cmd[cmd.index("--repo") + 1]
            url = f"https://github.com/{repo}/issues/{self.next_number}\n"
            return subprocess.CompletedProcess(cmd, 0, url, "")
        if sub == ["issue", "comment"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected gh call {cmd}")

    def comments(self) -> list[list[str]]:
        return [c for c in self.calls if c[1:3] == ["issue", "comment"]]

    def creates(self) -> list[list[str]]:
        return [c for c in self.calls if c[1:3] == ["issue", "create"]]


def run_file(
    rows,
    gh: FakeGh,
    *,
    apply: bool,
    max_new: int = 5,
    daily_max: int = 20,
    stop: Path | None = None,
    today: str = "2026-12-15",
    save=lambda rows: None,
):
    return filer.file_rows(
        rows,
        github=filer.GitHub(gh),
        apply=apply,
        max_new=max_new,
        daily_max=daily_max,
        today=today,
        stop_file=stop or Path("/nonexistent/STOP"),
        save=save,
    )


def test_default_stop_file_and_caps_match_the_policy() -> None:
    assert STOP_FILE_AT_IMPORT == DEFAULT_STOP
    assert filer.DEFAULT_MAX == 5
    assert filer.DEFAULT_DAILY_MAX == 5


def test_dry_run_plans_but_never_creates() -> None:
    rows = [reversal(), burden()]
    gh = FakeGh()
    report = run_file(rows, gh, apply=False)
    assert [p["repo"] for p in report.planned] == ["business", "community"]
    assert not gh.creates()
    assert all(row["status"] == "proposed" for row in rows)


def test_apply_files_with_labels_and_marks_rows() -> None:
    rows = [reversal(), burden()]
    gh = FakeGh()
    report = run_file(rows, gh, apply=True)
    creates = gh.creates()
    assert len(creates) == 2
    business, community = creates
    assert business[business.index("--repo") + 1] == "0xshugo/hardshell-business"
    assert "--label" not in business
    assert community[community.index("--repo") + 1] == "0xshugo/hardshell"
    assert community[community.index("--label") + 1] == "ops-origin"
    assert [f["issue"] for f in report.filed] == [201, 202]
    assert rows[0]["status"] == "filed"
    assert rows[0]["issue"] == {"repo": "community", "number": 202}
    assert rows[0]["filed_at"] == "2026-12-15"
    # The body is the redacted summary plus the fixed footer and marker, sent on stdin.
    body = gh.stdin[gh.calls.index(community)]
    assert body.startswith(rows[0]["redacted_summary"])
    assert f"hardshell-feedback:{rows[0]['dedupe_key']}" in body
    r.check_text(body)


def test_posture_signals_only_ever_go_to_the_private_repository() -> None:
    gh = FakeGh()
    run_file([chronic("HardshellScannerFailed")], gh, apply=True)
    (create,) = gh.creates()
    assert create[create.index("--repo") + 1] == "0xshugo/hardshell-business"


@pytest.mark.parametrize(
    "row",
    [
        pytest.param(lambda: chronic("HardshellAIUnavailable"), id="business-row"),
        pytest.param(
            lambda: make_row("missed_proactive", {"missed": 2}, "2026-12-01"), id="held-row"
        ),
    ],
)
def test_edited_destination_and_status_never_reach_the_public_repo(row) -> None:
    edited = row()
    edited.update(proposed_destination="community-issue", labels=["ops-origin"], status="proposed")
    gh = FakeGh()
    report = run_file([edited], gh, apply=True)
    assert gh.calls == []
    assert report.skipped == {"route_not_from_signal": 1}
    assert edited["status"] == "proposed"


def test_public_rows_wait_seven_days_after_first_seen() -> None:
    fresh = reversal(0, day="2026-12-10")
    ready = reversal(1, day="2026-12-08")
    gh = FakeGh()
    report = run_file([fresh, ready], gh, apply=True)
    assert len(gh.creates()) == 1
    assert report.skipped == {"public_delay": 1}
    assert (fresh["status"], ready["status"]) == ("proposed", "filed")


def test_merged_fixes_are_public_at_once() -> None:
    fields = {"scope": "opsd", "count": 3, "window": 14, "prs": [111, 118, 119]}
    evidence = {"scope": "opsd", "prs": [111, 118, 119]}
    sig = fq.Signal("install_friction", ("opsd", "2026-W51"), "2026-12-15", fields, evidence)
    row = fq.build_row(sig)
    gh = FakeGh()
    run_file([row], gh, apply=True)
    (create,) = gh.creates()
    assert create[create.index("--repo") + 1] == "0xshugo/hardshell"
    assert "install-friction" in create


def test_public_text_naming_the_stack_is_not_filed(monkeypatch: pytest.MonkeyPatch) -> None:
    row = reversal()
    monkeypatch.setattr(fq, "route", lambda signal, evidence: fq.ROUTES[signal])
    monkeypatch.setattr(r, "is_public_safe", lambda text: False)
    gh = FakeGh()
    report = run_file([row], gh, apply=True)
    assert gh.calls == []
    assert report.skipped == {"not_public_safe": 1}


def test_cap_limits_new_issues_per_run() -> None:
    rows = [chronic(name, f"2026-12-{10 + i:02d}") for i, name in enumerate(ALERTS)]
    gh = FakeGh()
    report = run_file(rows, gh, apply=True)
    assert len(gh.creates()) == 5
    assert report.skipped == {"cap_reached": 2}
    # Oldest signals first.
    assert [row["status"] for row in rows] == ["filed"] * 5 + ["proposed"] * 2
    gh2 = FakeGh()
    run_file(rows, gh2, apply=True, max_new=1)
    assert len(gh2.creates()) == 1


def test_daily_cap_counts_issues_filed_earlier_the_same_day() -> None:
    rows = [chronic(name, f"2026-12-{10 + i:02d}") for i, name in enumerate(ALERTS)]
    run_file(rows, FakeGh(), apply=True, max_new=3, daily_max=5)
    gh = FakeGh()
    report = run_file(rows, gh, apply=True, max_new=5, daily_max=5)
    assert len(gh.creates()) == 2
    assert report.skipped == {"daily_cap_reached": 2}
    # The next day starts a new count.
    gh_next = FakeGh()
    run_file(rows, gh_next, apply=True, daily_max=5, today="2026-12-16")
    assert len(gh_next.creates()) == 2


def test_own_issue_with_the_marker_is_a_duplicate() -> None:
    row = chronic("HardshellAIUnavailable")
    gh = FakeGh(open_markers={f"hardshell-feedback:{row['dedupe_key']}": 77})
    report = run_file([row], gh, apply=True)
    assert not gh.creates()
    assert report.duplicates == [{"key": row["dedupe_key"], "issue": 77}]
    assert row["status"] == "duplicate"
    assert row["issue"] == {"repo": "business", "number": 77}


def friction(week: str, day: str) -> dict:
    """The install_friction row as pr_signals builds it: the key holds the ISO week."""
    fields = {"scope": "monitoring", "count": 3, "window": 14, "prs": [140, 141, 142]}
    sig = fq.Signal(
        "install_friction",
        ("monitoring", week),
        day,
        fields,
        {"scope": "monitoring", "prs": [140, 141, 142]},
    )
    return fq.build_row(sig)


def test_same_signal_in_a_new_week_comments_instead_of_a_second_issue() -> None:
    # #143 and #150 were filed with this title: the week in the key moved on, the title did not.
    old, new = friction("2026-W51", "2026-12-14"), friction("2026-W52", "2026-12-17")
    assert old["dedupe_key"] != new["dedupe_key"]
    assert old["title"] == new["title"] == "Repeated fixes to monitoring in 14 days"
    gh = FakeGh(open_titles={old["title"]: 143})
    report = run_file([new], gh, apply=True, today="2026-12-20")
    assert not gh.creates()
    assert len(gh.comments()) == 1
    assert gh.comments()[0][3] == "143"
    assert report.duplicates == [{"key": new["dedupe_key"], "issue": 143, "commented": True}]
    assert new["status"] == "duplicate"
    assert new["issue"] == {"repo": "community", "number": 143}


def test_row_is_saved_as_duplicate_before_the_comment_is_posted() -> None:
    row = friction("2026-W52", "2026-12-17")
    gh = FakeGh(open_titles={row["title"]: 143})
    seen: list[str] = []
    real = gh.__call__

    def spy(cmd, **kw):
        if cmd[1:3] == ["issue", "comment"]:
            seen.append(row["status"])
            raise subprocess.TimeoutExpired(cmd, 60)
        return real(cmd, **kw)

    saved: list[str] = []
    report = filer.file_rows(
        [row],
        github=filer.GitHub(spy),
        apply=True,
        max_new=5,
        daily_max=20,
        today="2026-12-20",
        stop_file=Path("/nonexistent/STOP"),
        save=lambda rows: saved.append(rows[0]["status"]),
    )
    assert seen == ["duplicate"] and saved == ["duplicate"]
    assert report.errors
    # The next run sees a duplicate row, not a proposed one: no second comment.
    again = run_file([row], gh, apply=True, today="2026-12-21")
    assert not gh.comments() and not again.duplicates


def test_open_issue_with_the_same_title_in_a_dry_run_comments_nothing() -> None:
    row = friction("2026-W52", "2026-12-17")
    gh = FakeGh(open_titles={row["title"]: 143})
    report = run_file([row], gh, apply=False, today="2026-12-20")
    assert not gh.creates() and not gh.comments()
    assert report.duplicates[0]["issue"] == 143
    assert row["status"] == "proposed"


def test_a_different_title_is_still_filed() -> None:
    row = friction("2026-W52", "2026-12-17")
    gh = FakeGh(open_titles={"Repeated fixes to opsd in 14 days": 144})
    run_file([row], gh, apply=True, today="2026-12-20")
    assert len(gh.creates()) == 1 and not gh.comments()


def test_duplicates_do_not_use_up_the_cap() -> None:
    rows = [chronic(name, f"2026-12-{10 + i:02d}") for i, name in enumerate(ALERTS[:3])]
    marker = f"hardshell-feedback:{rows[0]['dedupe_key']}"
    gh = FakeGh(open_markers={marker: 9})
    run_file(rows, gh, apply=True, max_new=2)
    assert len(gh.creates()) == 2


def test_business_rows_need_a_private_repository() -> None:
    rows = [burden()]
    gh = FakeGh(private=False)
    report = run_file(rows, gh, apply=True)
    assert not gh.creates()
    assert report.skipped == {"business_repo_not_private": 1}
    assert rows[0]["status"] == "proposed"


def test_stop_switch_halts_before_any_call(tmp_path: Path) -> None:
    stop = tmp_path / "hardshell-ops.STOP"
    stop.write_text("")
    gh = FakeGh()
    rows = [chronic("HardshellAIUnavailable")]
    report = run_file(rows, gh, apply=True, stop=stop)
    assert report.halted == str(stop)
    assert gh.calls == []
    assert rows[0]["status"] == "proposed"


def test_stop_switch_engaged_mid_run_stops_before_the_next_issue(tmp_path: Path) -> None:
    stop = tmp_path / "STOP"
    rows = [chronic(name, f"2026-12-{10 + i:02d}") for i, name in enumerate(ALERTS[:3])]

    class StoppingGh(FakeGh):
        def __call__(self, cmd, **kw):
            done = super().__call__(cmd, **kw)
            if cmd[1:3] == ["issue", "create"]:
                stop.write_text("")
            return done

    gh = StoppingGh()
    report = run_file(rows, gh, apply=True, stop=stop)
    assert len(gh.creates()) == 1
    assert report.halted == str(stop)


def test_the_row_is_saved_as_filing_before_the_issue_is_created() -> None:
    row = chronic("HardshellAIUnavailable")
    saved: list[str] = []
    gh = FakeGh()

    class Watching(FakeGh):
        def __call__(self, cmd, **kw):
            if cmd[1:3] == ["issue", "create"]:
                assert saved[-1] == "filing"
            return super().__call__(cmd, **kw)

    gh = Watching()
    run_file([row], gh, apply=True, save=lambda rows: saved.append(rows[0]["status"]))
    assert saved == ["filing", "filed"]


def test_a_failed_save_after_create_never_files_twice() -> None:
    row = chronic("HardshellAIUnavailable")
    stored: list[dict] = []

    def save(rows):
        if rows[0]["status"] == "filed":
            raise OSError("disk full")
        stored[:] = [json.loads(json.dumps(x)) for x in rows]

    gh = FakeGh()
    with pytest.raises(OSError):
        run_file([row], gh, apply=True, save=save)
    assert len(gh.creates()) == 1
    (persisted,) = stored
    assert persisted["status"] == "filing"
    # The next run finds the issue it created and marks the row filed without a new one.
    marker = f"hardshell-feedback:{persisted['dedupe_key']}"
    gh2 = FakeGh(open_markers={marker: 201})
    report = run_file([persisted], gh2, apply=True)
    assert not gh2.creates()
    assert report.reconciled == [{"key": persisted["dedupe_key"], "issue": 201}]
    assert persisted["status"] == "filed"
    assert persisted["issue"] == {"repo": "business", "number": 201}


def test_first_create_failure_stops_the_run_and_keeps_the_row_filing() -> None:
    rows = [chronic(name, f"2026-12-{10 + i:02d}") for i, name in enumerate(ALERTS[:3])]
    gh = FakeGh(fail_create=True)
    report = run_file(rows, gh, apply=True)
    assert len(gh.creates()) == 1
    assert len(report.errors) == 1
    assert [row["status"] for row in rows] == ["filing", "proposed", "proposed"]
    # Same day, issue not found: left alone, never created again.
    gh2 = FakeGh()
    report2 = run_file(rows[:1], gh2, apply=True)
    assert not gh2.creates()
    assert report2.skipped == {"filing_unconfirmed": 1}
    # A day later and still not found: the create never happened, so it is filed again.
    gh3 = FakeGh()
    run_file(rows[:1], gh3, apply=True, today="2026-12-16")
    assert len(gh3.creates()) == 1
    assert rows[0]["status"] == "filed"


def test_edited_text_is_never_filed() -> None:
    row = chronic("HardshellAIUnavailable")
    row["redacted_summary"] = "Customer Acme has an unpaid balance of 50000 dollars."
    gh = FakeGh()
    report = run_file([row], gh, apply=True)
    assert gh.calls == []
    assert report.skipped == {"text_not_from_template": 1}
    assert row["status"] == "proposed"


def test_only_proposed_filable_rows_are_considered() -> None:
    held = make_row("unreleased_fix", {"pr": 5, "merged": "2026-12-01"}, "2026-12-01")
    filed = chronic("HardshellFeedGaps")
    filed["status"] = "filed"
    gh = FakeGh()
    report = run_file([held, filed], gh, apply=True)
    assert gh.calls == []
    assert report.filed == report.planned == []


# --- main -------------------------------------------------------------------------------------


def write_queue(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_main_dry_run_is_the_default(tmp_path: Path, capsys) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "filer.log")]
    assert filer.main(args, run=gh, now=NOW, stop_file=tmp_path / "STOP") == 0
    assert not gh.creates()
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert len(out["planned"]) == 1
    log = [json.loads(line) for line in (tmp_path / "filer.log").read_text().splitlines()]
    assert log[0]["dry_run"] is True and log[0]["planned"] == 1


def test_main_apply_updates_the_queue(tmp_path: Path) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "filer.log"), "--apply"]
    assert filer.main(args, run=gh, now=NOW, stop_file=tmp_path / "STOP") == 0
    row = json.loads(queue.read_text())
    assert row["status"] == "filed" and row["issue"]["number"] == 201
    assert queue.stat().st_mode & 0o777 == 0o600
    # A second run files nothing new.
    gh2 = FakeGh()
    assert filer.main(args, run=gh2, now=NOW, stop_file=tmp_path / "STOP") == 0
    assert gh2.calls == []


def test_main_halts_and_logs_on_stop_switch(tmp_path: Path, capsys) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    before = queue.read_text()
    stop = tmp_path / "STOP"
    stop.write_text("")
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "filer.log"), "--apply"]
    assert filer.main(args, run=gh, now=NOW, stop_file=stop) == 4
    assert gh.calls == []
    assert queue.read_text() == before
    assert "halted by stop switch" in capsys.readouterr().err
    log = json.loads((tmp_path / "filer.log").read_text())
    assert log["halted"] == str(stop)


def test_main_refuses_a_tampered_queue(tmp_path: Path) -> None:
    queue = tmp_path / "q.jsonl"
    row = chronic("HardshellAIUnavailable")
    row["redacted_summary"] += " Seen on 198.51.100.4."
    write_queue(queue, [row])
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "l"), "--apply"]
    assert filer.main(args, run=gh, now=NOW, stop_file=tmp_path / "STOP") == 3
    assert gh.calls == []


def test_main_deny_terms_block_a_local_name(tmp_path: Path) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    deny = tmp_path / "deny.txt"
    deny.write_text("unavailable\n")
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "l"), "--apply"]
    try:
        rc = filer.main(
            [*args, "--deny-terms", str(deny)], run=gh, now=NOW, stop_file=tmp_path / "S"
        )
    finally:
        r.use_deny_terms(())
    assert rc == 3
    assert gh.calls == []


@pytest.mark.parametrize("flag", ["--max", "--daily-max"])
@pytest.mark.parametrize("value", ["0", "21", "-1"])
def test_main_rejects_out_of_range_cap(tmp_path: Path, flag: str, value: str) -> None:
    args = ["--queue", str(tmp_path / "q"), "--log", str(tmp_path / "l"), flag, value]
    assert filer.main(args, run=FakeGh(), now=NOW, stop_file=tmp_path / "S") == 2


def test_default_stop_file_halts_even_with_another_stop_file(
    tmp_path: Path, default_stop: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    before = queue.read_text()
    default_stop.write_text("")
    monkeypatch.setenv(filer.STOP_ENV, str(tmp_path / "env.STOP"))
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "l"), "--apply"]
    args += ["--stop-file", str(tmp_path / "elsewhere.STOP")]
    assert filer.main(args, run=gh, now=NOW) == 4
    assert gh.calls == []
    assert queue.read_text() == before
    seen = capsys.readouterr()
    assert "halted by stop switch" in seen.err
    assert str(default_stop) not in seen.out + seen.err  # the stop file's path stays on the host
    # file_rows checks it too, whatever extra file it is given.
    report = run_file([chronic("HardshellFeedGaps")], gh, apply=True, stop=tmp_path / "x")
    assert report.halted == str(default_stop)
    assert gh.calls == []


@pytest.mark.parametrize("how", ["flag", "env"])
def test_an_extra_stop_file_also_halts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    stop = tmp_path / "custom.STOP"
    stop.write_text("")
    gh = FakeGh()
    args = ["--queue", str(queue), "--log", str(tmp_path / "l"), "--apply"]
    if how == "flag":
        args += ["--stop-file", str(stop)]
    else:
        monkeypatch.setenv(filer.STOP_ENV, str(stop))
    assert filer.main(args, run=gh, now=NOW) == 4
    assert gh.calls == []


def test_main_refuses_production_paths(tmp_path: Path) -> None:
    args = ["--queue", "/var/lib/hardshell-shared/q.jsonl", "--log", str(tmp_path / "l")]
    assert filer.main(args, run=FakeGh(), now=NOW, stop_file=tmp_path / "S") == 2


def test_halted_output_names_no_path(tmp_path: Path, capsys) -> None:
    queue = tmp_path / "q.jsonl"
    write_queue(queue, [chronic("HardshellAIUnavailable")])
    stop = tmp_path / "STOP"
    stop.write_text("")
    args = ["--queue", str(queue), "--log", str(tmp_path / "filer.log")]
    assert filer.main(args, run=FakeGh(), now=NOW, stop_file=stop) == 4
    seen = capsys.readouterr()
    assert "halted by stop switch" in seen.err
    assert str(tmp_path) not in seen.out + seen.err
