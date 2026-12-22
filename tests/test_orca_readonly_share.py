"""Shell-level tests for the orca-control read-only share and the actionable precheck."""

import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PRECHECK = ROOT / "operations" / "automations" / "precheck-actionable.sh"
SHARE = ROOT / "operations" / "share" / "hardshell-share-report.sh"
GRANT = ROOT / "operations" / "grant-orca-readonly.sh"
DROPIN = ROOT / "operations" / "systemd" / "hardshell-watch.service.d" / "50-share-report.conf"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")


def _report(path: Path, *, age: timedelta = timedelta(minutes=5), cases=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "generated_at": (datetime.now(UTC) - age).isoformat(),
                "status": "actionable" if cases else "no_action",
                "cases": cases or [],
            }
        )
    )
    return path


def _precheck(tmp_path: Path, **env: str) -> subprocess.CompletedProcess:
    base = {
        "PATH": os.environ["PATH"],
        "HARDSHELL_SHARED_DIR": str(tmp_path / "shared"),
        "HARDSHELL_PROD_HOME": str(tmp_path / "prod"),
    }
    base.update(env)
    return subprocess.run(
        ["bash", str(PRECHECK)], env=base, capture_output=True, text=True, timeout=30
    )


ACTIONABLE = [{"case_id": "nginx-1", "status": "actionable", "product": "nginx"}]


def test_precheck_runs_when_shared_report_is_actionable(tmp_path):
    _report(tmp_path / "shared" / "early-warning.json", cases=ACTIONABLE)
    res = _precheck(tmp_path)
    assert res.returncode == 0
    assert "decision=run reason=actionable" in res.stdout
    assert str(tmp_path / "shared" / "early-warning.json") in res.stdout


def test_precheck_skips_fresh_report_without_actionable_cases(tmp_path):
    _report(
        tmp_path / "shared" / "early-warning.json",
        cases=[{"case_id": "x", "status": "potentially_affected"}],
    )
    res = _precheck(tmp_path)
    assert res.returncode == 1
    assert "decision=skip reason=no_actionable" in res.stdout


def test_precheck_runs_when_report_is_stale(tmp_path):
    _report(tmp_path / "shared" / "early-warning.json", age=timedelta(hours=3))
    res = _precheck(tmp_path)
    assert res.returncode == 0
    assert "reason=stale" in res.stdout


def test_precheck_runs_when_nothing_is_readable(tmp_path):
    res = _precheck(tmp_path)
    assert res.returncode == 0
    assert "decision=run reason=unreadable" in res.stdout


def test_precheck_never_uses_workspace_placeholder(tmp_path):
    # The repo's own build/early-warning.json is a placeholder; even if it existed and
    # were actionable, the precheck must report "unreadable" instead of trusting it.
    res = _precheck(tmp_path)
    assert str(ROOT / "build") not in res.stdout
    assert "reason=unreadable" in res.stdout


def test_precheck_runs_on_unparseable_report(tmp_path):
    path = tmp_path / "shared" / "early-warning.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    res = _precheck(tmp_path)
    assert res.returncode == 0
    assert "reason=unparseable" in res.stdout


def test_precheck_order_env_then_shared_then_prod(tmp_path):
    _report(tmp_path / "prod" / "build" / "early-warning.json", cases=ACTIONABLE)
    _report(tmp_path / "shared" / "early-warning.json")
    # shared (no actionable) wins over prod (actionable)
    assert _precheck(tmp_path).returncode == 1
    override = _report(tmp_path / "override.json", cases=ACTIONABLE)
    res = _precheck(tmp_path, HARDSHELL_EARLY_WARNING=str(override))
    assert res.returncode == 0
    assert str(override) in res.stdout


def test_precheck_falls_back_to_prod_home(tmp_path):
    _report(tmp_path / "prod" / "build" / "early-warning.json", cases=ACTIONABLE)
    res = _precheck(tmp_path)
    assert res.returncode == 0
    assert "reason=actionable" in res.stdout


def _git(cwd: Path, *args: str) -> None:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(cwd),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "-C", str(cwd), *args], env=env, check=True, capture_output=True)


@pytest.fixture
def prod_tree(tmp_path):
    home = tmp_path / "prod"
    (home / "build" / "state").mkdir(parents=True)
    (home / "reports").mkdir()
    _report(home / "build" / "early-warning.json", cases=ACTIONABLE)
    (home / "build" / "state" / "discord.env").write_text("WEBHOOK=secret-webhook\n")
    (home / ".env").write_text("API_KEY=secret-key\n")
    (home / "reports" / "daily-2026-11-19.json").write_text('{"day": 19}')
    (home / "reports" / "daily-2026-11-20.json").write_text('{"day": 20}')
    (home / "reports" / "weekly-2026-11-16.json").write_text('{"week": 47}')
    (home / "reports" / "daily-latest-notes.json").write_text('{"ignored": true}')
    shared = tmp_path / "shared"
    shared.mkdir()
    return home, shared


def _share(home: Path, shared: Path, *args: str, **env: str) -> subprocess.CompletedProcess:
    base = {
        "PATH": os.environ["PATH"],
        "HARDSHELL_HOME": str(home),
        "HARDSHELL_SHARED_DIR": str(shared),
        "HARDSHELL_OWNER": getpass.getuser(),
    }
    base.update(env)
    return subprocess.run(
        ["bash", str(SHARE), *args], env=base, capture_output=True, text=True, timeout=30
    )


def test_share_publish_copies_only_allowlisted_files(prod_tree):
    home, shared = prod_tree
    res = _share(home, shared, "publish")
    assert res.returncode == 0, res.stderr
    visible = sorted(p.name for p in shared.iterdir() if not p.name.startswith("."))
    assert visible == ["daily-latest.json", "early-warning.json", "weekly-latest.json"]
    assert json.loads((shared / "daily-latest.json").read_text()) == {"day": 20}
    assert (shared / ".daily-source").read_text().strip() == "daily-2026-11-20.json"
    assert (shared / "early-warning.json").read_bytes() == (
        home / "build" / "early-warning.json"
    ).read_bytes()
    for p in shared.iterdir():
        assert oct(p.stat().st_mode & 0o777) == "0o640", p
        assert "secret" not in p.read_text()


def test_share_publish_skips_symlinked_sources(prod_tree):
    home, shared = prod_tree
    secret = home / "build" / "state" / "discord.env"
    (home / "reports" / "daily-2026-11-21.json").symlink_to(secret)
    res = _share(home, shared, "publish")
    assert res.returncode == 0
    for p in shared.iterdir():
        assert "secret" not in p.read_text()


def test_share_status_writes_version_json(prod_tree):
    home, shared = prod_tree
    _git(home, "init", "-q")
    _git(home, "add", "reports")
    _git(home, "commit", "-q", "-m", "init")
    _share(home, shared, "publish")
    res = _share(
        home, shared, "status", SERVICE_RESULT="success", EXIT_CODE="exited", EXIT_STATUS="2"
    )
    assert res.returncode == 0, res.stderr
    version = json.loads((shared / "version.json").read_text())
    assert version["schema"] == "hardshell-shared-version/v1"
    assert len(version["git_commit"]) >= 40
    assert version["git_dirty"] is False
    assert version["watch"]["exit_status"] == 2
    assert version["watch"]["service_result"] == "success"
    assert version["shared_files"]["early-warning.json"]
    assert version["report_sources"]["daily"] == "daily-2026-11-20.json"
    assert oct((shared / "version.json").stat().st_mode & 0o777) == "0o640"

    (home / "reports" / "daily-2026-11-19.json").write_text('{"day": "changed"}')
    _share(home, shared, "status")
    assert json.loads((shared / "version.json").read_text())["git_dirty"] is True


def test_version_json_lists_dirty_tracked_file_names_only(prod_tree):
    home, shared = prod_tree
    _git(home, "init", "-q")
    odd = home / "reports" / 'we"ird name\n.txt'
    moved = home / "reports" / "old.txt"
    odd.write_text("one\n")
    moved.write_text("renamed file body\n")
    _git(home, "add", "reports")
    _git(home, "commit", "-q", "-m", "init")
    version = _version(home, shared)
    assert version["git_dirty"] is False and version["git_dirty_files"] == []

    odd.write_text("SECRET-CONTENT\n")
    _git(home, "mv", "reports/old.txt", "reports/new.txt")
    (home / "reports" / "untracked.txt").write_text("x\n")
    version = _version(home, shared)
    assert version["git_dirty"] is True
    assert sorted(version["git_dirty_files"]) == [
        "reports/new.txt",
        "reports/old.txt",
        'reports/we"ird name\n.txt',
    ]
    assert "SECRET-CONTENT" not in (shared / "version.json").read_text()


def test_share_status_without_git_is_null(prod_tree):
    home, shared = prod_tree
    res = _share(home, shared, "status", EXIT_STATUS="1", SERVICE_RESULT="exit-code")
    assert res.returncode == 0
    version = json.loads((shared / "version.json").read_text())
    assert version["git_commit"] is None
    assert version["git_dirty"] is None
    assert version["git_dirty_files"] is None
    assert version["watch"]["exit_status"] == 1


def _version(home: Path, shared: Path, **env: str) -> dict:
    res = _share(home, shared, "status", **env)
    assert res.returncode == 0, res.stderr
    return json.loads((shared / "version.json").read_text())


def test_share_results_ok_for_every_published_file(prod_tree):
    home, shared = prod_tree
    _share(home, shared, "publish")
    results = _version(home, shared)["share_results"]
    assert results == {
        "early-warning.json": {"status": "ok"},
        "daily-latest.json": {"status": "ok"},
        "weekly-latest.json": {"status": "ok"},
        # The fixture has no reports/delta/: nothing to share, and that is recorded.
        "daily-delta-latest.json": {"status": "missing"},
        "daily-clusters-latest.json": {"status": "missing"},
    }


@pytest.mark.parametrize("kind", ["delta", "clusters"])
def test_share_publishes_the_companion_of_the_shared_daily_report(prod_tree, kind):
    home, shared = prod_tree
    name = f"daily-{kind}-latest.json"
    companion = home / "reports" / kind
    companion.mkdir()
    (companion / f"daily-2026-11-19.{kind}.json").write_text('{"day": 19}')
    (companion / f"daily-2026-11-20.{kind}.json").write_text('{"day": 20}')
    res = _share(home, shared, "publish")
    assert res.returncode == 0, res.stderr
    assert json.loads((shared / name).read_text()) == {"day": 20}
    assert oct((shared / name).stat().st_mode & 0o777) == "0o640"
    version = _version(home, shared)
    assert version["share_results"][name] == {"status": "ok"}
    assert version["shared_files"][name]

    # A newer daily without its companion: the old one describes another day, so it is removed.
    (home / "reports" / "daily-2026-11-21.json").write_text('{"day": 21}')
    res = _share(home, shared, "publish")
    assert res.returncode == 0, res.stderr
    assert json.loads((shared / "daily-latest.json").read_text()) == {"day": 21}
    assert not (shared / name).exists()
    assert _version(home, shared)["share_results"][name] == {"status": "missing"}


def test_default_cap_shares_production_sized_daily_report(prod_tree):
    # Production daily reports are ~27 MB; the old 20 MiB default skipped them.
    home, shared = prod_tree
    big = home / "reports" / "daily-2026-11-22.json"
    with big.open("wb") as fh:
        fh.write(b'{"pad": "')
        fh.write(b"x" * 27_557_200)
        fh.write(b'"}')
    _share(home, shared, "publish")
    assert (shared / "daily-latest.json").stat().st_size == big.stat().st_size
    version = _version(home, shared)
    assert version["share_results"]["daily-latest.json"] == {"status": "ok"}
    assert version["report_sources"]["daily"] == "daily-2026-11-22.json"
    assert version["shared_files"]["daily-latest.json"]


def _default_cap() -> int:
    return int(re.search(r"HARDSHELL_SHARE_MAX_BYTES:-(\d+)\}", SHARE.read_text()).group(1))


def _sparse_report(path: Path, size: int) -> Path:
    """A report of exactly ``size`` bytes without writing them all; the helper only copies."""
    with path.open("wb") as fh:
        fh.write(b"head")
        fh.seek(size - 4)
        fh.write(b"tail")
    return path


def _digest(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def test_default_cap_is_bounded_and_matches_the_score_report_read_cap():
    assert _default_cap() == 256 * 1024 * 1024
    reader = (ROOT / "scripts" / "rsi" / "score_report.py").read_text()
    assert "MAX_SHARED_BYTES = 256 * 1024 * 1024 " in reader


def test_default_cap_shares_a_weekly_report_over_128_mib_in_full(prod_tree):
    home, shared = prod_tree
    big = _sparse_report(home / "reports" / "weekly-2026-12-13.json", 129 * 1024 * 1024)
    _share(home, shared, "publish")
    copy = shared / "weekly-latest.json"
    assert copy.stat().st_size == big.stat().st_size
    assert _digest(copy) == _digest(big)
    assert oct(copy.stat().st_mode & 0o777) == "0o640"
    assert _version(home, shared)["share_results"]["weekly-latest.json"] == {"status": "ok"}


def test_report_over_the_default_cap_keeps_the_previous_copy_and_says_so(prod_tree):
    home, shared = prod_tree
    _share(home, shared, "publish")
    size = _default_cap() + 1
    _sparse_report(home / "reports" / "weekly-2026-12-13.json", size)
    res = _share(home, shared, "publish")
    assert res.returncode == 0
    assert "larger than" in res.stderr
    assert (shared / "weekly-latest.json").read_text() == '{"week": 47}'  # not truncated
    assert not list(shared.glob(".weekly-latest.json.*"))  # no partial file left behind
    version = _version(home, shared)
    assert version["report_sources"]["weekly"] == "weekly-2026-11-16.json"
    assert version["share_results"]["weekly-latest.json"] == {
        "status": "skipped",
        "reason": "too_large",
        "bytes": size,
        "max_bytes": _default_cap(),
    }


def test_share_results_record_too_large_skip(prod_tree):
    home, shared = prod_tree
    (home / "reports" / "daily-2026-11-21.json").write_text('{"day": 21, "pad": "xxxxxxxx"}')
    size = (home / "reports" / "daily-2026-11-21.json").stat().st_size
    res = _share(home, shared, "publish", HARDSHELL_SHARE_MAX_BYTES="25")
    assert res.returncode == 0
    assert "HARDSHELL_SHARE_MAX_BYTES" in res.stderr
    assert not (shared / "daily-latest.json").exists()
    version = _version(home, shared, HARDSHELL_SHARE_MAX_BYTES="25")
    assert version["share_results"]["daily-latest.json"] == {
        "status": "skipped",
        "reason": "too_large",
        "bytes": size,
        "max_bytes": 25,
    }
    assert version["shared_files"]["daily-latest.json"] is None
    assert version["share_results"]["weekly-latest.json"] == {"status": "ok"}


def test_share_results_mark_missing_weekly_report(prod_tree):
    home, shared = prod_tree
    (home / "reports" / "weekly-2026-11-16.json").unlink()
    _share(home, shared, "publish")
    results = _version(home, shared)["share_results"]
    assert results["weekly-latest.json"] == {"status": "missing"}
    assert results["daily-latest.json"] == {"status": "ok"}


def test_share_results_mark_missing_early_warning(prod_tree):
    home, shared = prod_tree
    (home / "build" / "early-warning.json").unlink()
    _share(home, shared, "publish")
    assert _version(home, shared)["share_results"]["early-warning.json"] == {"status": "missing"}


def test_share_results_mark_symlink_as_skipped(prod_tree):
    home, shared = prod_tree
    secret = home / "build" / "state" / "discord.env"
    (home / "reports" / "daily-2026-11-21.json").symlink_to(secret)
    _share(home, shared, "publish")
    result = _version(home, shared)["share_results"]["daily-latest.json"]
    assert result == {"status": "skipped", "reason": "not_regular_file"}


def test_share_results_null_before_first_publish(prod_tree):
    home, shared = prod_tree
    results = _version(home, shared)["share_results"]
    assert results == {
        "early-warning.json": None,
        "daily-latest.json": None,
        "weekly-latest.json": None,
        "daily-delta-latest.json": None,
        "daily-clusters-latest.json": None,
    }


def test_share_results_sanitize_tampered_state(prod_tree):
    home, shared = prod_tree
    (shared / ".result-daily-latest.json").write_text('skipped "evil\\ 9e99\n')
    (shared / ".result-weekly-latest.json").write_text('pwned" x y\n')
    (shared / ".result-early-warning.json").write_text("skipped too_large 12abc\n")
    results = _version(home, shared)["share_results"]
    assert results["daily-latest.json"] == {"status": "skipped", "reason": "unknown"}
    assert results["weekly-latest.json"] is None
    assert results["early-warning.json"]["bytes"] is None


def test_share_is_noop_when_shared_dir_missing(prod_tree, tmp_path):
    home, _ = prod_tree
    res = _share(home, tmp_path / "missing", "publish")
    assert res.returncode == 0
    assert "grant-orca-readonly" in res.stderr


def test_dropin_decides_after_every_run_and_treats_exit_2_and_3_as_success():
    lines = [ln for ln in DROPIN.read_text().splitlines() if not ln.startswith("#")]
    # Exit 3 is "AI degraded" (HardshellAIUnavailable covers it), not a unit failure; exit 1
    # and signals must still fail the unit, so only 2 and 3 are listed.
    success = [ln for ln in lines if ln.startswith("SuccessExitStatus=")]
    assert success == ["SuccessExitStatus=2 3"]
    assert set(success[0].partition("=")[2].split()) == {"2", "3"}
    base = (ROOT / "operations" / "systemd" / "hardshell-watch.service").read_text()
    assert "SuccessExitStatus" not in base  # default: exit 1 fails the unit
    # ExecStartPost never runs after exit 3, which is what froze the shared files.
    assert not any(ln.startswith("ExecStartPost=") for ln in lines)
    assert "ExecStopPost=-+/usr/local/libexec/hardshell/share-report finish" in lines


# --- share decision per watch exit code -------------------------------------------------


@pytest.mark.parametrize(
    ("exit_code", "exit_status", "service_result", "published"),
    [
        ("exited", "0", "success", True),
        ("exited", "2", "success", True),
        ("exited", "3", "success", True),  # AI degraded: SuccessExitStatus, publish
        ("exited", "1", "exit-code", False),
        ("exited", "4", "exit-code", False),
        ("exited", "", "exit-code", False),
        ("killed", "TERM", "timeout", False),
        ("dumped", "ABRT", "core-dump", False),
        ("", "", "", False),
    ],
)
def test_finish_publishes_only_on_exit_0_2_3(
    prod_tree, exit_code, exit_status, service_result, published
):
    home, shared = prod_tree
    res = _share(
        home,
        shared,
        "finish",
        EXIT_CODE=exit_code,
        EXIT_STATUS=exit_status,
        SERVICE_RESULT=service_result,
    )
    assert res.returncode == 0, res.stderr
    assert (shared / "early-warning.json").exists() is published
    assert (shared / "daily-latest.json").exists() is published
    assert (shared / "weekly-latest.json").exists() is published
    version = json.loads((shared / "version.json").read_text())  # status runs on every path
    assert version["watch"]["share_decision"] == ("publish" if published else "skip")
    if not published:
        assert "not publishing" in res.stderr
        assert version["share_results"]["early-warning.json"] is None


def test_skip_keeps_the_previous_copy(prod_tree):
    home, shared = prod_tree
    _share(home, shared, "finish", EXIT_CODE="exited", EXIT_STATUS="0")
    before = (shared / "early-warning.json").read_bytes()
    _report(home / "build" / "early-warning.json", cases=[])
    _share(home, shared, "finish", EXIT_CODE="exited", EXIT_STATUS="1")
    assert (shared / "early-warning.json").read_bytes() == before


def test_exit_3_publishes_a_fresh_report_with_ai_reasons(prod_tree):
    home, shared = prod_tree
    report = json.loads((home / "build" / "early-warning.json").read_text())
    report["ai_readiness"] = {
        "haiku": {"status": "unavailable", "reason": "provider_key_missing"},
        "llm": {"status": "ready", "reason": None, "model": "qwen3:1.7b"},
    }
    (home / "build" / "early-warning.json").write_text(json.dumps(report))
    res = _share(
        home,
        shared,
        "finish",
        EXIT_CODE="exited",
        EXIT_STATUS="3",
        SERVICE_RESULT="success",
    )
    assert res.returncode == 0, res.stderr
    assert json.loads((shared / "early-warning.json").read_text()) == report
    version = json.loads((shared / "version.json").read_text())
    assert version["watch"]["exit_status"] == 3
    assert version["watch"]["service_result"] == "success"
    assert version["watch"]["share_decision"] == "publish"
    assert version["ai"]["unavailable"] == ["haiku"]
    assert version["ai"]["providers"]["haiku"] == {
        "status": "unavailable",
        "reason": "provider_key_missing",
    }
    assert version["ai"]["providers"]["llm"] == {"status": "ready", "reason": None}
    assert version["ai"]["call_failed"] is False
    assert version["ai"]["report_generated_at"] == report["generated_at"]
    assert version["share_results"]["early-warning.json"] == {"status": "ok"}


def test_version_ai_reports_failed_calls_and_sanitizes_the_report(prod_tree):
    home, shared = prod_tree
    report = json.loads((home / "build" / "early-warning.json").read_text())
    report["ai_readiness"] = {
        "haiku": {"status": "ready"},
        "llm": {"status": "unavailable", "reason": 'x"} secret-token Bearer abc'},
        "evil": {"status": "unavailable", "reason": "should_not_appear"},
    }
    report["cases"] = [{"case_id": "c1", "ai_review": {"haiku": "failed", "llm": {"status": "ok"}}}]
    (home / "build" / "early-warning.json").write_text(json.dumps(report))
    version = _version(home, shared, EXIT_CODE="exited", EXIT_STATUS="3")
    assert version["ai"]["call_failed"] is True
    assert version["ai"]["providers"] == {
        "haiku": {"status": "ready", "reason": None},
        "llm": {"status": "unavailable", "reason": None},
    }
    assert "secret" not in json.dumps(version)
    assert "evil" not in json.dumps(version)


def test_version_ai_is_null_when_the_report_is_unreadable(prod_tree):
    home, shared = prod_tree
    assert _version(home, shared)["ai"]["providers"] == {}  # report without ai_readiness
    (home / "build" / "early-warning.json").write_text("{not json")
    assert _version(home, shared)["ai"] is None
    (home / "build" / "early-warning.json").unlink()
    assert _version(home, shared)["ai"] is None


# --- shared file timestamps pushed to the Pushgateway ------------------------------------


def _fake_curl(tmp_path: Path, *, fail: bool = False) -> tuple[Path, Path]:
    log = tmp_path / "curl.log"
    script = tmp_path / "fake-curl"
    script.write_text(
        '#!/usr/bin/env bash\nprintf "ARGS: %s\\n" "$*" >>'
        + str(log)
        + "\ncat >>"
        + str(log)
        + "\n"
        f"exit {1 if fail else 0}\n"
    )
    script.chmod(0o755)
    return script, log


def test_share_pushes_shared_file_timestamps(prod_tree, tmp_path):
    home, shared = prod_tree
    curl, log = _fake_curl(tmp_path)
    old = datetime(2026, 12, 3, 1, 37, 30, tzinfo=UTC).timestamp()
    os.utime(home / "build" / "early-warning.json", (old, old))
    res = _share(
        home,
        shared,
        "finish",
        EXIT_CODE="exited",
        EXIT_STATUS="3",
        HARDSHELL_PUSHGATEWAY_URL="http://127.0.0.1:9091",
        HARDSHELL_SHARE_CURL=str(curl),
    )
    assert res.returncode == 0, res.stderr
    text = log.read_text()
    assert "-X PUT" in text
    assert "http://127.0.0.1:9091/metrics/job/hardshell_share" in text
    assert "# TYPE hardshell_shared_file_timestamp gauge" in text
    # The timestamp is the source report's mtime (publish preserves it), not the copy time.
    assert f'hardshell_shared_file_timestamp{{file="early-warning.json"}} {int(old)}' in text
    assert 'hardshell_shared_file_timestamp{file="daily-latest.json"}' in text
    assert 'hardshell_shared_file_timestamp{file="weekly-latest.json"}' in text


def test_share_pushes_the_old_timestamp_when_it_skips(prod_tree, tmp_path):
    home, shared = prod_tree
    curl, log = _fake_curl(tmp_path)
    env = {"HARDSHELL_PUSHGATEWAY_URL": "http://127.0.0.1:9091", "HARDSHELL_SHARE_CURL": str(curl)}
    _share(home, shared, "finish", EXIT_CODE="exited", EXIT_STATUS="0", **env)
    first = (shared / "early-warning.json").stat().st_mtime
    log.unlink()
    new = first + 3600
    os.utime(home / "build" / "early-warning.json", (new, new))
    _share(home, shared, "finish", EXIT_CODE="exited", EXIT_STATUS="1", **env)
    # Exit 1 published nothing, so the pushed value stays old and the age keeps growing.
    assert f'{{file="early-warning.json"}} {int(first)}' in log.read_text()


def test_share_push_is_best_effort(prod_tree, tmp_path):
    home, shared = prod_tree
    curl, _ = _fake_curl(tmp_path, fail=True)
    res = _share(
        home,
        shared,
        "finish",
        EXIT_CODE="exited",
        EXIT_STATUS="0",
        HARDSHELL_PUSHGATEWAY_URL="http://127.0.0.1:9091",
        HARDSHELL_SHARE_CURL=str(curl),
    )
    assert res.returncode == 0
    assert "push of shared file timestamps" in res.stderr
    assert (shared / "version.json").exists()


@pytest.mark.parametrize("url", ["", "file:///etc/passwd", "ftp://x", "http://", "not a url"])
def test_share_does_not_push_without_a_valid_pushgateway_url(prod_tree, tmp_path, url):
    home, shared = prod_tree
    curl, log = _fake_curl(tmp_path)
    res = _share(
        home,
        shared,
        "finish",
        EXIT_CODE="exited",
        EXIT_STATUS="0",
        HARDSHELL_PUSHGATEWAY_URL=url,
        HARDSHELL_SHARE_CURL=str(curl),
    )
    assert res.returncode == 0
    assert not log.exists()


def test_grant_dry_run_changes_nothing_and_prints_rollback(tmp_path):
    res = subprocess.run(
        ["bash", str(GRANT), "--dry-run", "--with-journal"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "[dry-run] install -d -m 0750 -o root -g orca-control /var/lib/hardshell-shared" in out
    assert "systemctl daemon-reload" in out
    assert "Rollback:" in out
    assert "gpasswd -d orca-control systemd-journal" in out
    assert "setfacl" not in GRANT.read_text().split("set -euo pipefail", 1)[1]


def test_grant_without_journal_flag_never_touches_groups():
    res = subprocess.run(
        ["bash", str(GRANT), "--dry-run"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert "usermod" not in res.stdout
    assert "systemd-journal" not in res.stdout


# --------------------------------------------------- executor venv drift (install-wheel)
def _wheel_tree(prod_tree, tmp_path):
    home, shared = prod_tree
    (home / "src").mkdir()
    (home / "src" / "mod.py").write_text("x = 1\n")
    _git(home, "init", "-q")
    _git(home, "add", "src", "reports")
    _git(home, "commit", "-q", "-m", "init")
    installed = subprocess.run(
        ["git", "-C", str(home), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    return home, shared, installed, tmp_path / "installed-wheel.json"


def _write_info(path: Path, commit, **extra) -> None:
    body = {
        "schema": "hardshell-installed-wheel/v1",
        "wheel": "hardshell-0.1.0-py3-none-any.whl",
        "wheel_sha256": "e" * 64,
        "git_commit": commit,
        "installed_at": "2026-12-23T00:00:00Z",
        **extra,
    }
    path.write_text(json.dumps(body))
    path.chmod(0o644)


def test_version_json_reports_the_installed_wheel_and_no_drift(prod_tree, tmp_path):
    home, shared, installed, info = _wheel_tree(prod_tree, tmp_path)
    _write_info(info, installed)
    # A later commit that does not touch src/ or pyproject.toml is not drift.
    (home / "reports" / "notes.md").write_text("docs\n")
    _git(home, "add", "reports")
    _git(home, "commit", "-q", "-m", "docs only")
    wheel = _version(home, shared, HARDSHELL_EXECUTOR_WHEEL_INFO=str(info))["executor_wheel"]
    assert wheel == {
        "wheel": "hardshell-0.1.0-py3-none-any.whl",
        "wheel_sha256": "e" * 64,
        "git_commit": installed,
        "installed_at": "2026-12-23T00:00:00Z",
        "code_drift": False,
        "drift_reason": None,
    }


def test_version_json_flags_code_drift_and_pushes_the_metric(prod_tree, tmp_path):
    home, shared, installed, info = _wheel_tree(prod_tree, tmp_path)
    _write_info(info, installed)
    (home / "src" / "mod.py").write_text("x = 2\n")
    _git(home, "commit", "-q", "-am", "fix")
    curl, log = _fake_curl(tmp_path)
    version = _version(
        home,
        shared,
        HARDSHELL_EXECUTOR_WHEEL_INFO=str(info),
        HARDSHELL_PUSHGATEWAY_URL="http://127.0.0.1:9091",
        HARDSHELL_SHARE_CURL=str(curl),
    )
    assert version["executor_wheel"]["code_drift"] is True
    assert version["executor_wheel"]["drift_reason"] == "code_changed"
    text = log.read_text()
    assert "# TYPE hardshell_executor_wheel_code_drift gauge" in text
    assert "hardshell_executor_wheel_code_drift 1" in text


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        ("missing", "not_recorded"),
        ("no_commit", "commit_unknown"),
        ("unknown_commit", "commit_not_in_tree"),
        ("garbage", "unreadable"),
        ("symlink", "unreadable"),
    ],
)
def test_unknown_venv_commit_counts_as_drift(prod_tree, tmp_path, setup, reason):
    home, shared, installed, info = _wheel_tree(prod_tree, tmp_path)
    if setup == "no_commit":
        _write_info(info, None)
    elif setup == "unknown_commit":
        _write_info(info, "f" * 40)
    elif setup == "garbage":
        info.write_text("{not json")
    elif setup == "symlink":
        real = tmp_path / "real.json"
        _write_info(real, installed)
        info.symlink_to(real)
    curl, log = _fake_curl(tmp_path)
    version = _version(
        home,
        shared,
        HARDSHELL_EXECUTOR_WHEEL_INFO=str(info),
        HARDSHELL_PUSHGATEWAY_URL="http://127.0.0.1:9091",
        HARDSHELL_SHARE_CURL=str(curl),
    )
    assert version["executor_wheel"]["code_drift"] is None
    assert version["executor_wheel"]["drift_reason"] == reason
    assert "hardshell_executor_wheel_code_drift 1" in log.read_text()


def test_wheel_receipt_fields_are_sanitized(prod_tree, tmp_path):
    home, shared, installed, info = _wheel_tree(prod_tree, tmp_path)
    _write_info(info, installed, wheel="../../etc/passwd", wheel_sha256="TOKEN=abc")
    wheel = _version(home, shared, HARDSHELL_EXECUTOR_WHEEL_INFO=str(info))["executor_wheel"]
    assert wheel["wheel"] is None and wheel["wheel_sha256"] is None
    assert "passwd" not in (shared / "version.json").read_text()
