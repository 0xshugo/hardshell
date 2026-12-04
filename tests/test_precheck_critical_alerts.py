"""Shell-level tests for operations/automations/precheck-critical-alerts.sh.

A fake ``curl`` on PATH serves fixture JSON for /api/v1/alerts (or fails like an unreachable
Prometheus), so the real script runs end to end without touching 127.0.0.1:9099.
"""

import json
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PRECHECK = ROOT / "operations" / "automations" / "precheck-critical-alerts.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("python3") is None,
    reason="bash and python3 required",
)

FAKE_CURL = """#!/usr/bin/env bash
# Fake curl: honours -o <file>; serves $FAKE_ALERTS, or fails with $FAKE_CURL_RC.
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ -n "${FAKE_CURL_RC:-}" ]]; then
  echo "curl: (7) Failed to connect" >&2
  exit "$FAKE_CURL_RC"
fi
if [[ -n "$out" ]]; then
  cat "$FAKE_ALERTS" > "$out"
else
  cat "$FAKE_ALERTS"
fi
"""


def _alert(name: str, *, severity: str = "critical", state: str = "firing", active_at: str):
    return {
        "labels": {"alertname": name, "severity": severity, "job": "hardshell"},
        "annotations": {"summary": f"{name} summary"},
        "state": state,
        "activeAt": active_at,
        "value": "1e+00",
    }


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    curl = bindir / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o755)
    return {
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
        "FAKE_ALERTS": str(tmp_path / "alerts.json"),
    }


def _state(env: dict[str, str]) -> Path:
    return Path(env["XDG_STATE_HOME"]) / "hardshell-alert-triage"


def _serve(env: dict[str, str], *alerts: dict) -> None:
    payload = {"status": "success", "data": {"alerts": list(alerts)}}
    Path(env["FAKE_ALERTS"]).write_text(json.dumps(payload))


def _run(env: dict[str, str], **extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(PRECHECK)],
        env={**env, **extra},
        capture_output=True,
        text=True,
        timeout=30,
    )


def _last_line(res: subprocess.CompletedProcess) -> str:
    return res.stdout.strip().splitlines()[-1]


def _pending(env: dict[str, str]) -> dict:
    return json.loads((_state(env) / "pending.json").read_text())


def test_new_critical_runs_and_writes_pending(env):
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "decision=run reason=new_critical new=1 refired=0" in _last_line(res)
    pending = _pending(env)
    assert pending["prometheus_unreachable"] is False
    [alert] = pending["alerts"]
    assert alert["alertname"] == "HardshellWatchStale"
    assert alert["activeAt"] == "2026-11-26T01:00:00Z"
    assert alert["refired"] is False
    seen = json.loads((_state(env) / "seen.json").read_text())
    assert [v["activeAt"] for v in seen.values()] == ["2026-11-26T01:00:00Z"]


def test_same_alert_again_skips(env):
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    assert _run(env).returncode == 0
    res = _run(env)
    assert res.returncode == 1
    assert "decision=skip reason=nothing_new firing_critical=1" in _last_line(res)


def test_refire_with_new_active_at_runs(env):
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    assert _run(env).returncode == 0
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-27T09:30:00Z"))
    res = _run(env)
    assert res.returncode == 0
    assert "reason=new_critical new=0 refired=1" in _last_line(res)
    [alert] = _pending(env)["alerts"]
    assert alert["refired"] is True
    assert alert["activeAt"] == "2026-11-27T09:30:00Z"


def test_resolved_alert_is_dropped_so_a_later_refire_triggers(env):
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    assert _run(env).returncode == 0
    _serve(env)  # resolved: one run so the agent can close its item, then quiet
    res = _run(env)
    assert res.returncode == 0
    assert "decision=run reason=resolved resolved=1 alerts=HardshellWatchStale" in _last_line(res)
    assert json.loads((_state(env) / "seen.json").read_text()) == {}
    assert _run(env).returncode == 1
    # Same activeAt is enough: once dropped, it is new again.
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    res = _run(env)
    assert res.returncode == 0
    assert "new=1" in _last_line(res)


def test_warning_and_pending_only_skip(env):
    _serve(
        env,
        _alert("HostRootDiskHigh", severity="warning", active_at="2026-11-29T00:00:00Z"),
        _alert("HardshellScanStale", state="pending", active_at="2026-11-29T00:00:00Z"),
    )
    res = _run(env)
    assert res.returncode == 1
    assert "decision=skip reason=nothing_new firing_critical=0" in _last_line(res)
    assert not (_state(env) / "pending.json").exists()


def test_distinct_labels_are_distinct_alerts(env):
    a = _alert("ContainerDown", active_at="2026-11-29T00:00:00Z")
    b = _alert("ContainerDown", active_at="2026-11-29T00:00:00Z")
    b["labels"] = {**b["labels"], "name": "freshrss"}
    _serve(env, a)
    assert _run(env).returncode == 0
    _serve(env, a, b)
    res = _run(env)
    assert res.returncode == 0
    [alert] = _pending(env)["alerts"]
    assert alert["labels"]["name"] == "freshrss"


def test_unreachable_counter_runs_on_third_failure_then_resets(env):
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    assert _run(env).returncode == 0
    for n in (1, 2):
        res = _run(env, FAKE_CURL_RC="7")
        assert res.returncode == 1
        assert f"reason=prometheus_unreachable error=curl_rc_7 consecutive={n}" in _last_line(res)
    res = _run(env, FAKE_CURL_RC="7")
    assert res.returncode == 0
    assert "decision=run reason=prometheus_unreachable" in _last_line(res)
    pending = _pending(env)
    assert pending["prometheus_unreachable"] is True
    assert pending["consecutive_failures"] == 3
    # Fires once per outage, not every 30 minutes afterwards.
    assert _run(env, FAKE_CURL_RC="7").returncode == 1
    # Recovery resets the counter and keeps seen intact (no duplicate item).
    res = _run(env)
    assert res.returncode == 1
    assert "reason=nothing_new" in _last_line(res)
    assert not (_state(env) / "unreachable.count").exists()


def test_bad_response_counts_as_unreachable(env):
    Path(env["FAKE_ALERTS"]).write_text("<html>proxy error</html>")
    res = _run(env)
    assert res.returncode == 1
    assert "error=bad_response consecutive=1" in _last_line(res)


def test_state_dir_defaults_under_home(env):
    del env["XDG_STATE_HOME"]
    _serve(env, _alert("HardshellWatchStale", active_at="2026-11-26T01:00:00Z"))
    assert _run(env).returncode == 0
    state = Path(env["HOME"]) / ".local" / "state" / "hardshell-alert-triage"
    assert (state / "pending.json").exists()
    assert not (state / ".alerts-response.json").exists()


def _ago(**delta: float) -> str:
    return (datetime.now(UTC) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def test_alert_younger_than_15_minutes_does_not_run(env):
    _serve(env, _alert("ContainerDown", active_at=_ago(minutes=14)))
    res = _run(env)
    assert res.returncode == 1
    assert "decision=skip reason=waiting_min_age firing_critical=0 waiting=1 min_age=900" in (
        _last_line(res)
    )
    assert not (_state(env) / "pending.json").exists()
    assert json.loads((_state(env) / "seen.json").read_text()) == {}


def test_alert_older_than_15_minutes_runs(env):
    _serve(env, _alert("ContainerDown", active_at=_ago(minutes=16)))
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "decision=run reason=new_critical new=1" in _last_line(res)
    [alert] = _pending(env)["alerts"]
    assert alert["alertname"] == "ContainerDown"


def test_flap_that_resolves_before_15_minutes_never_runs(env):
    _serve(env, _alert("ContainerDown", active_at=_ago(minutes=6)))
    assert _run(env).returncode == 1
    _serve(env)  # self-resolved
    res = _run(env)
    assert res.returncode == 1
    assert "reason=nothing_new" in _last_line(res)
    assert not (_state(env) / "pending.json").exists()


def test_young_alert_runs_on_the_first_check_after_it_aged(env):
    active_at = _ago(minutes=10)
    _serve(env, _alert("ContainerDown", active_at=active_at))
    assert _run(env).returncode == 1
    assert _run(env, HARDSHELL_ALERT_TRIAGE_MIN_AGE_SECONDS="60").returncode == 0


def test_min_age_is_configurable_and_zero_disables_the_wait(env):
    _serve(env, _alert("ContainerDown", active_at=_ago(seconds=5)))
    assert _run(env).returncode == 1
    res = _run(env, HARDSHELL_ALERT_TRIAGE_MIN_AGE_SECONDS="0")
    assert res.returncode == 0
    assert "reason=new_critical" in _last_line(res)


def test_unparseable_active_at_is_not_held_back(env):
    _serve(env, _alert("ContainerDown", active_at="not-a-time"))
    assert _run(env).returncode == 0


def test_resolved_alert_is_listed_in_pending_for_item_close(env):
    _serve(env, _alert("ContainerDown", active_at=_ago(hours=1)))
    assert _run(env).returncode == 0
    _serve(env)
    assert _run(env).returncode == 0
    pending = _pending(env)
    assert pending["alerts"] == []
    [gone] = pending["resolved"]
    assert gone["alertname"] == "ContainerDown"
    assert gone["labels"]["alertname"] == "ContainerDown"
