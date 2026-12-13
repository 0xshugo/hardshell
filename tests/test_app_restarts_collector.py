"""operations/monitoring/app-restarts-push.sh: pm2 restart counters, never pm2's raw output."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
MON = ROOT / "operations" / "monitoring"
SCRIPT = MON / "app-restarts-push.sh"
APP_RULES = MON / "rules" / "app-alerts.yml"
SECRET = "sk-live-DO-NOT-LEAK-0123456789"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")


def _jlist() -> str:
    def app(name: str, pm_id: int, restarts: int) -> dict[str, object]:
        return {
            "name": name,
            "pm_id": pm_id,
            "pid": 100 + pm_id,
            "pm2_env": {
                "restart_time": restarts,
                "status": "online",
                "DATABASE_URL": f"postgres://u:{SECRET}@db/x",
                "env": {"JWT_SECRET": SECRET},
            },
        }

    apps = [app("orchestrator", 0, 0), app("frontend", 1, 2), app("backend", 2, 17)]
    apps.append(app('bad"name', 3, 1))
    apps.append({"name": "nocount", "pm_id": 4, "pm2_env": {"status": "online"}})
    return json.dumps(apps)


def _fake_docker(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "bin" / "docker"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$DOCKER_LOG"\n{body}')
    path.chmod(0o755)
    return path


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    jlist = tmp_path / "jlist.json"
    jlist.write_text(_jlist())
    docker = _fake_docker(
        tmp_path,
        'case "$1" in\n'
        '  inspect) case "${@: -1}" in postiz|other|nopm2) echo true ;; stopped) echo false ;;'
        " *) exit 1 ;; esac ;;\n"
        '  exec) case "$3" in\n'
        f'      postiz) cat "{jlist}" ;;\n'
        "      other) echo 'not json' ; exit 0 ;;\n"
        "      *) exit 1 ;;\n"
        "    esac ;;\n"
        "  *) exit 2 ;;\n"
        "esac\n",
    )
    curl_log = tmp_path / "curl.log"
    curl = tmp_path / "bin" / "curl"
    curl.write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{curl_log}.args"\ncat > "{curl_log}"\n'
    )
    curl.chmod(0o755)
    e = dict(os.environ)
    e.update(
        APP_RESTARTS_DOCKER=str(docker),
        APP_RESTARTS_CURL=str(curl),
        APP_RESTARTS_CONTAINERS="postiz",
        APP_RESTARTS_PUSHGATEWAY_URL="http://pushgateway.invalid:9091/",
        DOCKER_LOG=str(tmp_path / "docker.log"),
        CURL_LOG=str(curl_log),
    )
    return e


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=30
    )


def _series(text: str) -> dict[str, float]:
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            key, value = line.rsplit(" ", 1)
            out[key] = float(value)
    return out


def test_reports_restart_time_per_app_and_probe_ok(env: dict[str, str]) -> None:
    result = _run(env, "--print")
    assert result.returncode == 0
    s = _series(result.stdout)
    base = 'container="postiz",manager="pm2"'
    assert s == {
        f'hardshell_app_restarts_total{{{base},app="orchestrator",pm_id="0"}}': 0,
        f'hardshell_app_restarts_total{{{base},app="frontend",pm_id="1"}}': 2,
        f'hardshell_app_restarts_total{{{base},app="backend",pm_id="2"}}': 17,
        f"hardshell_app_restarts_probe_ok{{{base}}}": 1,
    }
    assert "# TYPE hardshell_app_restarts_total counter" in result.stdout


def test_pm2_output_never_leaves_the_collector(env: dict[str, str], tmp_path: Path) -> None:
    printed = _run(env, "--print")
    pushed = _run(env)
    body = (tmp_path / "curl.log").read_text()
    for text in (printed.stdout, printed.stderr, pushed.stdout, pushed.stderr, body):
        assert SECRET not in text
        assert "DATABASE_URL" not in text
    assert "hardshell_app_restarts_total" in body


def test_pushes_with_put_to_its_own_job(env: dict[str, str], tmp_path: Path) -> None:
    assert _run(env).returncode == 0
    args = (tmp_path / "curl.log.args").read_text().splitlines()
    assert "PUT" in args
    assert args[-1] == "http://pushgateway.invalid:9091/metrics/job/hardshell_app_restarts"


def test_probe_failures_report_zero_and_stopped_containers_report_nothing(
    env: dict[str, str],
) -> None:
    env["APP_RESTARTS_CONTAINERS"] = "postiz nopm2 other stopped absent bad/name postiz"
    result = _run(env, "--print")
    s = _series(result.stdout)
    probes = {k: v for k, v in s.items() if k.startswith("hardshell_app_restarts_probe_ok")}
    assert probes == {
        'hardshell_app_restarts_probe_ok{container="postiz",manager="pm2"}': 1,
        'hardshell_app_restarts_probe_ok{container="nopm2",manager="pm2"}': 0,
        'hardshell_app_restarts_probe_ok{container="other",manager="pm2"}': 0,
    }
    assert "invalid container name: bad/name" in result.stderr
    assert "stopped is not running" in result.stderr


def test_runs_only_the_fixed_pm2_command(env: dict[str, str], tmp_path: Path) -> None:
    _run(env, "--print")
    calls = (tmp_path / "docker.log").read_text().splitlines()
    assert calls == [
        "inspect --format {{.State.Running}} -- postiz",
        "exec -- postiz sh -c command -v pm2 >/dev/null 2>&1 && exec pm2 jlist",
    ]


def test_app_cap(env: dict[str, str]) -> None:
    env["APP_RESTARTS_MAX_APPS"] = "2"
    result = _run(env, "--print")
    assert result.stdout.count("hardshell_app_restarts_total{") == 2
    assert "more than 2 apps" in result.stderr


def test_script_and_unit_shape() -> None:
    code = "\n".join(
        ln for ln in SCRIPT.read_text().splitlines() if not ln.lstrip().startswith("#")
    )
    calls = re.findall(r'"\$DOCKER" (\w+)', code)
    assert sorted(set(calls)) == ["exec", "inspect"]
    assert len(re.findall(r'timeout "\$DOCKER_TIMEOUT" "\$DOCKER"', code)) == len(calls)
    # pm2's output is piped into jq and nowhere else (no tee, no file, no log).
    assert re.search(r"pm2 jlist", code)
    assert "tee" not in code
    assert '"$JQ" -r "$JQ_FILTER" 2>/dev/null' in code
    unit = (MON / "hardshell-app-restarts.service").read_text()
    for line in (
        "User=orca-control",
        "SupplementaryGroups=docker",
        "ExecStart=/usr/local/libexec/hardshell/app-restarts-push",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
        "IPAddressAllow=localhost",
    ):
        assert line in unit
    assert "OnUnitActiveSec=60s" in (MON / "hardshell-app-restarts.timer").read_text()
    apply = (MON / "apply-monitoring.sh").read_text()
    assert "app-restarts-push.sh" in apply
    assert "hardshell-app-restarts.timer" in apply


def test_restart_loop_rule_is_critical_over_three_in_ten_minutes() -> None:
    rules = {
        r["alert"]: r for g in yaml.safe_load(APP_RULES.read_text())["groups"] for r in g["rules"]
    }
    loop = rules["AppRestartLoop"]
    assert loop["expr"].strip() == "increase(hardshell_app_restarts_total[10m]) > 3"
    assert loop["labels"]["severity"] == "critical"
    assert "for" not in loop
    assert "コンテナごと再起動" in loop["annotations"]["description"]
