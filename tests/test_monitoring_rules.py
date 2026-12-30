"""Static checks for operations/monitoring (rules, collector, merge helper).

No docker and no network: promtool itself runs via apply-monitoring.sh --validate.
"""

from __future__ import annotations

import os
import re
import resource
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from hardshell.eventcore.metrics import format_task_metrics
from hardshell.watch_metrics import format_watch_metrics

ROOT = Path(__file__).resolve().parents[1]
MON = ROOT / "operations" / "monitoring"
RULES = MON / "rules"
HARDSHELL_RULES = RULES / "hardshell-alerts.yml"
HOST_RULES = RULES / "host-alerts.yml"
RESOURCE_RULES = RULES / "resource-alerts.yml"
CONTAINER_RULES = RULES / "container-alerts.yml"
APP_RULES = RULES / "app-alerts.yml"
RULE_FILES = [HARDSHELL_RULES, HOST_RULES, RESOURCE_RULES, CONTAINER_RULES, APP_RULES]
# Rules carried over verbatim from aoi-system's live groups: their annotations predate the
# runbook-link convention and are pinned to the live text instead.
CARRIED_OVER = {
    "ContainerDown",
    "ScrapeTargetDown",
    "SlowAPIResponses",
}
# Files whose annotations may use $value (the promtool tests pin inputs that render exactly).
VALUE_ALLOWED = {RESOURCE_RULES, CONTAINER_RULES, APP_RULES}
TEST_FILES = sorted((RULES / "tests").glob("*.test.yml"))
COLLECTOR = MON / "host-health-push.sh"
MERGE = MON / "merge-alert-groups.py"
APPLY = MON / "apply-monitoring.sh"
DOC = ROOT / "docs" / "ops" / "monitoring.md"
# Pushed by orca-session-reaper (orca-fleet bin/orca_session_reaper.py), job=orca_session_reaper.
REAPER_PREFIX = "orca_session_reaper_"
REAPER_METRICS = {
    "orca_session_reaper_terminals_before",
    "orca_session_reaper_terminals",
    "orca_session_reaper_close_failures",
    "orca_session_reaper_oldest_age_seconds",
    "orca_session_reaper_max_terminals",
    "orca_session_reaper_last_run_timestamp_seconds",
    "orca_session_reaper_closed",
}

PROMQL_WORDS = {
    "absent", "and", "bool", "by", "increase", "label_replace", "offset", "or", "rate", "time",
    "count_over_time", "max_over_time", "sum_over_time",
    "unless",
    "without", "on", "ignoring", "group_left", "group_right", "max", "min", "sum", "d", "h",
    "m", "s",
}  # fmt: skip


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _alerts(path: Path) -> list[dict[str, Any]]:
    return [r for g in _load(path)["groups"] for r in g["rules"] if "alert" in r]


def _metric_names(expr: str) -> set[str]:
    expr = re.sub(r'"[^"]*"', "", expr)
    expr = re.sub(r"\{[^}]*\}", "", expr)
    expr = re.sub(r"\[[^\]]*\]", "", expr)
    expr = re.sub(r"\b(?:on|ignoring|by|without)\s*\([^)]*\)", "", expr)  # label lists
    names = set(re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", expr))
    return {n for n in names if n not in PROMQL_WORDS and not re.fullmatch(r"\d+[smhd]", n)}


# --- rule files ---------------------------------------------------------------------------


def test_rule_files_have_expected_groups() -> None:
    assert [g["name"] for g in _load(HARDSHELL_RULES)["groups"]] == ["hardshell_alerts"]
    assert [g["name"] for g in _load(HOST_RULES)["groups"]] == ["host_health_alerts"]
    assert [g["name"] for g in _load(RESOURCE_RULES)["groups"]] == ["resource_alerts"]
    assert [g["name"] for g in _load(CONTAINER_RULES)["groups"]] == ["container_alerts"]
    assert [g["name"] for g in _load(APP_RULES)["groups"]] == ["app_alerts"]


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.name)
def test_every_alert_has_severity_and_actionable_annotations(path: Path) -> None:
    doc = DOC.read_text(encoding="utf-8")
    alerts = _alerts(path)
    assert alerts
    for rule in alerts:
        name = rule["alert"]
        assert rule["labels"]["severity"] in {"critical", "warning"}, name
        ann = rule["annotations"]
        assert ann.get("summary"), name
        desc = ann.get("description") or ""
        assert desc, name
        assert re.search(rf"^#+ {name}\s*$", doc, re.M), f"{name}: missing heading in {DOC.name}"
        if name not in CARRIED_OVER:
            anchor = f"docs/ops/monitoring.md#{name.lower()}"
            assert anchor in desc, f"{name}: description must link {anchor}"
        if path not in VALUE_ALLOWED:
            assert "$value" not in desc + ann["summary"], f"{name}: $value breaks promtool tests"


CPU_RULES = {"ContainerCPUSaturated", "ContainerCPUHeavyUnlimited", "ContainerCPUChronic"}
CPU_USAGE = 'rate(container_cpu_usage_seconds_total{image!="",name=~".+"}[5m])'


def test_resource_rules_use_working_set_and_split_cpu_rule() -> None:
    rules = {r["alert"]: r for r in _alerts(RESOURCE_RULES)}
    # HighCPUUsage (0.8 cores for 5m on every container) was split on 2026-12-13.
    assert set(rules) == {"HighMemoryUsage"} | CPU_RULES

    sat = rules["ContainerCPUSaturated"]
    assert " ".join(sat["expr"].split()) == (
        f"{CPU_USAGE} / on(name) group_left()"
        ' (container_spec_cpu_quota{name=~".+"} / container_spec_cpu_period{name=~".+"}) > 0.9'
    )
    assert sat["for"] == "15m"

    unl = rules["ContainerCPUHeavyUnlimited"]
    assert " ".join(unl["expr"].split()) == (
        f'{CPU_USAGE} > 2 unless on(name) container_spec_cpu_quota{{name=~".+"}} > 0'
    )
    assert unl["for"] == "15m"

    chronic = rules["ContainerCPUChronic"]
    # Sum / 72 (not avg_over_time): missing history counts as idle, so a container that has
    # only just started cannot reach the 6h threshold.
    assert " ".join(chronic["expr"].split()) == (f"sum_over_time({CPU_USAGE}[6h:5m]) / 72 > 0.75")
    assert "for" not in chronic
    for name in CPU_RULES:
        assert rules[name]["labels"] == {"severity": "warning"}, name

    mem = rules["HighMemoryUsage"]
    expr = " ".join(mem["expr"].split())
    assert expr == (
        '(container_memory_working_set_bytes{image!="",name=~".+"}'
        ' / container_spec_memory_limit_bytes{image!="",name=~".+"}) > 0.9'
        ' and container_spec_memory_limit_bytes{image!="",name=~".+"} > 0'
    )
    assert "container_memory_usage_bytes" not in expr, "usage includes reclaimable page cache"
    assert mem["for"] == "5m"
    assert mem["labels"] == {"severity": "warning"}
    for text in mem["annotations"].values():
        assert "working set" in text


# Live rules in aoi-system's app_alerts group as of 2026-11-29
# (GET /api/v1/rules; interval 30s). Carried over unchanged. ContainerDown was narrowed on
# 2026-12-04 and is pinned by test_container_down_* below.
LIVE_CARRIED = {
    "ScrapeTargetDown": {
        "alert": "ScrapeTargetDown",
        "expr": "up == 0",
        "for": "2m",
        "labels": {"severity": "critical"},
        "annotations": {
            "summary": "スクレイプ失敗: {{ $labels.job }}",
            "description": "{{ $labels.job }} ({{ $labels.instance }}) が応答しません",
        },
    },
    "SlowAPIResponses": {
        "alert": "SlowAPIResponses",
        "expr": "histogram_quantile(0.95, rate(http_request_duration_seconds_bucket[5m])) > 2",
        "for": "5m",
        "labels": {"severity": "warning"},
        "annotations": {
            "summary": "API レスポンス遅延",
            "description": "P95 レイテンシ {{ $value }}s",
        },
    },
}
# No scrape target exports these metrics (no postgres_exporter / redis_exporter).
REMOVED_DEAD_RULES = {"DBConnectionPoolHigh", "RedisMemoryHigh"}


def test_container_rules_keep_container_down_and_use_pushed_health() -> None:
    (group,) = _load(CONTAINER_RULES)["groups"]
    assert group["interval"] == "30s"
    rules = {r["alert"]: r for r in _alerts(CONTAINER_RULES)}
    assert set(rules) == {"ContainerDown", "ContainerUnhealthy"}

    unhealthy = rules["ContainerUnhealthy"]
    assert unhealthy["expr"] == 'host_container_health{status="unhealthy"} == 1'
    assert "container_health_status" not in unhealthy["expr"], "cadvisor does not export it"
    assert unhealthy["for"] == "3m"
    assert unhealthy["labels"] == {"severity": "warning"}


def test_container_down_only_covers_expected_containers_and_waits_5m() -> None:
    rules = {r["alert"]: r for r in _alerts(CONTAINER_RULES)}
    down = rules["ContainerDown"]
    expr = " ".join(down["expr"].split())
    assert down["for"] == "5m"
    assert down["labels"] == {"severity": "critical"}
    # Starts from the collector's gauge, so unlabelled `docker run --rm` jobs never match.
    assert "label_replace(host_container_expected," in expr
    assert "container_last_seen" in expr
    # Coolify `<id>-<YYYYMMDDTHHMMSS>` is masked while a same-prefix container is up.
    assert "unless on(series)" in expr
    assert r"(.+)-[0-9]{8}T[0-9]{6}" in expr
    assert "$value" not in down["annotations"]["description"]


def test_systemd_unit_inactive_honours_the_paused_list() -> None:
    inactive = [r for r in _alerts(HOST_RULES) if r["alert"] == "SystemdUnitInactive"]
    assert len(inactive) == 2
    for rule in inactive:
        assert "unless on(unit) (systemd_unit_paused == 1)" in " ".join(rule["expr"].split())


def test_app_rules_drop_dead_rules_and_keep_the_rest_unchanged() -> None:
    (group,) = _load(APP_RULES)["groups"]
    assert group["interval"] == "30s"
    rules = {r["alert"]: r for r in _alerts(APP_RULES)}
    assert set(rules) == {
        "ScrapeTargetDown",
        "SlowAPIResponses",
        "HighErrorRate",
        "AppRestartLoop",
        "AppRestartProbeFailing",
        "AppRestartProbeStale",
    }
    for name in ("ScrapeTargetDown", "SlowAPIResponses"):
        assert rules[name] == LIVE_CARRIED[name], name
    used: set[str] = set()
    for path in RULE_FILES:
        for rule in _alerts(path):
            assert rule["alert"] not in REMOVED_DEAD_RULES
            used |= _metric_names(rule["expr"])
    for metric in (
        "pg_stat_database_numbackends",
        "redis_memory_used_bytes",
        "redis_memory_max_bytes",
    ):
        assert metric not in used, f"{metric}: nothing exports it"


def test_high_error_rate_aggregates_per_job_with_traffic_guard() -> None:
    rule = next(r for r in _alerts(APP_RULES) if r["alert"] == "HighErrorRate")
    expr = " ".join(rule["expr"].split())
    assert expr == (
        'sum by (job) (rate(http_requests_total{status_code=~"5.."}[5m]))'
        " / sum by (job) (rate(http_requests_total[5m])) > 0.05"
        " and sum by (job) (rate(http_requests_total[5m])) > 0.1"
    )
    # for / labels / summary are kept from the live rule.
    assert rule["for"] == "5m"
    assert rule["labels"] == {"severity": "critical"}
    assert rule["annotations"]["summary"] == "エラー率が高い"
    desc = rule["annotations"]["description"]
    assert "{{ $value | humanizePercentage }}" in desc
    assert "job 単位" in desc and "0.1 req/s" in desc


def test_no_absolute_count_alerts_remain() -> None:
    names = {r["alert"] for r in _alerts(HARDSHELL_RULES)}
    assert not names & {"HardshellCriticalFindings", "HardshellKEVExploit", "HardshellHighEPSS"}
    for rule in _alerts(HARDSHELL_RULES):
        expr = rule["expr"]
        for metric in (
            "hardshell_findings_total",
            "hardshell_kev_count",
            "hardshell_epss_high_count",
        ):
            if metric in expr:
                assert "offset 1d" in expr, f"{rule['alert']} must compare with 24h earlier"


def test_scan_stale_checks_each_mode_in_parentheses() -> None:
    (rule,) = [r for r in _alerts(HARDSHELL_RULES) if r["alert"] == "HardshellScanStale"]
    expr = " ".join(rule["expr"].split())
    assert '(time() - hardshell_scan_timestamp{mode="daily"} > 93600)' in expr
    assert '(time() - hardshell_scan_timestamp{mode="weekly"} > 691200)' in expr


def test_hardshell_rule_metrics_are_emitted_by_hardshell() -> None:
    # A run with AI enabled and a known exit status emits the AI and exit-status series too.
    ai_report = {"ai_readiness": {"haiku": {"status": "ready"}, "llm": {"status": "unavailable"}}}
    emitted = set(
        re.findall(
            r"^([a-z_]+)[{ ]",
            # Coverage gaps are emitted only when the run measured them (inventory collected).
            format_watch_metrics({"coverage_gaps": []}, now=0)
            + format_watch_metrics(ai_report, now=0, exit_status=3),
            re.M,
        )
    )
    # The share step (root, after each watch run) pushes the shared file timestamps.
    share_sh = (ROOT / "operations" / "share" / "hardshell-share-report.sh").read_text("utf-8")
    emitted |= set(re.findall(r"# TYPE (hardshell_[a-z_]+) gauge", share_sh))
    assert "/metrics/job/hardshell_share" in share_sh  # source of the job label
    metrics_sh = (ROOT / "bin" / "metrics.sh").read_text(encoding="utf-8")
    emitted |= set(re.findall(r'echo "(hardshell_[a-z_]+)[{ ]', metrics_sh))
    emitted |= set(re.findall(r'echo "# TYPE (hardshell_[a-z_]+) gauge"', metrics_sh))
    assert "/metrics/job/hardshell/mode/$MODE" in metrics_sh  # source of the mode label
    # The event core and the job timers push their heartbeat (job hardshell_jobs).
    heartbeat = format_task_metrics(
        last_run=0,
        last_success=0,
        exit_code=0,
        expected_interval=60,
        duration=1,
        extra={"hardshell_events_outbox": {"failing": 0}},
    )
    emitted |= set(re.findall(r"^([a-z_]+)[{ ]", heartbeat, re.M))
    used: set[str] = set()
    for rule in _alerts(HARDSHELL_RULES):
        used |= _metric_names(rule["expr"])
    assert used
    assert used <= emitted, f"not emitted by watch_metrics.py/metrics.sh: {sorted(used - emitted)}"


# --- promtool unit tests stay in sync with the rules --------------------------------------


_VALUE_SLOT = "\x00"


def _render(template: str, labels: dict[str, str]) -> str:
    out = re.sub(r"\{\{\s*\$labels\.(\w+)\s*\}\}", lambda m: labels.get(m.group(1), ""), template)
    out = re.sub(r"\{\{\s*\$value[^}]*\}\}", _VALUE_SLOT, out)
    return " ".join(out.split())


def _matches(got: str, want: str) -> bool:
    """Compare rendered text; a $value slot in `want` matches one or more tokens
    (humanizeDuration renders e.g. "5m 0s")."""
    pattern = r"\S+(?: \S+)*?".join(re.escape(part) for part in want.split(_VALUE_SLOT))
    return re.fullmatch(pattern, got) is not None


def test_promtool_tests_cover_every_alert_and_match_annotations() -> None:
    assert {p.name for p in TEST_FILES} == {
        "hardshell-alerts.test.yml",
        "host-alerts.test.yml",
        "resource-alerts.test.yml",
        "container-alerts.test.yml",
        "app-alerts.test.yml",
    }
    for test_path in TEST_FILES:
        data = _load(test_path)
        (rule_ref,) = data["rule_files"]
        rule_path = (test_path.parent / rule_ref).resolve()
        assert rule_path in {p.resolve() for p in RULE_FILES}
        by_name: dict[str, list[dict[str, Any]]] = {}
        for rule in _alerts(rule_path):
            by_name.setdefault(rule["alert"], []).append(rule)
        tested: set[str] = set()
        fired: set[str] = set()
        for case in data["tests"]:
            for check in case["alert_rule_test"]:
                name = check["alertname"]
                assert name in by_name, f"{test_path.name}: unknown alert {name}"
                tested.add(name)
                for exp in check.get("exp_alerts") or []:
                    fired.add(name)
                    labels = exp["exp_labels"]
                    candidates = [
                        r for r in by_name[name] if r["labels"]["severity"] == labels["severity"]
                    ]
                    assert candidates, f"{name}: no rule with severity {labels['severity']}"
                    want = {k: _render(v, labels) for k, v in candidates[0]["annotations"].items()}
                    got = {k: " ".join(str(v).split()) for k, v in exp["exp_annotations"].items()}
                    assert set(got) == set(want), f"{test_path.name}: {name} annotation keys"
                    for key, text in got.items():
                        assert _matches(text, want[key]), (
                            f"{test_path.name}: {name} {key} drifted: {text!r} vs {want[key]!r}"
                        )
        assert tested == set(by_name), f"untested alerts: {sorted(set(by_name) - tested)}"
        assert fired == set(by_name), f"alerts never shown firing: {sorted(set(by_name) - fired)}"


# --- host-health collector ----------------------------------------------------------------


def _write(path: Path, text: str, mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)
    return path


# `last -x -n 2 reboot shutdown` (newest first). Clean: a shutdown record sits before this boot.
# Unclean: another boot record follows (nothing was logged when the previous boot ended).
LAST_CLEAN = """\
reboot   system boot  6.8.0-163-generi Wed Dec 30 10:26   still running
shutdown system down  6.8.0-155-generi Sun Dec 27 05:13 - 05:13  (00:00)

wtmp begins Mon Nov  3 09:05:04 2025
"""
LAST_UNCLEAN = """\
reboot   system boot  6.8.0-163-generi Wed Dec 30 10:26   still running
reboot   system boot  6.8.0-163-generi Sun Dec 27 05:13   still running

wtmp begins Mon Nov  3 09:05:04 2025
"""

# `ss -ltnHp` as seen by the unprivileged collector: wildcard and specific binds, loopback,
# Tailscale (CGNAT + fd7a), RFC1918/ULA/link-local, IPv4 + IPv6 twins of one port, and
# sockets whose process is unreadable.
SS_FIXTURE = """\
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 4096 [::]:22 [::]:*
LISTEN 0 4096 0.0.0.0:80 0.0.0.0:*
LISTEN 0 4096 *:443 *:*
LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
LISTEN 0 4096 [::1]:6379 [::]:*
LISTEN 0 4096 100.101.102.103:41641 0.0.0.0:*
LISTEN 0 4096 [fd7a:115c:a1e0::1]:8443 [::]:*
LISTEN 0 4096 172.17.0.1:2375 0.0.0.0:*
LISTEN 0 4096 192.168.1.5:9000 0.0.0.0:*
LISTEN 0 4096 [fe80::1%eth0]:9001 [::]:*
LISTEN 0 4096 0.0.0.0:15432 0.0.0.0:* users:(("socat",pid=9,fd=3))
LISTEN 0 4096 [::]:15432 [::]:*
LISTEN 0 4096 203.0.113.5:8081 0.0.0.0:*
LISTEN 0 4096 [2001:db8::1]:3080 [::]:*
LISTEN 0 4096 0.0.0.0:8890 0.0.0.0:* users:(("we\"ird name",pid=3,fd=3))
"""


@pytest.fixture
def fixture_env(tmp_path: Path) -> dict[str, str]:
    cg = tmp_path / "cgroup"
    _write(cg / "pids.current", "150\n")
    _write(cg / "pids.max", "1024\n")
    _write(cg / "pids.events", "max 1070\n")
    _write(cg / "memory.current", "4000000000\n")
    _write(cg / "memory.max", "max\n")
    _write(cg / "memory.high", "5368709120\n")
    _write(cg / "memory.events", "low 0\nhigh 0\nmax 3\noom 0\noom_kill 1\n")
    _write(
        cg / "memory.stat",
        "anon 2500000000\nfile 1400000000\nkernel 90000000\nkernel_stack 4000000\n"
        "sock 8192\nshmem 65536\nfile_mapped 1000\n",
    )
    proc = tmp_path / "proc"
    _write(
        proc / "meminfo",
        "MemTotal:       16000000 kB\nMemFree: 1 kB\nMemAvailable:    4000000 kB\n",
    )
    _write(proc / "loadavg", "1.25 0.90 0.70 2/900 12345\n")
    _write(proc / "vmstat", "nr_free_pages 123\noom_kill 2\nnr_dirty 7\n")
    _write(proc / "stat", "cpu  1 2 3\nbtime 1798593999\nprocesses 10\n")
    wtmp = _write(tmp_path / "var" / "wtmp", "x")
    # `last -x -n 2 -f wtmp reboot shutdown`: LAST_FIXTURE holds its stdout.
    last = _write(
        tmp_path / "bin" / "last",
        "#!/usr/bin/env bash\n"
        '[[ "$*" == *"reboot shutdown" ]] || exit 2\n'
        'cat "$LAST_FIXTURE"\n',
        0o755,
    )
    _write(tmp_path / "last.out", LAST_CLEAN)
    systemctl = _write(
        tmp_path / "bin" / "systemctl",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == show ]]; then\n'
        "  printf '%s\\n' LoadState=loaded ActiveState=inactive Result=success ExecMainStatus=0\n"
        "  exit 0\n"
        "fi\n"
        # `is-active -- <units...>`: one state per unit, in order (one call for all units).
        "shift; [[ $1 == -- ]] && shift; rc=0\n"
        'for u in "$@"; do\n'
        '  case "$u" in\n'
        "    orca-server.service|docker.service) echo active ;;\n"
        "    hardshell-watch.timer) echo inactive; rc=3 ;;\n"
        "    secfeed-monitor.timer) echo failed; rc=3 ;;\n"
        "    *) echo unknown; rc=4 ;;\n"
        "  esac\n"
        "done\n"
        "exit $rc\n",
        0o755,
    )
    docker = _write(
        tmp_path / "bin" / "docker",
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> "$DOCKER_LOG"\n'
        'case "$1" in\n'
        "  ps) printf '%s\\n' aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc dddddddddddd eeeeeeeeeeee ;;\n"
        "  inspect)\n"
        # name running health restart-policy compose coolify (one shared snapshot).
        "    printf '%s\\n' '/task-api true unhealthy always - -'\n"
        "    printf '%s\\n' '/task-redis true healthy no - -'\n"
        "    printf '%s\\n' '/dify-api true starting unless-stopped - -'\n"
        "    printf '%s\\n' '/freshrss true none no myproj -'\n"
        "    printf '%s\\n' '/bad\"name true healthy always - -'\n"
        "    printf '%s\\n' '/stopped-web false none always - -'\n"
        "    printf '%s\\n' '/eager_curie false none no - -'\n"
        "    printf '%s\\n' '/abc123-20261204T020000 false none no - true'\n"
        "    printf '%s\\n' '/rand_name false none always - -' '/plain false none no - -'\n"
        "    exit 1 ;;\n"
        "  *) exit 2 ;;\n"
        "esac\n",
        0o755,
    )
    ss = _write(
        tmp_path / "bin" / "ss",
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> "$SS_LOG"\n'
        "cat <<'EOF'\n" + SS_FIXTURE + "EOF\n",
        0o755,
    )
    paused = _write(
        tmp_path / "etc" / "paused-units",
        "# planned stops\n\nsecfeed-monitor.timer  # periodic-jobs stop\n"
        "  docker.service\nsecfeed-monitor.timer\nbad unit name\nlast.timer",
    )
    curl_log = tmp_path / "curl.log"
    curl = _write(
        tmp_path / "bin" / "curl",
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{curl_log}.args"\ncat > "{curl_log}"\n',
        0o755,
    )
    env = dict(os.environ)
    env.update(
        HOST_HEALTH_CGROUP_DIR=str(cg),
        HOST_HEALTH_PROC_DIR=str(proc),
        HOST_HEALTH_ROOTFS=str(tmp_path),
        HOST_HEALTH_SYSTEMCTL=str(systemctl),
        HOST_HEALTH_CURL=str(curl),
        HOST_HEALTH_DOCKER=str(docker),
        HOST_HEALTH_SS=str(ss),
        HOST_HEALTH_LAST=str(last),
        HOST_HEALTH_WTMP=str(wtmp),
        LAST_FIXTURE=str(tmp_path / "last.out"),
        HOST_HEALTH_PAUSED_UNITS=str(paused),
        # Test seam: the fixture file is owned by the test user, not root.
        HOST_HEALTH_PAUSED_UNITS_SKIP_OWNER_CHECK="1",
        SS_LOG=str(tmp_path / "ss.log"),
        DOCKER_LOG=str(tmp_path / "docker.log"),
        HOST_HEALTH_PUSHGATEWAY_URL="http://pushgateway.invalid:9091/",
        CURL_LOG=str(curl_log),
    )
    return env


def _run_collector(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(COLLECTOR), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _samples(text: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            out[name] = float(value)
    return out


def test_collector_print_produces_expected_metrics(fixture_env: dict[str, str]) -> None:
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0, result.stderr
    s = _samples(result.stdout)
    assert s["orca_server_pids_current"] == 150
    assert s["orca_server_pids_max"] == 1024
    assert s["orca_server_pids_events_max_total"] == 1070
    assert s["orca_server_memory_current_bytes"] == 4_000_000_000
    assert s["orca_server_memory_anon_bytes"] == 2_500_000_000
    assert s["orca_server_memory_max_bytes"] == float("inf")
    assert s["orca_server_memory_events_max_total"] == 3
    assert s["orca_server_memory_high_bytes"] == 5368709120
    assert s["orca_server_memory_events_high_total"] == 0
    assert s["orca_server_memory_events_oom_kill_total"] == 1
    assert s["host_health_orca_server_cgroup_readable"] == 1
    assert s["host_memory_available_ratio"] == pytest.approx(0.25)
    assert s["host_load1"] == 1.25
    assert 0 <= s["host_rootfs_used_ratio"] <= 1
    assert s['systemd_unit_active{unit="orca-server.service"}'] == 1
    assert s['systemd_unit_active{unit="docker.service"}'] == 1
    assert s['systemd_unit_active{unit="hardshell-watch.timer"}'] == 0
    assert s['systemd_unit_active{unit="secfeed-monitor.timer"}'] == 0
    assert s['host_container_health{name="task-api",status="unhealthy"}'] == 1
    assert s['host_container_health{name="task-redis",status="healthy"}'] == 1
    assert s['host_container_health{name="dify-api",status="starting"}'] == 1
    assert s['host_container_health{name="freshrss",status="none"}'] == 1
    assert not any("bad" in k for k in s), "invalid container names must be dropped"
    assert s["host_health_docker_readable"] == 1
    assert "# TYPE orca_server_pids_events_max_total counter" in result.stdout
    assert not Path(fixture_env["CURL_LOG"]).exists(), "--print must not push"


def test_collector_exports_paused_units_from_the_paused_file(fixture_env: dict[str, str]) -> None:
    result = _run_collector(fixture_env, "--print")
    s = _samples(result.stdout)
    paused = {k for k in s if k.startswith("systemd_unit_paused{")}
    assert paused == {
        'systemd_unit_paused{unit="secfeed-monitor.timer"}',
        'systemd_unit_paused{unit="docker.service"}',
        'systemd_unit_paused{unit="last.timer"}',  # no trailing newline in the file
    }
    assert all(s[k] == 1 for k in paused)
    assert "ignoring invalid unit name in" in result.stderr
    # systemd_unit_active still reports the real state; the rule does the masking.
    assert s['systemd_unit_active{unit="secfeed-monitor.timer"}'] == 0


@pytest.mark.parametrize(
    ("stat_out", "accepted"),
    [
        ("0 644", True),
        ("0 600", True),
        ("0 664", False),  # group-writable
        ("0 646", False),  # world-writable
        ("1000 644", False),  # not root
        ("", False),  # stat failed
    ],
)
def test_collector_honours_paused_file_only_if_root_owned_and_not_writable(
    fixture_env: dict[str, str], tmp_path: Path, stat_out: str, accepted: bool
) -> None:
    fixture_env.pop("HOST_HEALTH_PAUSED_UNITS_SKIP_OWNER_CHECK")
    fake_bin = tmp_path / "fakebin"
    body = f"echo '{stat_out}'\n" if stat_out else "exit 1\n"
    _write(fake_bin / "stat", "#!/usr/bin/env bash\n" + body, 0o755)
    fixture_env["PATH"] = f"{fake_bin}:{fixture_env['PATH']}"
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0, result.stderr
    msg = "not root-owned or writable by others"
    if accepted:
        assert 'systemd_unit_paused{unit="docker.service"}' in result.stdout
        assert msg not in result.stderr
    else:
        assert "systemd_unit_paused" not in result.stdout
        assert msg in result.stderr
        assert "systemd_unit_active" in result.stdout


def test_collector_without_paused_file_exports_no_paused_series(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    fixture_env["HOST_HEALTH_PAUSED_UNITS"] = str(tmp_path / "missing" / "paused-units")
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0
    assert "systemd_unit_paused" not in result.stdout
    assert "systemd_unit_active" in result.stdout


def test_collector_marks_only_deployed_containers_as_expected(
    fixture_env: dict[str, str],
) -> None:
    result = _run_collector(fixture_env, "--print")
    expected = {k for k in _samples(result.stdout) if k.startswith("host_container_expected{")}
    assert expected == {
        'host_container_expected{name="task-api"}',  # restart policy
        'host_container_expected{name="freshrss"}',  # compose project label
        'host_container_expected{name="dify-api"}',  # restart policy
        'host_container_expected{name="abc123-20261204T020000"}',  # Coolify label
        'host_container_expected{name="stopped-web"}',  # restart policy, not running
    }
    # A stopped container is expected but has no health series.
    assert 'host_container_health{name="stopped-web"' not in result.stdout
    # Not expected: random adjective_surname job, restart-policy-only random name, plain
    # container without policy or labels, invalid name.
    assert "eager_curie" not in result.stdout
    assert "rand_name" not in result.stdout
    assert 'name="plain"' not in result.stdout


def test_collector_reports_only_public_listeners(fixture_env: dict[str, str]) -> None:
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0, result.stderr
    s = _samples(result.stdout)
    listeners = {k for k in s if k.startswith("host_public_listener{")}
    pre = "host_public_listener"
    assert listeners == {
        pre + '{port="22",proto="tcp",addr_scope="all",process="sshd"}',
        pre + '{port="22",proto="tcp",addr_scope="all",process="unknown"}',
        pre + '{port="80",proto="tcp",addr_scope="all",process="unknown"}',
        pre + '{port="443",proto="tcp",addr_scope="all",process="unknown"}',
        pre + '{port="15432",proto="tcp",addr_scope="all",process="socat"}',
        pre + '{port="15432",proto="tcp",addr_scope="all",process="unknown"}',
        pre + '{port="8081",proto="tcp",addr_scope="public",process="unknown"}',
        pre + '{port="3080",proto="tcp",addr_scope="public",process="unknown"}',
        pre + '{port="8890",proto="tcp",addr_scope="all",process="we"}',
    }
    assert all(s[k] == 1 for k in listeners)
    assert s["host_health_listeners_readable"] == 1
    assert "# TYPE host_public_listener gauge" in result.stdout
    # Loopback, Tailscale, RFC1918/ULA and link-local sockets never become series.
    for port in ("5432", "53", "6379", "41641", "8443", "2375", "9000", "9001"):
        assert f'port="{port}"' not in result.stdout, port
    assert Path(fixture_env["SS_LOG"]).read_text().splitlines() == ["-ltnHp"]


def test_collector_caps_listeners_and_survives_ss_failure(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_MAX_LISTENERS"] = "3"
    capped = _run_collector(fixture_env, "--print")
    assert capped.returncode == 0
    assert len(re.findall(r"^host_public_listener\{", capped.stdout, re.M)) == 3
    assert "more than 3 public listeners" in capped.stderr
    fixture_env["HOST_HEALTH_SS"] = "false"
    failed = _run_collector(fixture_env, "--print")
    assert failed.returncode == 0
    assert "ss failed" in failed.stderr
    s = _samples(failed.stdout)
    assert s["host_health_listeners_readable"] == 0
    assert not any(k.startswith("host_public_listener") for k in s)
    assert "host_load1" in s


def test_listener_alerts_share_one_allowlist_of_22_80_443() -> None:
    rules = {r["alert"]: r for r in _alerts(HOST_RULES)}
    allow = set()
    for name in ("PublicListenerNew", "PublicListenerUnexpected"):
        (regex,) = re.findall(r'port!~"([^"]+)"', rules[name]["expr"])
        allow.add(regex)
        assert rules[name]["labels"]["severity"] == "warning"
    assert allow == {"22|80|443"}
    assert rules["PublicListenerNew"]["for"] == "10m"
    assert rules["PublicListenerUnexpected"]["for"] == "30m"
    assert "offset 1d" in rules["PublicListenerNew"]["expr"]
    assert "unless" in rules["PublicListenerNew"]["expr"]


def test_collector_pushes_with_put_to_host_health_job(fixture_env: dict[str, str]) -> None:
    result = _run_collector(fixture_env)
    assert result.returncode == 0, result.stderr
    args = Path(fixture_env["CURL_LOG"] + ".args").read_text().splitlines()
    assert args[args.index("-X") + 1] == "PUT"
    assert args[-1] == "http://pushgateway.invalid:9091/metrics/job/host_health"
    body = Path(fixture_env["CURL_LOG"]).read_text()
    assert "orca_server_pids_current 150" in body


def test_collector_missing_cgroup_exits_zero_with_reason(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    fixture_env["HOST_HEALTH_CGROUP_DIR"] = str(tmp_path / "nope")
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0
    assert "cgroup dir missing" in result.stderr
    s = _samples(result.stdout)
    assert s["host_health_orca_server_cgroup_readable"] == 0
    assert not any(k.startswith("orca_server_") for k in s)
    assert "host_load1" in s


def test_collector_push_failure_still_exits_zero(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_CURL"] = "false"
    result = _run_collector(fixture_env)
    assert result.returncode == 0
    assert "push to" in result.stderr


def test_collector_docker_calls_are_read_only_and_bounded(fixture_env: dict[str, str]) -> None:
    assert _run_collector(fixture_env, "--print").returncode == 0
    calls = Path(fixture_env["DOCKER_LOG"]).read_text().splitlines()
    # One shared snapshot feeds host_container_health and host_container_expected.
    assert len(calls) == 2
    assert calls[0] == "ps -aq --no-trunc"
    assert calls[1].startswith("inspect --format ")
    assert calls[1].endswith("-- aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc dddddddddddd eeeeeeeeeeee")
    assert "RestartPolicy.Name" in calls[1]
    assert "State.Health" in calls[1]


def test_collector_caps_the_number_of_containers(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_MAX_CONTAINERS"] = "2"
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0
    calls = Path(fixture_env["DOCKER_LOG"]).read_text().splitlines()
    assert calls[1].endswith("-- aaaaaaaaaaaa bbbbbbbbbbbb")
    s = _samples(result.stdout)
    assert len([k for k in s if k.startswith("host_container_health{")]) == 2
    assert "more than 2 containers" in result.stderr


def test_collector_docker_failure_exits_zero_with_reason(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_DOCKER"] = "false"
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0
    assert "docker ps failed" in result.stderr
    s = _samples(result.stdout)
    assert s["host_health_docker_readable"] == 0
    assert not any(k.startswith("host_container_health") for k in s)
    assert "host_load1" in s


def test_host_rule_metrics_are_emitted_by_collector(fixture_env: dict[str, str]) -> None:
    printed = _run_collector(fixture_env, "--print").stdout
    emitted = set(re.findall(r"^([a-z_]+)[{ ]", printed, re.M)) | {"push_time_seconds"}
    used: set[str] = set()
    for rule in _alerts(HOST_RULES) + _alerts(CONTAINER_RULES):
        used |= _metric_names(rule["expr"])
    used.discard("container_last_seen")  # cadvisor, not this collector
    # orca_session_reaper_* is pushed by orca-session-reaper (orca-fleet), not this collector.
    used = {m for m in used if not m.startswith(REAPER_PREFIX)}
    assert used <= emitted, f"not emitted by host-health-push.sh: {sorted(used - emitted)}"


def test_reaper_rule_metrics_use_reaper_job_prefix() -> None:
    names: set[str] = set()
    for rule in _alerts(HOST_RULES):
        names |= _metric_names(rule["expr"])
    reaper = {m for m in names if m.startswith(REAPER_PREFIX)}
    assert reaper, "expected orca_session_reaper_* rules in host-alerts.yml"
    assert reaper <= REAPER_METRICS, f"unknown reaper metrics: {sorted(reaper - REAPER_METRICS)}"


def test_collector_uses_docker_read_only_and_unit_is_unprivileged() -> None:
    code = "\n".join(
        ln for ln in COLLECTOR.read_text().splitlines() if not ln.lstrip().startswith("#")
    )
    # Docker is only reached through "$DOCKER" ps / inspect, each under `timeout`.
    calls = re.findall(r'"\$DOCKER" (\w+)', code)
    assert sorted(set(calls)) == ["inspect", "ps"]
    assert len(re.findall(r'bounded "\$DOCKER"', code)) == len(calls)
    # Every external call that can block goes through `bounded` (timeout -k, capped by the run
    # budget): no bare df / systemctl / ss.
    assert not re.search(
        r'(\$\(|\| |^\s*)("\$SYSTEMCTL" (is-active|show)|df -P|"\$SS" -)', code, re.M
    )
    # `docker.service` is a monitored unit name and log messages mention docker; a bare docker
    # command invocation (outside double-quoted strings) is forbidden.
    unquoted = [re.sub(r'"[^"]*"', '""', ln) for ln in code.splitlines()]
    assert not any(re.search(r"(^|[\s;|&('])docker(\s|$)", ln) for ln in unquoted)
    unit = (MON / "hardshell-host-health.service").read_text()
    for line in (
        "User=orca-control",
        "SupplementaryGroups=docker",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
    ):
        assert line in unit
    timer = (MON / "hardshell-host-health.timer").read_text()
    assert "OnUnitActiveSec=60s" in timer
    assert "TimeoutStartSec=30" in unit
    assert "TimeoutStopSec=10" in unit


@pytest.mark.parametrize(
    "script", [COLLECTOR, APPLY, MON / "app-restarts-push.sh"], ids=lambda p: p.name
)
def test_shell_scripts_parse_and_are_executable(script: Path) -> None:
    subprocess.run(["bash", "-n", str(script)], check=True)
    assert script.stat().st_mode & stat.S_IXUSR


def test_apply_script_lists_every_rule_and_test_file() -> None:
    text = APPLY.read_text()
    rules = re.search(r"^RULE_FILES=\((.*)\)$", text, re.M)
    tests = re.search(r"^TEST_FILES=\((.*)\)$", text, re.M)
    assert rules and tests
    assert set(re.findall(r'"([^"]+)"', rules.group(1))) == {p.name for p in RULE_FILES}
    assert set(re.findall(r'"([^"]+)"', tests.group(1))) == {p.name for p in TEST_FILES}


def test_apply_script_defaults_to_dry_run_and_avoids_secrets() -> None:
    text = APPLY.read_text()
    assert 'MODE="dry-run"' in text
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for secret in ("docker/secrets", "build/state", ".env"):
        assert secret not in code


def _apply_function(name: str) -> str:
    """Return the source of a top-level function in apply-monitoring.sh (one-line or block)."""
    text = APPLY.read_text()
    match = re.search(rf"^{name}\(\) \{{ .*\}}$", text, re.M) or re.search(
        rf"^{name}\(\) \{{\n.*?^\}}$", text, re.M | re.S
    )
    assert match, name
    return match.group(0)


def test_validate_alert_file_does_not_bind_mount_the_candidate() -> None:
    # The candidate sits in opsd's PrivateTmp; a -v mount is invisible to the host daemon.
    body = _apply_function("validate_alert_file")
    assert "-v" not in body.split()
    assert "promtool_run" not in body


@pytest.mark.parametrize("fake_rc", [0, 1])
def test_validate_alert_file_streams_candidate_on_stdin(tmp_path: Path, fake_rc: int) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    argv_log, stdin_log = tmp_path / "argv", tmp_path / "stdin"
    fake = bindir / "docker"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$@" > "{argv_log}"\n'
        f'cat > "{stdin_log}"\n'
        f"exit {fake_rc}\n"
    )
    fake.chmod(0o755)
    candidate = tmp_path / "prometheus-alerts.yml"
    candidate.write_text("groups:\n  - name: hardshell_alerts\n    rules: []\n")
    script = "\n".join(
        [
            "set -euo pipefail",
            _apply_function("say"),
            _apply_function("die"),
            _apply_function("validate_alert_file"),
            'validate_alert_file prom/prometheus:test "$1"',
        ]
    )
    proc = subprocess.run(
        ["bash", "-c", script, "bash", str(candidate)],
        env={**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
    )
    argv = argv_log.read_text().splitlines()
    assert "-v" not in argv
    assert "-i" in argv
    assert not any(str(candidate) in a for a in argv)
    assert stdin_log.read_text() == candidate.read_text()
    if fake_rc == 0:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode == 1
        assert "promtool check rules failed" in proc.stderr


# --- merge helper -------------------------------------------------------------------------

AOI_FIXTURE = """\
groups:
  - name: app_alerts
    rules:
      - alert: AppDown
        expr: up{job="app"} == 0
        labels: {severity: critical}
      - alert: DBConnectionPoolHigh
        expr: pg_stat_database_numbackends > 80
        labels: {severity: warning}
  - name: container_alerts
    rules:
      - alert: ContainerUnhealthy
        expr: container_health_status{health_status="unhealthy",name=~".+"} == 1
        labels: {severity: warning}
  - name: hardshell_alerts
    rules:
      - alert: HardshellKEVExploit
        expr: hardshell_kev_count > 0
        labels: {severity: critical}
  - name: resource_alerts
    rules:
      - alert: HighMemoryUsage
        expr: >-
          (container_memory_usage_bytes{image!="",name=~".+"}
          / container_spec_memory_limit_bytes{image!="",name=~".+"}) > 0.9
          and container_spec_memory_limit_bytes{image!="",name=~".+"} > 0
        for: 5m
        labels: {severity: warning}
      - alert: HighCPUUsage
        expr: rate(container_cpu_usage_seconds_total{image!="",name=~".+"}[5m]) > 0.8
        for: 5m
        labels: {severity: warning}
"""


def _merge(target: Path, out: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(MERGE), str(target), str(out), *map(str, RULE_FILES)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_merge_replaces_hardshell_group_and_keeps_others(tmp_path: Path) -> None:
    target = _write(tmp_path / "prometheus-alerts.yml", AOI_FIXTURE)
    out = tmp_path / "merged.yml"
    result = _merge(target, out)
    assert result.returncode == 0, result.stderr
    assert "kept: -" in result.stdout
    assert (
        "replaced: hardshell_alerts, resource_alerts, container_alerts, app_alerts" in result.stdout
    )
    assert "appended: host_health_alerts" in result.stdout
    assert target.read_text() == AOI_FIXTURE, "target must not be modified"
    groups = _load(out)["groups"]
    assert [g["name"] for g in groups] == [
        "app_alerts",
        "container_alerts",
        "hardshell_alerts",
        "resource_alerts",
        "host_health_alerts",
    ]
    assert groups[0] == _load(APP_RULES)["groups"][0]
    assert groups[1] == _load(CONTAINER_RULES)["groups"][0]
    assert "DBConnectionPoolHigh" not in out.read_text()
    assert "container_health_status" not in out.read_text()
    assert groups[2] == _load(HARDSHELL_RULES)["groups"][0]
    assert groups[3] == _load(RESOURCE_RULES)["groups"][0]
    assert groups[4] == _load(HOST_RULES)["groups"][0]
    assert "container_memory_working_set_bytes" in groups[3]["rules"][0]["expr"]

    again = tmp_path / "merged-again.yml"
    assert _merge(out, again).returncode == 0
    assert again.read_text() == out.read_text(), "merge must be idempotent"


def test_merge_rejects_non_rule_file(tmp_path: Path) -> None:
    target = _write(tmp_path / "bad.yml", "global: {}\n")
    result = _merge(target, tmp_path / "out.yml")
    assert result.returncode == 1
    assert "not a Prometheus rule file" in result.stderr
    assert not (tmp_path / "out.yml").exists()


def test_apply_script_never_preserves_ownership() -> None:
    """hardshell-opsd runs --apply as root without CAP_CHOWN: owner-preserving copies fail.

    `cp -p` / `cp -a` / `--preserve=...ownership|all` would hit "failed to preserve
    ownership"; only mode and timestamps may be kept, and the live file is overwritten in
    place (plain cp keeps its inode, owner and mode for the single-file bind mount).
    """
    text = APPLY.read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    cp_calls = re.findall(r"\bcp\b[^\n]*", code)
    assert cp_calls
    for call in cp_calls:
        assert not re.search(r"\bcp\s+(-\w*[pa]\w*|--archive)\b", call), call
        preserve = re.search(r"--preserve=(\S+)", call)
        if preserve:
            attrs = set(preserve.group(1).split(","))
            assert attrs <= {"mode", "timestamps"}, call
        assert "--preserve " not in call and not call.rstrip().endswith("--preserve"), call
    assert 'run cp --preserve=mode,timestamps "$ALERTS_FILE" "$BACKUP"' in code
    assert 'run cp "$CANDIDATE" "$ALERTS_FILE"' in code


@pytest.mark.parametrize(
    ("show", "failed", "status"),
    [
        ("LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=2", 1, 2),
        ("LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=0", 0, 0),
        # Kill switch: exit 78 is a success status of the unit.
        ("LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=78", 0, 78),
        ("LoadState=loaded\nActiveState=activating\nResult=success\nExecMainStatus=0", None, None),
        ("LoadState=not-found\nActiveState=inactive\nResult=success\nExecMainStatus=0", None, None),
    ],
)
def test_collector_reports_the_last_auto_sync_run(
    fixture_env: dict[str, str], tmp_path: Path, show: str, failed: int | None, status: int | None
) -> None:
    fake = "#!/usr/bin/env bash\n[[ $1 == show ]] && cat <<'EOF'\n" + show + "\nEOF\n"
    systemctl = _write(tmp_path / "bin" / "systemctl-show", fake, 0o755)
    result = _run_collector({**fixture_env, "HOST_HEALTH_SYSTEMCTL": str(systemctl)}, "--print")
    assert result.returncode == 0, result.stderr
    samples = _samples(result.stdout)
    assert samples.get("host_auto_sync_failed") == failed
    assert samples.get("host_auto_sync_exit_status") == status


def test_collector_reports_its_own_start_time_and_durations(fixture_env: dict[str, str]) -> None:
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert abs(s["host_health_last_start_timestamp_seconds"] - time.time()) < 60
    assert 0 <= s["host_health_run_duration_seconds"] < 30
    steps = {k for k in s if k.startswith("host_health_step_duration_seconds{")}
    assert 'host_health_step_duration_seconds{step="containers"}' in steps
    assert 'host_health_step_duration_seconds{step="listeners"}' in steps
    assert len(steps) == 13
    assert 'host_health_step_duration_seconds{step="vmstat"}' in steps
    assert 'host_health_step_duration_seconds{step="docker_snapshot"}' in steps
    timed_out = {k: v for k, v in s.items() if k.startswith("host_health_step_timed_out{")}
    assert set(timed_out.values()) == {0.0}
    assert len(timed_out) == 5


def test_collector_stays_bounded_when_calls_hang(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    # df-independent: systemctl and docker both sleep far longer than the step timeout.
    hang = _write(tmp_path / "bin" / "hang", "#!/usr/bin/env bash\nsleep 30\n", 0o755)
    fixture_env.update(
        HOST_HEALTH_SYSTEMCTL=str(hang),
        HOST_HEALTH_DOCKER=str(hang),
        HOST_HEALTH_STEP_TIMEOUT="1",
        HOST_HEALTH_BUDGET="6",
    )
    started = time.monotonic()
    result = _run_collector(fixture_env, "--print")
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 15, f"collector took {elapsed:.1f}s with hung dependencies"
    s = _samples(result.stdout)
    # A hang is "slow", not "unreadable": the readable gauge is left out, the timeout is flagged.
    assert "host_health_docker_readable" not in s
    assert s['host_health_step_timed_out{step="docker_snapshot"}'] == 1
    assert s["host_health_run_duration_seconds"] < 10
    assert s['host_health_step_duration_seconds{step="units"}'] >= 1
    assert "host_load1" in s


def test_collector_skips_calls_once_the_budget_is_used_up(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    slow = _write(tmp_path / "bin" / "slow", "#!/usr/bin/env bash\nsleep 5\n", 0o755)
    fixture_env.update(HOST_HEALTH_SYSTEMCTL=str(slow), HOST_HEALTH_BUDGET="2")
    result = _run_collector(fixture_env, "--print")
    assert result.returncode == 0
    assert "run budget (2s) used up" in result.stderr


def test_docker_timeout_is_a_partial_push_not_a_dead_run(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    # `docker ps` works but the shared inspect hangs: the docker stage hits its budget, is
    # flagged, and everything the other stages collected is still emitted.
    docker = _write(
        tmp_path / "bin" / "docker-slow-inspect",
        "#!/usr/bin/env bash\n"
        'case "$1" in\n'
        "  ps) echo aaaaaaaaaaaa ;;\n"
        "  inspect) sleep 20 ;;\n"
        "esac\n",
        0o755,
    )
    fixture_env.update(HOST_HEALTH_DOCKER=str(docker), HOST_HEALTH_STEP_TIMEOUT="1")
    started = time.monotonic()
    result = _run_collector(fixture_env, "--print")
    assert time.monotonic() - started < 10
    s = _samples(result.stdout)
    # Slow is not unreadable: no host_health_docker_readable 0 (HostHealthDockerUnreadable stays
    # quiet); only host_health_step_timed_out says the docker data is missing.
    assert "host_health_docker_readable" not in s
    assert "docker snapshot timed out" in result.stderr
    assert not any(k.startswith(("host_container_health{", "host_container_expected")) for k in s)
    assert s['host_health_step_timed_out{step="docker_snapshot"}'] == 1
    assert s['host_health_step_timed_out{step="listeners"}'] == 0
    assert s["host_health_listeners_readable"] == 1
    assert s["host_health_listener_data_missing"] == 0
    assert s['systemd_unit_active{unit="orca-server.service"}'] == 1
    assert "host_load1" in s


def test_stages_run_concurrently_and_stage_budget_isolates_a_slow_one(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    # systemctl takes 6 s and ss 3 s. Sequentially units + auto_sync + listeners is >= 13 s;
    # concurrently the run is bounded by the slowest stage.
    def slow(name: str, body: str) -> Path:
        return _write(tmp_path / "bin" / name, f"#!/usr/bin/env bash\nsleep 3\n{body}\n", 0o755)

    fixture_env.update(
        # One `is-active` call for all units (6 s) and one `show` (6 s): the units stage runs
        # past its 5 s budget.
        HOST_HEALTH_SYSTEMCTL=str(
            _write(
                tmp_path / "bin" / "sc",
                "#!/usr/bin/env bash\nsleep 6\nshift; shift; for u; do echo active; done\n",
                0o755,
            )
        ),
        HOST_HEALTH_SS=str(slow("ss-slow", "echo 'LISTEN 0 1 0.0.0.0:22 0.0.0.0:*'")),
        HOST_HEALTH_STAGE_BUDGET="5",
        HOST_HEALTH_BUDGET="20",
    )
    started = time.monotonic()
    result = _run_collector(fixture_env, "--print")
    elapsed = time.monotonic() - started
    assert result.returncode == 0, result.stderr
    assert elapsed < 12, f"stages did not overlap: {elapsed:.1f}s"
    s = _samples(result.stdout)
    # units waits 6 s on systemctl: it hits its 5 s stage budget and is flagged, while the
    # listeners stage (one 3 s call) finishes normally.
    assert s['host_health_step_timed_out{step="units"}'] == 1
    assert s['host_health_step_timed_out{step="listeners"}'] == 0
    assert 'host_public_listener{port="22",proto="tcp",addr_scope="all",process="unknown"}' in s
    assert 'systemd_unit_active{unit="hardshell-watch.timer"}' not in s
    assert s["host_health_run_duration_seconds"] < 10


def test_max_parallel_one_still_collects_everything(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_MAX_PARALLEL"] = "1"
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_health_docker_readable"] == 1
    assert s["host_health_listeners_readable"] == 1
    assert s['systemd_unit_active{unit="orca-server.service"}'] == 1


# --- 2026-12-24: slow is not unreadable, OOM kills, cgroup breakdown, no polling -----------


def test_listener_timeout_leaves_readable_out_and_flags_missing_data(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    hang = _write(tmp_path / "bin" / "ss-hang", "#!/usr/bin/env bash\nsleep 20\n", 0o755)
    fixture_env.update(HOST_HEALTH_SS=str(hang), HOST_HEALTH_STEP_TIMEOUT="1")
    started = time.monotonic()
    result = _run_collector(fixture_env, "--print")
    assert time.monotonic() - started < 10
    s = _samples(result.stdout)
    assert "host_health_listeners_readable" not in s
    assert s["host_health_listener_data_missing"] == 1
    assert s['host_health_step_timed_out{step="listeners"}'] == 1
    assert not any(k.startswith("host_public_listener{") for k in s)
    # docker was fast: its gauge is still there.
    assert s["host_health_docker_readable"] == 1
    assert "listener stage timed out" in result.stderr


def test_ss_failure_is_unreadable_and_missing(fixture_env: dict[str, str]) -> None:
    fixture_env["HOST_HEALTH_SS"] = "false"
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_health_listeners_readable"] == 0
    assert s["host_health_listener_data_missing"] == 1
    assert s['host_health_step_timed_out{step="listeners"}'] == 0


def test_listener_data_present_is_not_missing(fixture_env: dict[str, str]) -> None:
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_health_listeners_readable"] == 1
    assert s["host_health_listener_data_missing"] == 0


def test_docker_error_is_still_unreadable(fixture_env: dict[str, str]) -> None:
    # A fast failure (daemon down, no socket access) is not a timeout: readable stays 0.
    fixture_env["HOST_HEALTH_DOCKER"] = "false"
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_health_docker_readable"] == 0
    assert s['host_health_step_timed_out{step="docker_snapshot"}'] == 0


def test_collector_pushes_host_oom_kills_from_vmstat(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_health_oom_kills_total"] == 2
    (tmp_path / "proc" / "vmstat").unlink()
    result = _run_collector(fixture_env, "--print")
    assert "host_health_oom_kills_total" not in _samples(result.stdout)
    assert "cannot read" in result.stderr and "vmstat" in result.stderr
    assert "host_load1" in _samples(result.stdout)


def test_collector_pushes_cgroup_memory_breakdown(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["orca_server_memory_current_bytes"] == 4_000_000_000
    assert s["orca_server_memory_anon_bytes"] == 2_500_000_000
    assert s["orca_server_memory_file_bytes"] == 1_400_000_000
    assert s["orca_server_memory_kernel_bytes"] == 90_000_000
    assert s["orca_server_memory_shmem_bytes"] == 65536
    assert s["orca_server_memory_sock_bytes"] == 8192
    assert s["orca_server_memory_events_high_total"] == 0
    assert s["orca_server_memory_events_max_total"] == 3
    assert s["orca_server_memory_events_oom_total"] == 0
    assert s["orca_server_memory_events_low_total"] == 0
    # memory.stat / memory.events unreadable: the breakdown is skipped quietly, the rest stays.
    (tmp_path / "cgroup" / "memory.stat").chmod(0)
    (tmp_path / "cgroup" / "memory.events").unlink()
    result = _run_collector(fixture_env, "--print")
    s = _samples(result.stdout)
    if os.geteuid() != 0:  # root reads mode-0 files
        breakdown = ("orca_server_memory_file", "orca_server_memory_anon")
        assert not any(k.startswith(breakdown) for k in s)
    assert not any(k.startswith("orca_server_memory_events_") for k in s)
    assert s["orca_server_memory_current_bytes"] == 4_000_000_000
    assert s["host_health_orca_server_cgroup_readable"] == 1
    assert "memory.stat" not in result.stderr and "memory.events" not in result.stderr


def test_units_use_one_systemctl_call_and_skip_short_answers(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    log = tmp_path / "systemctl.log"
    one_line = _write(
        tmp_path / "bin" / "systemctl-short",
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{log}"\n'
        "[[ $1 == is-active ]] && echo active\nexit 0\n",
        0o755,
    )
    fixture_env["HOST_HEALTH_SYSTEMCTL"] = str(one_line)
    result = _run_collector(fixture_env, "--print")
    calls = [ln for ln in log.read_text().splitlines() if ln.startswith("is-active")]
    units = "hardshell-watch.timer secfeed-monitor.timer orca-server.service docker.service"
    assert calls == [f"is-active -- {units}"]
    # One state for four units: no positional guessing, no systemd_unit_active at all.
    assert "systemd_unit_active" not in _samples(result.stdout)
    assert "returned 1 states for 4 units" in result.stderr


def test_collector_does_not_poll_while_waiting(fixture_env: dict[str, str], tmp_path: Path) -> None:
    """The unit runs under CPUQuota: waiting on a slow stage must cost (almost) no CPU.

    The old wait loop forked `sleep 0.05` and `$(jobs -rp)` 20 times a second (~0.12 CPU-s per
    second), more than a 10% quota, so stages starved (2026-12-23).
    """
    code = "\n".join(
        ln for ln in COLLECTOR.read_text().splitlines() if not ln.lstrip().startswith("#")
    )
    assert "jobs -rp" not in code
    assert not re.search(r"\bsleep\s+0?\.\d", code)
    slow = _write(
        tmp_path / "bin" / "docker-slow",
        "#!/usr/bin/env bash\nexec sleep 4\n",
        0o755,
    )
    fixture_env.update(HOST_HEALTH_DOCKER=str(slow))
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    result = _run_collector(fixture_env, "--print")
    elapsed = time.monotonic() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    assert result.returncode == 0
    assert elapsed >= 4
    assert cpu < 0.6, f"collector used {cpu:.2f} CPU-s while waiting {elapsed:.1f}s"


def test_host_health_unit_cpu_quota_leaves_room_for_a_run() -> None:
    unit = (MON / "hardshell-host-health.service").read_text()
    (quota,) = re.findall(r"^CPUQuota=(\d+)%$", unit, re.M)
    assert 20 <= int(quota) <= 50
    assert "TimeoutStartSec=30" in unit


def test_collector_pushes_boot_time_and_clean_previous_shutdown(
    fixture_env: dict[str, str],
) -> None:
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_boot_time_seconds"] == 1798593999
    assert s["host_previous_shutdown_clean"] == 1


def test_collector_flags_a_boot_without_a_shutdown_record(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    (tmp_path / "last.out").write_text(LAST_UNCLEAN, encoding="utf-8")
    s = _samples(_run_collector(fixture_env, "--print").stdout)
    assert s["host_previous_shutdown_clean"] == 0
    assert s["host_boot_time_seconds"] == 1798593999


@pytest.mark.parametrize(
    "out",
    [
        "",  # last failed or wtmp empty
        "reboot   system boot  6.8.0 Wed Dec 30 10:26   still running\n\nwtmp begins x\n",
        "shutdown system down  6.8.0 Sun Dec 27 05:13 - 05:13  (00:00)\n",
    ],
)
def test_collector_leaves_shutdown_signal_out_when_wtmp_cannot_tell(
    fixture_env: dict[str, str], tmp_path: Path, out: str
) -> None:
    (tmp_path / "last.out").write_text(out, encoding="utf-8")
    result = _run_collector(fixture_env, "--print")
    s = _samples(result.stdout)
    assert "host_previous_shutdown_clean" not in s, "unknown must never read as unclean"
    assert s["host_boot_time_seconds"] == 1798593999
    assert "host_load1" in s


def test_collector_without_last_or_wtmp_still_pushes_boot_time(
    fixture_env: dict[str, str], tmp_path: Path
) -> None:
    fixture_env["HOST_HEALTH_WTMP"] = str(tmp_path / "missing-wtmp")
    result = _run_collector(fixture_env, "--print")
    assert "host_previous_shutdown_clean" not in _samples(result.stdout)
    assert "host_boot_time_seconds" in _samples(result.stdout)
    assert "wtmp" in result.stderr
    fixture_env["HOST_HEALTH_LAST"] = "none"
    assert "host_previous_shutdown_clean" not in _samples(
        _run_collector(fixture_env, "--print").stdout
    )
