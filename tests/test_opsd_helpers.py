"""operations/opsd helpers: runner-prune and restart-container (run as root by hardshell-opsd).

Exercised with fake docker / systemctl / pgrep and a temporary runner tree; nothing here
touches the host.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from hardshell.opsq.verbs import HELPERS, RESTART_CONTAINERS, VERBS

ROOT = Path(__file__).resolve().parents[1]
OPSD = ROOT / "operations" / "opsd"
PRUNE = OPSD / "opsd-runner-prune.sh"
RESTART = OPSD / "opsd-restart-container.sh"
POSTIZ = RESTART_CONTAINERS[0]
SECRET = "sk-live-DO-NOT-LEAK-0123456789"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")


def _exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(0o755)
    return path


def _report(stdout: str) -> dict[str, object]:
    lines = [ln for ln in stdout.splitlines() if ln.startswith("REPORT ")]
    assert len(lines) == 1, stdout
    return json.loads(lines[0][len("REPORT ") :])


def test_helpers_match_the_verb_table() -> None:
    for verb, name in HELPERS.items():
        assert VERBS[verb].kind == "helper"
        assert (OPSD / f"{name}.sh").is_file()
        assert os.access(OPSD / f"{name}.sh", os.X_OK)
    allowed = re.search(r"^ALLOWED=\((.*)\)$", RESTART.read_text(), re.M)
    assert allowed
    assert tuple(re.findall(r'"([^"]+)"', allowed.group(1))) == RESTART_CONTAINERS


# --------------------------------------------------------------- runner-prune


@pytest.fixture
def runner(tmp_path: Path) -> tuple[dict[str, str], Path]:
    rd = tmp_path / "actions-runner"
    (rd / ".runner").parent.mkdir(parents=True)
    (rd / ".runner").write_text("{}")
    for ver in ("externals.2.338.0", "externals.2.338.2"):
        for node in ("node20", "node24"):
            (rd / ver / node / "bin").mkdir(parents=True)
            (rd / ver / node / "bin" / "node").write_text(ver)
    (rd / "externals").symlink_to("externals.2.338.2")
    (rd / "bin.2.338.0").mkdir()
    for sub in ("_update/externals", "__externals__/node16/bin", "__externals__/node20/bin"):
        (rd / "_work" / sub).mkdir(parents=True)
        (rd / "_work" / sub / "f").write_text("x" * 100)
    (rd / "_work" / "aoi-system" / "aoi-system").mkdir(parents=True)
    state = tmp_path / "svc-state"
    state.write_text("active\n")
    systemctl = _exe(
        tmp_path / "bin" / "systemctl",
        'case "$1" in\n'
        "  list-units) echo 'actions.runner.0xshugo-aoi-system.factory-01.service loaded"
        " active running x' ;;\n"
        f'  show) echo "{rd}" ;;\n'
        f'  is-active) cat "{state}" ;;\n'
        "esac\n",
    )
    pgrep = _exe(tmp_path / "bin" / "pgrep", f'[[ -e "{tmp_path}/busy" ]]\n')
    env = dict(os.environ)
    env.update(
        OPSD_RUNNER_DIR=str(rd),
        OPSD_RUNNER_USER="runner-user",
        OPSD_BACKUP_DIR=str(tmp_path / "backups"),
        OPSD_SYSTEMCTL=str(systemctl),
        OPSD_PGREP=str(pgrep),
        OPSD_SLEEP="true",
        OPSD_NO_SETPRIV="1",
    )
    return env, rd


def _prune(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(PRUNE)], env=env, capture_output=True, text=True, timeout=60)


def test_prune_removes_only_stale_dirs_and_keeps_a_backup(
    runner: tuple[dict[str, str], Path],
) -> None:
    env, rd = runner
    result = _prune(env)
    assert result.returncode == 0, result.stdout + result.stderr
    rep = _report(result.stdout)
    assert rep["ok"] is True and rep["stage"] == "pruned"
    # The current externals ships node20, so __externals__/node20 stays.
    assert sorted(rep["removed"]) == [
        "_work/__externals__/node16",
        "_work/_update",
        "externals.2.338.0",
    ]
    assert rep["current_externals"] == "externals.2.338.2"
    assert rep["service_before"] == rep["service_after"] == "active"
    assert not (rd / "externals.2.338.0").exists()
    assert (rd / "externals.2.338.2" / "node20").is_dir()
    assert (rd / "externals").is_symlink()
    assert (rd / "bin.2.338.0").is_dir()
    assert (rd / "_work" / "__externals__" / "node20").is_dir()
    assert (rd / "_work" / "aoi-system" / "aoi-system").is_dir()
    backup = Path(str(rep["backup"]))
    assert backup.is_file() and (backup.stat().st_mode & 0o077) == 0
    with tarfile.open(backup) as tar:
        names = tar.getnames()
    assert "externals.2.338.0/node20/bin/node" in names
    assert "_work/_update/externals/f" in names


def test_prune_drops_node20_once_the_runner_no_longer_ships_it(
    runner: tuple[dict[str, str], Path],
) -> None:
    env, rd = runner
    shutil.rmtree(rd / "externals.2.338.2" / "node20")
    rep = _report(_prune(env).stdout)
    assert "_work/__externals__/node20" in rep["removed"]


def test_prune_is_a_no_op_the_second_time(runner: tuple[dict[str, str], Path]) -> None:
    env, _ = runner
    assert _prune(env).returncode == 0
    result = _prune(env)
    assert result.returncode == 0
    rep = _report(result.stdout)
    assert rep["stage"] == "nothing_to_prune" and rep["removed"] == []


def test_prune_waits_for_an_idle_runner_then_defers(
    runner: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    env, rd = runner
    (tmp_path / "busy").write_text("")
    result = _prune(env)
    assert result.returncode == 75
    assert _report(result.stdout)["stage"] == "runner_busy"
    assert (rd / "externals.2.338.0").is_dir()


def test_prune_reports_verify_failure_when_the_service_stops(
    runner: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    env, _ = runner
    # The service reads "active" before and "failed" after: verify must fail.
    counter = tmp_path / "n"
    _exe(
        Path(env["OPSD_SYSTEMCTL"]),
        'case "$1" in\n'
        "  list-units) echo 'actions.runner.x.service loaded active running x' ;;\n"
        f'  show) echo "{env["OPSD_RUNNER_DIR"]}" ;;\n'
        f'  is-active) if [[ -e "{counter}" ]]; then echo failed; else touch "{counter}"; '
        "echo active; fi ;;\n"
        "esac\n",
    )
    result = _prune(env)
    assert result.returncode == 1
    rep = _report(result.stdout)
    assert rep["stage"] == "verify_failed" and rep["service_after"] == "failed"
    assert "rollback: tar -C" in result.stdout


@pytest.mark.parametrize("layout", ["no_runner_file", "externals_points_outside", "symlinked_dir"])
def test_prune_refuses_an_unexpected_layout(
    runner: tuple[dict[str, str], Path], tmp_path: Path, layout: str
) -> None:
    env, rd = runner
    if layout == "no_runner_file":
        (rd / ".runner").unlink()
    elif layout == "externals_points_outside":
        (rd / "externals").unlink()
        (rd / "externals").symlink_to("/usr")
    else:
        link = tmp_path / "link-runner"
        link.symlink_to(rd)
        env["OPSD_RUNNER_DIR"] = str(link)
    result = _prune(env)
    assert result.returncode == 2
    assert (rd / "externals.2.338.0").is_dir()


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_prune_reports_why_a_delete_failed(runner: tuple[dict[str, str], Path]) -> None:
    env, rd = runner
    env["OPSD_RUNNER_USER"] = rd.owner()  # the files belong to the "runner user"
    # A read-only directory inside the target: the delete fails with "Permission denied".
    stuck = rd / "_work" / "_update" / "externals"
    stuck.chmod(0o555)
    try:
        result = _prune(env)
    finally:
        stuck.chmod(0o755)
    assert result.returncode == 1, result.stdout + result.stderr
    rep = _report(result.stdout)
    assert rep["ok"] is False and rep["stage"] == "verify_failed"
    assert rep["failed"] == ["_work/_update"]
    assert sorted(rep["removed"]) == ["_work/__externals__/node16", "externals.2.338.0"]
    reasons = rep["failed_reasons"]
    assert list(reasons) == ["_work/_update"]
    reason = reasons["_work/_update"]
    assert "Permission denied" in reason
    # Absolute paths (the tmp tree, the runner dir) never reach the report; length is capped.
    assert str(rd) not in reason and "/" not in reason.replace("_work/_update", "")
    assert len(reason.encode()) <= 200
    assert rep["failed_foreign_owned"] == {"_work/_update": 0}
    # Files owned by someone else than the runner user are counted (here: everyone else).
    env["OPSD_RUNNER_USER"] = str(os.geteuid() + 1)  # a uid that owns none of the files
    stuck.chmod(0o555)
    try:
        other = _report(_prune(env).stdout)
    finally:
        stuck.chmod(0o755)
    assert other["failed_foreign_owned"]["_work/_update"] > 0
    assert rep["setpriv_ok"] is True and rep["runner_dir_writable"] is True
    assert rep["runner_dir_owner"] == rd.owner()
    assert rep["runner_dir_mode"] == format(rd.stat().st_mode & 0o7777, "o")


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_prune_failure_reason_is_one_clean_printable_line(
    runner: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    env, rd = runner
    # A fake rm whose stderr has control characters, newlines, a long path and non-ASCII.
    fake = _exe(
        tmp_path / "fakebin" / "rm",
        "printf \"rm: cannot remove '%s/deep/er/x'\\033[31m: boom\\n\\t\\xff%0300d\\n\" "
        f'"{rd}" 0 >&2\nexit 1\n',
    )
    env["PATH"] = f"{fake.parent}{os.pathsep}{env['PATH']}"
    result = _prune(env)
    assert result.returncode == 1, result.stdout + result.stderr
    rep = _report(result.stdout)
    assert sorted(rep["failed"]) == [
        "_work/__externals__/node16",
        "_work/_update",
        "externals.2.338.0",
    ]
    for reason in rep["failed_reasons"].values():
        assert reason.startswith("rm: cannot remove 'x'")
        assert reason.isascii() and reason.isprintable()
        assert str(rd) not in reason and "\n" not in reason
        assert len(reason.encode()) <= 200


def test_prune_reports_an_empty_reason_map_on_success(
    runner: tuple[dict[str, str], Path],
) -> None:
    env, _ = runner
    rep = _report(_prune(env).stdout)
    assert rep["failed"] == [] and rep["failed_reasons"] == {} and rep["failed_foreign_owned"] == {}
    assert rep["setpriv_ok"] is True and rep["runner_dir_writable"] is True


def test_prune_deletes_through_a_transient_unit_as_the_runner_user() -> None:
    code = PRUNE.read_text()
    # setpriv needs CAP_SETUID in the permitted set, which NoNewPrivileges + RestrictSUIDSGID
    # take away from opsd's children (systemd 255): the delete runs in a systemd-run unit.
    assert not re.search(r"^\s*AS_RUNNER=\(setpriv", code, re.M)
    assert re.search(r'AS_RUNNER=\(\s*"\$SYSTEMD_RUN" --quiet --wait --collect --pipe', code)
    for prop in (
        "User=$RUNNER_USER",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "ReadWritePaths=$RUNNER_DIR",
        "PrivateNetwork=yes",
    ):
        assert f"-p {prop}" in code or f'-p "{prop}"' in code, prop
    assert re.search(r"as_runner rm -rf --one-file-system", code)
    # Root never deletes: every `rm -rf` goes through as_runner (the backup cleanup is find).
    assert len(re.findall(r"\brm -rf\b", code)) == 1
    for keep in ("bin.", "_diag"):
        assert f'add "{keep}' not in code


def test_prune_runs_the_runner_commands_through_systemd_run(
    runner: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    env, rd = runner
    env.pop("OPSD_NO_SETPRIV")
    log = tmp_path / "sdrun.log"
    # A fake systemd-run: records its arguments, then runs the command after `--` as the caller.
    fake = _exe(
        tmp_path / "bin" / "systemd-run",
        f'printf "%s\\n" "$*" >> "{log}"\n'
        'while [[ "$1" != "--" ]]; do shift; done\nshift\nexec "$@"\n',
    )
    env["OPSD_SYSTEMD_RUN"] = str(fake)
    result = _prune(env)
    assert result.returncode == 0, result.stdout + result.stderr
    rep = _report(result.stdout)
    assert rep["ok"] is True and rep["setpriv_ok"] is True and rep["runner_dir_writable"] is True
    calls = log.read_text().splitlines()
    assert calls and all(
        "--wait --collect" in c
        and "User=runner-user" in c
        and f"ReadWritePaths={rd}" in c
        and "NoNewPrivileges=yes" in c
        for c in calls
    )
    assert sum("rm -rf --one-file-system" in c for c in calls) == 3


def test_prune_reports_when_the_transient_unit_cannot_start(
    runner: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    env, _ = runner
    env.pop("OPSD_NO_SETPRIV")
    broken = _exe(tmp_path / "bin" / "systemd-run", "echo 'Failed to connect to bus' >&2\nexit 1\n")
    env["OPSD_SYSTEMD_RUN"] = str(broken)
    env["OPSD_PGREP"] = "true"  # idle check is not what is under test
    rep = _report(_prune(env).stdout)
    assert rep["setpriv_ok"] is False and rep["runner_dir_writable"] is False
    assert rep["ok"] is False and len(rep["failed"]) == 3


# ---------------------------------------------------------- restart-container


def _fake_docker(tmp_path: Path, *, restart_rc: int = 0, loop: bool = False) -> Path:
    jlist = [
        {"name": "backend", "pm_id": 0, "pm2_env": {"restart_time": 0, "JWT_SECRET": SECRET}},
        {"name": "orchestrator", "pm_id": 1, "pm2_env": {"restart_time": 0}},
    ]
    (tmp_path / "jlist.json").write_text(json.dumps(jlist))
    bump = (
        f'python3 -c "import json,sys;p=sys.argv[1];d=json.load(open(p));'
        f"d[1]['pm2_env']['restart_time']+=1;json.dump(d,open(p,'w'))\" {tmp_path}/jlist.json"
        if loop
        else ":"
    )
    return _exe(
        tmp_path / "bin" / "docker",
        f'printf "%s\\n" "$*" >> "{tmp_path}/docker.log"\n'
        'case "$1" in\n'
        f'  inspect) [[ "${{@: -1}}" == "{POSTIZ}" ]] && echo "true healthy" ;;\n'
        f"  restart) exit {restart_rc} ;;\n"
        f'  exec) cat "{tmp_path}/jlist.json"; {bump} ;;\n'
        "esac\n",
    )


def _restart(tmp_path: Path, docker: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, OPSD_DOCKER=str(docker), OPSD_JQ="jq", OPSD_SLEEP="true")
    return subprocess.run(
        ["bash", str(RESTART), *args], env=env, capture_output=True, text=True, timeout=60
    )


def test_restart_verifies_health_and_stable_pm2(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path)
    result = _restart(tmp_path, docker, POSTIZ)
    assert result.returncode == 0, result.stdout + result.stderr
    rep = _report(result.stdout)
    assert rep["ok"] is True and rep["stage"] == "verified"
    assert rep["health_ok"] is True and rep["pm2_stable"] is True
    assert rep["pm2_120s"] == [
        {"name": "backend", "restarts": 0},
        {"name": "orchestrator", "restarts": 0},
    ]
    calls = (tmp_path / "docker.log").read_text().splitlines()
    assert f"restart --time 30 -- {POSTIZ}" in calls
    # Only inspect, exec of the fixed pm2 probe, and one restart.
    assert {c.split()[0] for c in calls} == {"inspect", "exec", "restart"}
    assert sum(c.startswith("restart") for c in calls) == 1
    for c in calls:
        if c.startswith("exec"):
            assert c == f"exec -- {POSTIZ} sh -c command -v pm2 >/dev/null 2>&1 && exec pm2 jlist"
    assert SECRET not in result.stdout + result.stderr


def test_restart_fails_verify_when_pm2_keeps_restarting(tmp_path: Path) -> None:
    result = _restart(tmp_path, _fake_docker(tmp_path, loop=True), POSTIZ)
    assert result.returncode == 1
    rep = _report(result.stdout)
    assert rep["stage"] == "verify_failed" and rep["pm2_stable"] is False


def test_restart_reports_a_failed_docker_restart(tmp_path: Path) -> None:
    result = _restart(tmp_path, _fake_docker(tmp_path, restart_rc=1), POSTIZ)
    assert result.returncode == 3
    assert _report(result.stdout)["stage"] == "restart_failed"


@pytest.mark.parametrize("args", [[], ["task-api"], [POSTIZ, "extra"], ["postiz;rm -rf /"]])
def test_restart_refuses_anything_off_the_allowlist(tmp_path: Path, args: list[str]) -> None:
    docker = _fake_docker(tmp_path)
    result = _restart(tmp_path, docker, *args)
    assert result.returncode == 2
    assert _report(result.stdout)["stage"] == "refused"
    assert not (tmp_path / "docker.log").exists()
