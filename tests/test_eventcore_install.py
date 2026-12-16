"""operations/install-hardshell-events.sh: inert by default, one explicit step to enable.

Runs the installer with --dry-run only (no root, nothing changed); the directories it would
write go to tmp_path through the dry-run-only seams EVENTS_INSTALL_UNIT_DIR / _ETC_DIR.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

from hardshell.eventcore import core, jobs

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "operations" / "install-hardshell-events.sh"
SYSTEMD = ROOT / "operations" / "systemd"
DATA = "/var/lib/orca-control/.orca/bots/security-check-vps"


def install(
    tmp_path: Path, *flags: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    extra = env or {}
    env = {
        **extra,
        "PATH": os.environ["PATH"],
        "EVENTS_INSTALL_UNIT_DIR": str(tmp_path / "units"),
        "EVENTS_INSTALL_ETC_DIR": str(tmp_path / "etc"),
    }
    return subprocess.run(
        ["bash", str(INSTALL), "--dry-run", *flags],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _script_jobs() -> list[str]:
    match = re.search(r"^JOBS=\(([^)]*)\)$", INSTALL.read_text(encoding="utf-8"), re.M)
    assert match
    return match.group(1).split()


def test_installer_is_executable_and_knows_every_job() -> None:
    assert INSTALL.stat().st_mode & stat.S_IXUSR
    assert sorted(_script_jobs()) == sorted(jobs.JOBS)
    for task in jobs.JOBS:
        assert (SYSTEMD / f"hardshell-job-{task}.timer").is_file()


def test_default_install_is_inert(tmp_path: Path) -> None:
    out = install(tmp_path)
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert "NOT enabled" in text
    for name in ("hardshell-events.service", "hardshell-events.timer", "hardshell-job@.service"):
        assert f"/units/{name}" in text
    assert "enable" not in " ".join(ln for ln in text.splitlines() if "systemctl" in ln)
    assert "jobs.env" not in text.split("==> 2.")[1]
    # The credentials are created empty (never written with a value) when absent.
    for cred in ("notify-url", "notify-key", "notify-deny-terms"):
        target = tmp_path / "etc" / cred
        assert f"install -m 0600 -o root -g root /dev/null {target}" in text
        assert f"write {target}" not in text
    assert not re.search(r"^\s+[A-Z_]+=\S", text, re.M)
    assert "nothing changed" in text


def test_enable_needs_a_plain_data_dir(tmp_path: Path) -> None:
    assert install(tmp_path, "--enable").returncode == 64
    for bad in ("relative/dir", "/var/lib/x/../y", "/home/shugo/hardshell", "/etc", "/a b", "/x;y"):
        out = install(tmp_path, "--enable", "--data-dir", bad)
        assert out.returncode == 64, bad
    assert install(tmp_path, "--data-dir", DATA).returncode == 64
    assert install(tmp_path, "--enable", "--disable", "--data-dir", DATA).returncode == 64
    assert install(tmp_path, "--verify", "--disable").returncode == 64
    assert install(tmp_path, "--bogus").returncode == 64


def test_enable_writes_settings_then_turns_the_timers_on(tmp_path: Path) -> None:
    units = tmp_path / "units"
    units.mkdir()
    (units / "hardshell-autoremediate.timer").write_text("[Timer]\n")
    out = install(tmp_path, "--enable", "--data-dir", DATA)
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert f"HARDSHELL_JOBS_DATA={DATA}" in text
    assert f"ReadWritePaths={DATA}" in text
    assert "jobs.env (mode 0640)" in text
    lines = [ln for ln in text.splitlines() if "systemctl" in ln and "--now" in ln]
    # The legacy trigger stops before anything new starts.
    assert lines[0].endswith("disable --now hardshell-autoremediate.timer")
    enabled = [ln.rsplit(" ", 1)[1] for ln in lines[1:]]
    assert all("enable --now" in ln for ln in lines[1:])
    assert enabled == ["hardshell-events.timer"] + [
        f"hardshell-job-{t}.timer" for t in _script_jobs()
    ]


def test_enable_records_the_legacy_timer_state_once(tmp_path: Path) -> None:
    units = tmp_path / "units"
    units.mkdir()
    (units / "hardshell-autoremediate.timer").write_text("[Timer]\n")
    out = install(
        tmp_path, "--enable", "--data-dir", DATA, env={"EVENTS_INSTALL_LEGACY_STATE": "enabled"}
    )
    state = tmp_path / "etc" / "legacy-autoremediate.state"
    assert f"write {state} (mode 0600):\n    enabled" in out.stdout
    # Already recorded (a second --enable): the record is kept, not overwritten.
    (tmp_path / "etc").mkdir()
    state.write_text("enabled\n")
    out = install(
        tmp_path, "--enable", "--data-dir", DATA, env={"EVENTS_INSTALL_LEGACY_STATE": "disabled"}
    )
    assert f"write {state}" not in out.stdout and "already recorded: enabled" in out.stdout


def test_disable_leaves_the_legacy_timer_off_if_it_was_off(tmp_path: Path) -> None:
    units = tmp_path / "units"
    units.mkdir()
    (units / "hardshell-autoremediate.timer").write_text("[Timer]\n")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "legacy-autoremediate.state").write_text("disabled\n")
    out = install(tmp_path, "--disable")
    assert out.returncode == 0, out.stderr
    assert "enable --now hardshell-autoremediate.timer" not in out.stdout
    assert "left off" in out.stdout


def test_disable_rolls_back_and_clears_the_heartbeats(tmp_path: Path) -> None:
    units = tmp_path / "units"
    units.mkdir()
    (units / "hardshell-autoremediate.timer").write_text("[Timer]\n")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "legacy-autoremediate.state").write_text("enabled\n")
    out = install(tmp_path, "--disable")
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert "disable --now hardshell-events.timer" in text
    # Running services stop before the legacy trigger returns and the heartbeats go.
    stop = text.index("systemctl stop hardshell-events.service hardshell-job@")
    assert stop < text.index("enable --now hardshell-autoremediate.timer")
    assert stop < text.index("-X DELETE")
    assert "enable --now hardshell-autoremediate.timer" in text
    assert f"rm -f {tmp_path / 'etc' / 'jobs.env'}" in text
    assert not re.search(r"rm .*notify-", text)  # the owner's credentials stay
    assert f"rm -f {tmp_path / 'etc' / 'legacy-autoremediate.state'}" in text
    for task in ["event-core", *_script_jobs()]:
        assert f"http://127.0.0.1:9091/metrics/job/hardshell_jobs/task/{task}" in text
    # Install steps do not run on a rollback.
    assert "unit files" not in text


def test_verify_fails_on_a_readable_or_missing_credential(tmp_path: Path) -> None:
    etc = tmp_path / "etc"
    etc.mkdir(mode=0o700)
    (etc / "notify-url").write_text("x\n")
    (etc / "notify-url").chmod(0o644)
    out = install(tmp_path, "--verify")
    assert out.returncode == 6
    assert "FAIL  notice credentials present, root:root 0600" in out.stdout
    assert f"missing or not root:root 0600: {etc / 'notify-key'}" in out.stdout
    assert "FAIL  unit files equal to this checkout" in out.stdout


def test_installer_and_units_hold_no_endpoint_or_key() -> None:
    texts = [INSTALL.read_text(encoding="utf-8")]
    texts += [p.read_text(encoding="utf-8") for p in SYSTEMD.glob("hardshell-*") if p.is_file()]
    for text in texts:
        assert not re.search(r"^\s*#?\s*HARDSHELL_EVENTS_WEBHOOK_(URL|SECRET)=\S", text, re.M)
        assert "hooks.slack" not in text and "discord.com/api/webhooks" not in text
        for url in re.findall(r"https?://[^\s\"')]+", text):
            assert url.startswith(("http://127.0.0.1", "https://github.com/0xshugo/")), url


def test_installer_never_touches_the_stop_switch_or_the_production_tree() -> None:
    text = INSTALL.read_text(encoding="utf-8")
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "hardshell-ops.STOP" in code
    assert not re.search(r"(rm|mv|touch|>)\s+\S*STOP", code)
    assert 'rm -f "$STOP_FILE"' not in code
    assert "/home/shugo/hardshell" not in code
    assert "docker" not in code


def test_event_core_units_match_the_core() -> None:
    service = (SYSTEMD / "hardshell-events.service").read_text(encoding="utf-8")
    timer = (SYSTEMD / "hardshell-events.timer").read_text(encoding="utf-8")
    for line in (
        "User=orca-control",
        "SupplementaryGroups=hardshell-ops-req",
        "ExecStart=/opt/hardshell-executor/venv/bin/hardshell events tick",
        "LoadCredential=notify-url:/etc/hardshell-events/notify-url",
        "LoadCredential=notify-key:/etc/hardshell-events/notify-key",
        "LoadCredential=notify-deny-terms:/etc/hardshell-events/notify-deny-terms",
        "InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock",
        "SuccessExitStatus=4",
        "StateDirectory=hardshell-events",
        "ReadWritePaths=/var/spool/hardshell-ops/requests",
        "ReadWritePaths=-/var/lib/hardshell-jobs",
        "ProtectSystem=strict",
        "NoNewPrivileges=true",
        "CapabilityBoundingSet=",
    ):
        assert line in service.splitlines(), line
    # Pull model: no socket unit, nothing listens.
    assert not list(SYSTEMD.glob("hardshell-events.socket"))
    assert "ListenStream" not in service
    # The notice settings never come from the environment.
    for unit in ("hardshell-events.service", "hardshell-job@.service"):
        text = (SYSTEMD / unit).read_text(encoding="utf-8")
        assert "notify.env" not in text and "HARDSHELL_EVENTS_" not in text
    assert "OnUnitActiveSec=1min" in timer.splitlines()
    assert core.TICK_INTERVAL == 60


def _stub_venv(tmp_path: Path, events_help: str, jobs_help: str, lines: int = 20000) -> Path:
    """A venv whose `hardshell` prints the matching word first, then `lines` of filler.

    Over a pipe, `grep -q` quits at the first match; with this much text behind it the
    writer is still writing and dies of SIGPIPE (141), which `set -o pipefail` reports.
    """
    pad = "x" * 60
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    stub = venv / "bin" / "hardshell"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        'case "$1" in\n'
        f'  events) printf "%s\\n" "{events_help}" ;;\n'
        f'  jobs) printf "%s\\n" "{jobs_help}" ;;\n'
        "  *) exit 2 ;;\n"
        "esac\n"
        f"for ((i = 0; i < {lines}; i++)); do printf 'filler help line %s {pad}\\n' \"$i\"; done\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return venv


def test_venv_check_survives_a_long_help_text(tmp_path: Path) -> None:
    # Regression: `hardshell events --help | grep -q tick` under pipefail failed with
    # SIGPIPE whenever the help was longer than the pipe buffer, so a good venv read as bad.
    venv = _stub_venv(tmp_path, "tick  run one event-core tick", "run  run one job")
    env = {"EVENTS_INSTALL_VENV": str(venv)}
    out = install(tmp_path, env=env)
    assert out.returncode == 0, out.stderr
    assert "has no 'hardshell events'" not in out.stdout
    verify = install(tmp_path, "--verify", env=env)
    assert "  ok    venv has the events and jobs commands" in verify.stdout


def test_venv_check_still_fails_without_the_commands(tmp_path: Path) -> None:
    venv = _stub_venv(tmp_path, "usage: hardshell events", "usage: hardshell jobs", lines=50)
    env = {"EVENTS_INSTALL_VENV": str(venv)}
    out = install(tmp_path, env=env)
    assert f"warn: {venv} has no 'hardshell events' / 'hardshell jobs'" in out.stdout
    verify = install(tmp_path, "--verify", env=env)
    assert "  FAIL  venv has the events and jobs commands" in verify.stdout


def test_venv_seam_is_ignored_outside_dry_run(tmp_path: Path) -> None:
    text = INSTALL.read_text(encoding="utf-8")
    seam = text.index("EVENTS_INSTALL_VENV")
    assert text.rindex('if [[ " $* " == *" --dry-run "* ]]', 0, seam) > text.index("# Test seam")


def test_no_installer_pipes_into_grep_q_under_pipefail() -> None:
    # `cmd | grep -q` plus pipefail is a SIGPIPE race; capture the output, then match it.
    pattern = re.compile(r"\|\s*grep\s+-[A-Za-z]*q")
    for script in (ROOT / "operations").rglob("*.sh"):
        text = script.read_text(encoding="utf-8")
        if "pipefail" not in text:
            continue
        code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
        assert not [ln for ln in code if pattern.search(ln)], script
