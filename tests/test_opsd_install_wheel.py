"""The install-wheel verb: allowlist, runner result fields, and the helper's stages.

The helper runs against a temporary git tree (with a bare ``origin``) and fake
systemd-run / systemctl / python; nothing here touches the host venv or systemd.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from hardshell.opsq import verbs
from hardshell.opsq.verbs import HELPERS, VERBS
from tests import test_opsq as opsq_tests

# The queue fixtures of test_opsq (a spool and fake programs in a temporary tree).
_no_setgid = opsq_tests._no_setgid
env = opsq_tests.env
ops = opsq_tests.ops

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "operations" / "opsd" / "opsd-install-wheel.sh"
BUILD_REQS = ROOT / "operations" / "opsd" / "install-wheel-build-requirements.txt"
LOCK_EXPORT = ROOT / "operations" / "opsd" / "uv-lock-export.py"
EXEC_INSTALLER = ROOT / "operations" / "install-hardshell-executor.sh"
WHEEL_BYTES = b"PK fake hardshell wheel\n"
WHEEL_SHA = hashlib.sha256(WHEEL_BYTES).hexdigest()

needs_jq = pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")
needs_root_free = pytest.mark.skipif(os.geteuid() == 0, reason="helper tests run as non-root")


# ------------------------------------------------------------------ verb table
def test_install_wheel_is_a_no_argument_helper_verb() -> None:
    spec = VERBS["install-wheel"]
    assert spec.kind == "helper"
    assert spec.args == () and spec.fixed == ()
    assert HELPERS["install-wheel"] == "opsd-install-wheel"
    assert spec.resource_guard is True
    assert spec.cooldown_seconds == verbs.INSTALL_WHEEL_COOLDOWN > 0
    assert spec.timeout_seconds == 900
    assert verbs.self_check() == []


@pytest.mark.parametrize(
    "args",
    [["main"], ["/home/shugo/hardshell"], ["--stage"], ["deploy", "0" * 40], [""]],
)
def test_install_wheel_takes_no_arguments_from_the_requester(args: list[str]) -> None:
    body = {
        "verb": "install-wheel",
        "args": args,
        "requested_by": "orca-control",
        "reason": "deploy #157",
        "ref": "PR #157",
    }
    with pytest.raises(verbs.RequestInvalid) as exc:
        verbs.validate_request(body)
    assert exc.value.code == "bad_args_count"


def test_install_wheel_argv_is_only_the_root_owned_helper() -> None:
    request = verbs.build_request(
        "install-wheel", [], requested_by="orca-control", reason="r", ref="ref"
    )
    argv = verbs.build_argv(request, verbs.CommandPaths(helper_dir="/usr/local/libexec/hardshell"))
    assert argv == ["/usr/local/libexec/hardshell/opsd-install-wheel"]
    assert verbs.cooldown_key(request) == "install-wheel"


def test_self_check_refuses_arguments_on_install_wheel(monkeypatch) -> None:
    spec = VERBS["install-wheel"]
    widened = verbs.VerbSpec(
        spec.name, spec.summary, spec.kind, spec.fixed, (verbs.ArgSpec("tree", ("main",)),)
    )
    monkeypatch.setitem(VERBS, "install-wheel", widened)
    assert any("install-wheel: must take no arguments" in p for p in verbs.self_check())


def test_installer_ships_the_helper_and_the_unit_can_reach_systemd() -> None:
    install = (ROOT / "operations" / "install-hardshell-opsd.sh").read_text()
    assert '"$SCRIPT_DIR/opsd/opsd-install-wheel.sh"' in install
    assert "$HELPER_DIR/opsd-install-wheel" in install
    assert os.access(HELPER, os.X_OK)


def test_build_requirements_pin_every_backend_wheel_by_hash() -> None:
    lines = [
        ln for ln in BUILD_REQS.read_text().splitlines() if ln.strip() and not ln.startswith("#")
    ]
    names = {ln.split("==")[0] for ln in lines}
    assert "hatchling" in names
    for line in lines:
        assert "==" in line and " --hash=sha256:" in line, line
        assert len(line.split("--hash=sha256:")[1].strip()) == 64


# ------------------------------------------------------------------ runner result
@needs_root_free
def test_runner_result_carries_commit_and_sha256_from_the_helper(ops) -> None:
    root = ops.root
    commit = "a" * 40
    report = {
        "verb": "install-wheel",
        "ok": True,
        "stage": "installed",
        "git_commit": commit,
        "wheel": "hardshell-0.1.0-py3-none-any.whl",
        "wheel_sha256": WHEEL_SHA,
        "events_tick": "ok",
        "opsd_restart": "scheduled",
    }
    ops.exec.output = "x" * 5000 + "\nREPORT " + json.dumps(report) + "\n"
    request_id = ops.request("install-wheel", (), reason="deploy #157", ref="PR #157")
    ops.daemon().run_once()
    assert ops.exec.calls == [([str(root / "bin" / "opsd-install-wheel")], 900.0)]
    result = ops.result(request_id)
    assert result["outcome"] == "ok" and result["verb"] == "install-wheel"
    assert result["args"] == []
    line = [ln for ln in result["output_tail"].splitlines() if ln.startswith("REPORT ")][-1]
    assert json.loads(line[len("REPORT ") :]) == report  # never redacted or cut


# ------------------------------------------------------------------ helper script
def _exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(0o755)
    return path


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class Host:
    """A production tree with an origin, fake tools, and a log of what they were asked."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.origin = tmp / "origin.git"
        self.tree = tmp / "tree"
        self.state = tmp / "state"
        self.venv = tmp / "venv"
        self.flags = tmp / "flags"
        self.flags.mkdir()
        _git(tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        _git(tmp, "init", "-q", "-b", "main", str(self.tree))
        installer = self.tree / "operations" / "install-hardshell-executor.sh"
        _exe(
            installer,
            f'echo "installer $*" >>"{self.log}"\n'
            f'if [[ " $* " == *" --dry-run "* && -e "{self.flags}/fail-dry" ]]; then exit 1; fi\n'
            f'if [[ " $* " != *" --dry-run "* && -e "{self.flags}/fail-real" ]]; then exit 1; fi\n'
            "exit 0\n",
        )
        reqs = self.tree / "operations" / "opsd" / "install-wheel-build-requirements.txt"
        reqs.parent.mkdir(parents=True, exist_ok=True)
        reqs.write_text(BUILD_REQS.read_text())
        shutil.copy(LOCK_EXPORT, self.tree / "operations" / "opsd" / LOCK_EXPORT.name)
        shutil.copy(ROOT / "uv.lock", self.tree / "uv.lock")
        (self.tree / "pyproject.toml").write_text("[project]\nname = 'hardshell'\n")
        _git(self.tree, "add", "-A")
        _git(self.tree, "commit", "-qm", "init")
        _git(self.tree, "remote", "add", "origin", str(self.origin))
        _git(self.tree, "push", "-q", "origin", "main")
        _git(self.tree, "fetch", "-q", "origin")
        # Fake python: pip download/wheel and the smoke import.
        self.python = _exe(
            self.venv / "bin" / "python",
            f'echo "python $*" >>"{self.log}"\n'
            f'if [[ "$2" == *uv-lock-export.py ]]; then exec "{sys.executable}" "$@"; fi\n'
            'if [[ "$*" == *"pip download"* ]]; then\n'
            '  while [[ $# -gt 0 ]]; do [[ "$1" == --dest ]] && out="$2"; shift; done\n'
            '  mkdir -p "$out"; echo dep >"$out/typer-0.29.5-py3-none-any.whl"; exit 0\n'
            "fi\n"
            'if [[ "$*" == *"pip wheel"* ]]; then\n'
            '  while [[ $# -gt 0 ]]; do [[ "$1" == --wheel-dir ]] && out="$2"; shift; done\n'
            '  mkdir -p "$out"\n'
            '  whl="$out/hardshell-0.1.0-py3-none-any.whl"\n'
            f'  printf "%s" "{WHEEL_BYTES.decode().strip()}" >"$whl"\n'
            '  printf "\\n" >>"$whl"\n'
            f'  [[ -e "{self.flags}/two-wheels" ]] && cp "$whl" "${{whl/0.1.0/0.2.0}}"\n'
            "  exit 0\n"
            "fi\n"
            f'[[ -e "{self.flags}/fail-smoke" ]] && exit 1\n'
            "exit 0\n",
        )
        _exe(self.venv / "bin" / "hardshell", "exit 0\n")
        # Fake systemd-run: records its argv; --no-block only records, otherwise runs the command.
        self.systemd_run = _exe(
            tmp / "bin" / "systemd-run",
            f'echo "systemd-run $*" >>"{self.log}"\n'
            'for a in "$@"; do [[ "$a" == --no-block ]] && exit 0; done\n'
            'while [[ $# -gt 0 && "$1" != -- ]]; do shift; done\n'
            'shift\nexec "$@"\n',
        )
        # Fake systemctl: is-enabled from flag files, is-active counts down a busy file.
        self.systemctl = _exe(
            tmp / "bin" / "systemctl",
            f'echo "systemctl $*" >>"{self.log}"\n'
            'case "$1" in\n'
            '  is-enabled) unit="${@: -1}"; [[ -e "' + str(self.flags) + '/enabled-$unit" ]] ;;\n'
            "  is-active)\n"
            '    busy="' + str(self.flags) + '/busy-$2"\n'
            '    if [[ -s "$busy" ]]; then n=$(cat "$busy"); echo $((n - 1)) >"$busy";\n'
            '      [[ "$n" -gt 0 ]] && { echo active; exit 0; }; fi\n'
            "    echo inactive; exit 3 ;;\n"
            "  start) exit 0 ;;\n"
            "esac\n",
        )

    def env(self) -> dict[str, str]:
        return {
            "PATH": os.environ["PATH"],
            "HOME": str(self.tmp),
            "OPSD_TREE": str(self.tree),
            "OPSD_IW_STATE": str(self.state),
            "OPSD_IW_SELF": str(HELPER),
            "OPSD_IW_VENV": str(self.venv),
            "OPSD_IW_PYTHON": str(self.python),
            "OPSD_SYSTEMD_RUN": str(self.systemd_run),
            "OPSD_SYSTEMCTL": str(self.systemctl),
            "OPSD_SLEEP": "true",
            "OPSD_IW_WAIT_SECONDS": "30",
        }

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(HELPER), *args], env=self.env(), capture_output=True, text=True, timeout=60
        )

    def calls(self, prefix: str) -> list[str]:
        return [ln for ln in self.log.read_text().splitlines() if ln.startswith(prefix)]

    def head(self) -> str:
        return _git(self.tree, "rev-parse", "HEAD")


def _report(stdout: str) -> dict[str, object]:
    lines = [ln for ln in stdout.splitlines() if ln.startswith("REPORT ")]
    assert len(lines) == 1, stdout
    return json.loads(lines[0][len("REPORT ") :])


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


@needs_jq
@needs_root_free
def test_clean_tree_is_built_dry_run_first_then_installed(host: Host) -> None:
    (host.flags / "enabled-hardshell-events.timer").touch()
    res = host.run()
    assert res.returncode == 0, res.stdout + res.stderr
    report = _report(res.stdout)
    head = host.head()
    assert report["ok"] is True and report["stage"] == "installed"
    assert report["git_commit"] == head
    assert report["wheel"] == "hardshell-0.1.0-py3-none-any.whl"
    assert report["wheel_sha256"] == WHEEL_SHA
    assert report["events_tick"] == "ok"
    assert report["opsd_restart"] == "scheduled"
    assert report["installed_at"]
    installs = host.calls("installer ")
    assert len(installs) == 2
    assert "--dry-run" in installs[0].split() and "--dry-run" not in installs[1].split()
    for line in installs:
        assert f"--wheel-sha256 {WHEEL_SHA}" in line and f"--source-commit {head}" in line
        assert "--deps-requirements " in line and "--deps-dir " in line
    assert report["deps_pinned"] >= 10 and len(report["deps_sha256"]) == 64
    # The deploy unit has no IP network and a bound below the verb timeout; the opsd start
    # is a separate, non-blocking unit.
    runs = host.calls("systemd-run ")
    assert "IPAddressDeny=any" in runs[0] and "RuntimeMaxSec=840" in runs[0]
    assert runs[0].endswith("--stage deploy")
    assert "NoNewPrivileges" not in runs[0]  # setpriv to the tree owner needs CAP_SETUID
    assert "--no-block" in runs[1] and runs[1].endswith("--stage restart-opsd")
    assert "systemctl start hardshell-events.service" in host.calls("systemctl ")
    # Receipt and the kept wheel; the work dir is gone.
    assert json.loads((host.state / "last.json").read_text())["wheel_sha256"] == WHEEL_SHA
    kept = [p.relative_to(host.state / "wheels") for p in (host.state / "wheels").rglob("*.whl")]
    # The original file name is kept: pip refuses a renamed wheel on rollback.
    assert kept == [Path(WHEEL_SHA) / "hardshell-0.1.0-py3-none-any.whl"]
    assert not list(host.state.glob("work.*"))


@needs_jq
@needs_root_free
def test_build_uses_only_hash_pinned_backend_and_no_index(host: Host) -> None:
    host.run()
    backend, deps, wheel = host.calls("python -I -m pip")
    for download in (backend, deps):
        assert "pip download" in download
        assert "--require-hashes" in download and "--only-binary=:all:" in download
        assert "--no-deps" in download
    assert "install-wheel-build-requirements.txt" in backend
    assert deps.endswith("/requirements.txt")
    assert "pip wheel" in wheel and "--no-index" in wheel and "--no-deps" in wheel


@needs_jq
@needs_root_free
@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("dirty", "tree_dirty"),
        ("staged", "tree_dirty"),
        ("branch", "not_on_main"),
        ("detached", "not_on_main"),
        ("unpushed", "head_not_on_origin_main"),
    ],
)
def test_refuses_a_tree_that_is_not_clean_main(host: Host, change: str, reason: str) -> None:
    installer = host.tree / "operations" / "install-hardshell-executor.sh"
    if change == "dirty":
        installer.write_text(installer.read_text() + "# local edit\n")
    elif change == "staged":
        (host.tree / "new.py").write_text("x = 1\n")
        _git(host.tree, "add", "new.py")
    elif change == "branch":
        _git(host.tree, "checkout", "-qb", "feature")
    elif change == "detached":
        _git(host.tree, "checkout", "-q", "--detach")
    elif change == "unpushed":
        (host.tree / "new.py").write_text("x = 1\n")
        _git(host.tree, "add", "new.py")
        _git(host.tree, "commit", "-qm", "local only")
    res = host.run()
    assert res.returncode == 2, res.stdout
    report = _report(res.stdout)
    assert report["ok"] is False and report["stage"] == "refused"
    assert report["reason"] == reason
    assert report["opsd_restart"] == "not_scheduled"
    assert host.calls("installer ") == []
    assert len(host.calls("systemd-run ")) == 1  # the deploy unit refused; no restart unit


@needs_jq
@needs_root_free
def test_untracked_files_neither_block_nor_enter_the_wheel(host: Host) -> None:
    (host.tree / "scratch.py").write_text("print('not reviewed')\n")
    res = host.run()
    assert res.returncode == 0, res.stdout
    wheel_call = host.calls("python -I -m pip wheel")[0]
    src = wheel_call.split()[-1]
    assert src.endswith("/src") and str(host.tree) not in wheel_call


@needs_jq
@needs_root_free
def test_dry_run_failure_aborts_before_the_real_install(host: Host) -> None:
    (host.flags / "fail-dry").touch()
    res = host.run()
    assert res.returncode == 1
    report = _report(res.stdout)
    assert report["ok"] is False and report["stage"] == "dry_run_failed"
    assert report["git_commit"] == host.head() and report["wheel_sha256"] == WHEEL_SHA
    assert report["opsd_restart"] == "not_scheduled"
    assert len(host.calls("installer ")) == 1
    assert len(host.calls("systemd-run ")) == 1  # no restart unit
    assert not (host.state / "last.json").exists()


@needs_jq
@needs_root_free
@pytest.mark.parametrize(
    ("flag", "stage"), [("fail-real", "install_failed"), ("fail-smoke", "smoke_failed")]
)
def test_install_or_smoke_failure_is_reported_and_nothing_restarts(
    host: Host, flag: str, stage: str
) -> None:
    (host.flags / flag).touch()
    (host.flags / "enabled-hardshell-events.timer").touch()
    res = host.run()
    assert res.returncode == 1
    assert _report(res.stdout)["stage"] == stage
    assert "systemctl start hardshell-events.service" not in host.calls("systemctl ")
    assert len(host.calls("systemd-run ")) == 1


@needs_jq
@needs_root_free
def test_more_than_one_wheel_is_refused(host: Host) -> None:
    (host.flags / "two-wheels").touch()
    res = host.run()
    report = _report(res.stdout)
    assert res.returncode == 1 and report["stage"] == "build_failed"
    assert report["wheels_found"] == 2
    assert host.calls("installer ") == []


@needs_jq
@needs_root_free
def test_events_tick_only_when_its_timer_is_enabled(host: Host) -> None:
    res = host.run()
    assert _report(res.stdout)["events_tick"] == "skipped_timer_disabled"
    assert "systemctl start hardshell-events.service" not in host.calls("systemctl ")


@needs_jq
@needs_root_free
def test_events_tick_waits_for_a_running_tick(host: Host) -> None:
    (host.flags / "enabled-hardshell-events.timer").touch()
    (host.flags / "busy-hardshell-events.service").write_text("2")
    res = host.run()
    assert _report(res.stdout)["events_tick"] == "ok"
    checks = host.calls("systemctl is-active hardshell-events.service")
    assert len(checks) == 3


def test_request_stage_runs_nothing_as_the_tree_owner() -> None:
    # Inside opsd (NoNewPrivileges + RestrictSUIDSGID) setpriv fails with EPERM: every git
    # command runs in the deploy unit, outside that sandbox.
    text = HELPER.read_text()
    request = text[
        text.index("stage_request() {") : text.index("# ---", text.index("stage_request() {"))
    ]
    code = "\n".join(ln for ln in request.splitlines() if not ln.lstrip().startswith("#"))
    assert "check_tree" not in code and "as_owner" not in code and "git " not in code


@needs_jq
@needs_root_free
@pytest.mark.parametrize(
    "args",
    [["main"], ["--wheel", "/tmp/x.whl"], ["--stage"], ["--stage", "deploy", "a" * 40]],
)
def test_unknown_arguments_are_refused(host: Host, args: list[str]) -> None:
    res = host.run(*args)
    assert res.returncode in (2, 64)
    assert host.calls("installer ") == [] and host.calls("systemd-run ") == []


@needs_jq
@needs_root_free
def test_restart_opsd_waits_for_the_requesting_run_then_starts_once(host: Host) -> None:
    host.state.mkdir()
    (host.flags / "enabled-hardshell-opsd.path").touch()
    (host.flags / "busy-hardshell-opsd.service").write_text("3")
    res = host.run("--stage", "restart-opsd")
    assert res.returncode == 0, res.stdout
    calls = host.calls("systemctl ")
    assert calls.count("systemctl is-active hardshell-opsd.service") == 4
    assert calls[-1] == "systemctl start --no-block hardshell-opsd.service"
    receipt = json.loads((host.state / "last-opsd-restart.json").read_text())
    assert receipt["opsd_restart"] == "started"


@needs_jq
@needs_root_free
def test_restart_opsd_does_nothing_while_the_queue_is_disabled(host: Host) -> None:
    res = host.run("--stage", "restart-opsd")
    assert res.returncode == 0
    assert not [c for c in host.calls("systemctl ") if c.startswith("systemctl start")]


@needs_jq
@needs_root_free
def test_restart_opsd_gives_up_on_a_run_that_does_not_end(host: Host) -> None:
    (host.flags / "enabled-hardshell-opsd.timer").touch()
    (host.flags / "busy-hardshell-opsd.service").write_text("99")
    res = host.run("--stage", "restart-opsd")
    assert res.returncode == 1 and "busy" in res.stdout
    assert not [c for c in host.calls("systemctl ") if c.startswith("systemctl start")]


def test_helper_never_trusts_the_tree_for_root_commands() -> None:
    text = HELPER.read_text()
    # The installer runs from the root-owned export of the commit, never from the tree.
    assert '"$WORK/src/$INSTALLER" --dry-run' in text
    assert '"$TREE/$INSTALLER"' not in text
    assert 'git -C "$TREE" archive --format=tar' in text
    assert "--no-same-owner" in text
    # The build stage refuses root.
    assert 'if is_root; then say "build: refusing to run as root"' in text


# ------------------------------------------------------------------ uv.lock export
def _export(lock: dict) -> list[str]:
    spec = importlib.util.spec_from_file_location("uv_lock_export", LOCK_EXPORT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.export(lock)


def test_lock_export_pins_runtime_deps_with_wheel_hashes_only() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    lines = _export(lock)
    names = {ln.split("==")[0] for ln in lines}
    assert {"typer", "pyyaml", "pydantic", "httpx", "rich"} <= names
    assert not names & {"pytest", "pytest-asyncio", "ruff", "hardshell"}  # dev + project
    assert "colorama" not in names  # marker sys_platform == 'win32'
    by_name = {p["name"]: p for p in lock["package"]}
    for line in lines:
        name, rest = line.split("==", 1)
        version, *hashes = rest.split(" ")
        assert version == by_name[name]["version"]
        wheel_hashes = {w["hash"] for w in by_name[name]["wheels"]}
        assert {h.removeprefix("--hash=") for h in hashes} == wheel_hashes
        assert by_name[name]["sdist"]["hash"] not in line


def _mini_lock(**dep_changes) -> dict:
    dep = {"name": "typer", **dep_changes}
    return {
        "package": [
            {"name": "hardshell", "version": "0.1.0", "source": {"editable": "."},
             "dependencies": [dep]},
            {"name": "typer", "version": "1.0", "source": {"registry": "https://pypi.org/simple"},
             "wheels": [{"hash": "sha256:" + "1" * 64}]},
        ]
    }  # fmt: skip


@pytest.mark.parametrize(
    ("lock", "message"),
    [
        (_mini_lock(name="missing"), "missing: 0 locked candidates"),
        (_mini_lock(version="2.0"), "typer: 0 locked candidates"),
        (_mini_lock(extra=["nope"]), "no extra nope"),
    ],
)
def test_lock_export_never_guesses(lock: dict, message: str) -> None:
    with pytest.raises(Exception, match=message):
        _export(lock)


def test_lock_export_refuses_non_registry_and_wheel_less_packages() -> None:
    lock = _mini_lock()
    lock["package"][1]["source"] = {"git": "https://example.invalid/typer"}
    with pytest.raises(Exception, match="not from a registry"):
        _export(lock)
    lock = _mini_lock()
    lock["package"][1]["wheels"] = []
    with pytest.raises(Exception, match="no wheel"):
        _export(lock)


@pytest.mark.parametrize(
    "line",
    [
        "typer>=0.29.4 --hash=sha256:" + "1" * 64,
        "typer==0.29.5",
        "typer==0.29.5 --hash=sha256:short",
        "-e git+https://example.invalid/typer",
        "--index-url https://example.invalid/simple",
    ],
)
def test_executor_installer_refuses_unpinned_dependency_lines(tmp_path: Path, line: str) -> None:
    req = tmp_path / "req.txt"
    req.write_text("# header\n" + line + "\n")
    wheel = tmp_path / "hardshell-0.1.0-py3-none-any.whl"
    wheel.write_bytes(WHEEL_BYTES)
    res = subprocess.run(
        [str(EXEC_INSTALLER), "--dry-run", "--wheel", str(wheel), "--wheel-sha256", WHEEL_SHA,
         "--deps-requirements", str(req), "--deps-dir", str(tmp_path)],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert res.returncode == 64, res.stdout + res.stderr
    assert "name==version --hash=sha256" in res.stderr


def test_executor_installer_dry_run_installs_pinned_deps_before_the_wheel(tmp_path: Path) -> None:
    req = tmp_path / "req.txt"
    req.write_text("typer==0.29.5 --hash=sha256:" + "1" * 64 + "\n")
    wheel = tmp_path / "hardshell-0.1.0-py3-none-any.whl"
    wheel.write_bytes(WHEEL_BYTES)
    res = subprocess.run(
        [str(EXEC_INSTALLER), "--dry-run", "--wheel", str(wheel), "--wheel-sha256", WHEEL_SHA,
         "--source-commit", "a" * 40, "--deps-requirements", str(req), "--deps-dir", str(tmp_path)],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert res.returncode == 0, res.stdout + res.stderr
    out = res.stdout
    (deps_line,) = [ln for ln in out.splitlines() if "--require-hashes" in ln]
    assert "--no-index" in deps_line and "--only-binary=:all:" in deps_line
    assert out.index("--force-reinstall") > out.index(deps_line)
    assert "installed-wheel.json" in out
    assert "commit " + "a" * 40 in out


def test_executor_installer_refuses_a_bad_source_commit(tmp_path: Path) -> None:
    res = subprocess.run(
        [str(EXEC_INSTALLER), "--dry-run", "--source-commit", "HEAD"],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert res.returncode == 64


@needs_jq
@needs_root_free
def test_only_the_newest_three_wheels_are_kept(host: Host) -> None:
    wheels = host.state / "wheels"
    for i in range(4):
        old = wheels / (f"{i}" * 64)
        old.mkdir(parents=True)
        (old / "hardshell-0.1.0-py3-none-any.whl").write_bytes(b"old")
        os.utime(old, (1_000_000 + i, 1_000_000 + i))
    (wheels / "notes").mkdir()  # not a sha256 directory: never touched
    assert host.run().returncode == 0
    kept = sorted(p.name for p in wheels.iterdir())
    assert kept == sorted([WHEEL_SHA, "2" * 64, "3" * 64, "notes"])
