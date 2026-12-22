"""Ops request queue: allowlist, argument validation, owner checks, symlink
quarantine, Stop Switch, rate limit, result writing, audit log and metrics.

No real command ever runs: the runner gets a fake executor, and the one test of the
subprocess wrapper replaces ``subprocess.Popen``.
"""

from __future__ import annotations

import fcntl
import itertools
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hardshell.cli import app
from hardshell.executor.daemon import AuditUnavailable, verify_audit_chain
from hardshell.executor.hardening import Identity
from hardshell.opsq import client, hardening, runner, verbs
from hardshell.opsq.hardening import build_receipt, check_stop_paths
from hardshell.opsq.runner import (
    OpsDaemon,
    OpsdConfig,
    OpsdRefused,
    check_spool_layout,
    load_counters,
    load_opsd_config,
    redact_output,
    render_metrics,
)

ROOT = Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "operations" / "systemd"
SERVICE = SYSTEMD / "hardshell-opsd.service"
PATH_UNIT = SYSTEMD / "hardshell-opsd.path"
TIMER = SYSTEMD / "hardshell-opsd.timer"
SYSUSERS = SYSTEMD / "hardshell-opsd.sysusers"
TMPFILES = SYSTEMD / "hardshell-opsd.tmpfiles"
EXAMPLE = SYSTEMD / "hardshell-opsd.example.json"
INSTALL = ROOT / "operations" / "install-hardshell-opsd.sh"

UID = os.getuid()

pytestmark = pytest.mark.skipif(UID == 0, reason="ownership policy tests need a non-root uid")

EXPECTED_VERBS = {
    "sync-hardshell",
    "reload-alerts",
    "apply-compose",
    "apply-monitoring",
    "timer-start",
    "timer-restart",
    "service-start",
    "service-restart",
    "runner-prune",
    "restart-container",
    "install-wheel",
}


# ---------------------------------------------------------------- fixtures
class Clock:
    """Wall clock with an adjustable offset (file ctimes are real, so stay near now)."""

    def __init__(self) -> None:
        self.offset = timedelta(0)

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset


class FakeExec:
    """Stands in for the root command executor. Records every call."""

    def __init__(
        self,
        exit_code: int | None = 0,
        output: str = "done",
        timed_out: bool = False,
        kill_failed: bool = False,
    ):
        self.exit_code = exit_code
        self.output = output
        self.timed_out = timed_out
        self.kill_failed = kill_failed
        self.on_call = None  # hook: lets a test move a fake clock while a command "runs"
        self.calls: list[tuple[list[str], float]] = []

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        if self.on_call is not None:
            self.on_call()
        return runner.ExecResult(
            self.exit_code, self.timed_out, self.output, 0.01, self.kill_failed
        )


class Pushes(list):
    def __call__(self, text: str, url: str) -> bool:
        self.append((text, url))
        return True


@pytest.fixture(autouse=True)
def _no_setgid(monkeypatch):
    # The sandbox this runs in refuses chmod g+s; the real mode is asserted from source below.
    monkeypatch.setattr(hardening, "RESULTS_MODE", 0o750)


@pytest.fixture()
def env():
    root = Path(tempfile.mkdtemp(prefix="ho-"))
    spool = root / "spool"
    spool.mkdir()
    spool.chmod(0o710)
    for name in runner.SUBDIRS:
        (spool / name).mkdir()
    (spool / "requests").chmod(0o1730)
    (spool / "results").chmod(0o750)
    for name in runner.PRIVATE_SUBDIRS:
        (spool / name).chmod(0o700)
    for name, mode in (("state", 0o700), ("log", 0o750), ("etc", 0o755), ("bin", 0o755)):
        (root / name).mkdir()
        (root / name).chmod(mode)
    for name in (
        "hardshell-ops",
        "systemctl",
        "apply-monitoring.sh",
        "opsd-runner-prune",
        "opsd-restart-container",
        "opsd-install-wheel",
    ):
        exe = root / "bin" / name
        exe.write_text("#!/bin/true\n")
        exe.chmod(0o755)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def make_config(root: Path, **overrides) -> OpsdConfig:
    values = {
        "spool_dir": root / "spool",
        "state_dir": root / "state",
        "log_path": root / "log" / "opsd.jsonl",
        "stop_files": (root / "etc" / "hardshell-ops.STOP", root / "etc" / "STOP"),
        "allowed_owner_users": (),
        "allowed_owner_uids": frozenset({UID}),
        "script_owner_users": (),
        "wrapper_path": str(root / "bin" / "hardshell-ops"),
        "systemctl_path": str(root / "bin" / "systemctl"),
        "monitoring_script": str(root / "bin" / "apply-monitoring.sh"),
        "helper_dir": str(root / "bin"),
        "pushgateway_url": "http://127.0.0.1:9091",
    }
    values.update(overrides)
    return OpsdConfig(**values)


class Setup:
    def __init__(self, root: Path, **config) -> None:
        self.root = root
        self.clock = Clock()
        self.exec = FakeExec()
        self.pushes = Pushes()
        self.config = make_config(root, **config)
        self.daemon_kwargs = {
            "owner_uids": frozenset({UID}),
            "script_owner_uids": frozenset({UID}),
            "trusted_uids": frozenset({UID}),
            # /tmp (the test tree's parent) is world-writable; the real default is "/".
            "script_ceiling": root,
            # The real probe reads this host's load; tests choose the answer.
            "resource_probe": lambda: None,
        }

    def daemon(self, **overrides) -> OpsDaemon:
        kwargs = {
            "executor": self.exec,
            "clock": self.clock,
            "push": self.pushes,
            **self.daemon_kwargs,
            **overrides,
        }
        return OpsDaemon(self.config, **kwargs)

    def request(self, verb="timer-restart", args=("hardshell-watch.timer",), **fields) -> str:
        """Write a valid request through the real client; returns its id."""
        request = verbs.build_request(
            verb,
            list(args),
            requested_by=fields.get("requested_by", "orca-control"),
            reason=fields.get("reason", "watch timer is stale"),
            ref=fields.get("ref", "Orca item #1"),
        )
        request_id, _ = client.submit_request(request, self.config.spool_dir)
        return request_id

    def put(self, name: str, content: bytes | dict, mode: int = 0o600) -> Path:
        path = self.config.dir("requests") / name
        if isinstance(content, dict):
            content = json.dumps(content).encode()
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def result(self, request_id: str) -> dict:
        return client.read_result(request_id, self.config.spool_dir)

    def where(self, request_id: str) -> str | None:
        for directory in ("requests", *runner.PRIVATE_SUBDIRS):
            if any(request_id in n for n in os.listdir(self.config.dir(directory))):
                return directory
        return None


@pytest.fixture()
def ops(env):
    return Setup(env)


def good_body(**changes) -> dict:
    body = {
        "verb": "timer-restart",
        "args": ["hardshell-watch.timer"],
        "requested_by": "orca-control",
        "reason": "watch timer is stale",
        "ref": "Orca item #1",
    }
    body.update(changes)
    return body


def new_name() -> str:
    return verbs.new_request_id() + ".json"


# ----------------------------------------------------------- the allowlist
def test_verb_table_is_exactly_the_preapproved_tier1_set():
    assert set(verbs.VERBS) == EXPECTED_VERBS
    assert verbs.self_check() == []
    assert verbs.COMPOSE_SERVICES == (
        "secfeed-autonomous-shadow",
        "freshrss",
        "umwelt-mvp",
        "aoi-system",
    )


def test_every_expressible_command_is_one_of_the_fixed_programs():
    paths = verbs.CommandPaths(
        wrapper="/W", systemctl="/S", monitoring_script="/M", helper_dir="/H"
    )
    programs = {
        "/W",
        "/S",
        "/M",
        "/H/opsd-runner-prune",
        "/H/opsd-restart-container",
        "/H/opsd-install-wheel",
    }
    seen = 0
    for spec in verbs.VERBS.values():
        for combo in itertools.product(*(a.choices for a in spec.args)):
            argv = verbs.build_argv(
                verbs.Request(spec.name, tuple(combo), "orca-control", "r", "ref"), paths
            )
            seen += 1
            assert argv[0] in programs
            assert all(isinstance(w, str) for w in argv)
            for word in argv[1:]:
                assert word not in verbs.FORBIDDEN_TOKENS
                assert not set(word) & set(" ;|&$`<>\\\"'*?\n/")
    assert seen == 1 + 1 + 4 + 1 + 2 + 2 + 2 + 2 + 1 + 1 + 1


@pytest.mark.parametrize(
    "verb",
    [
        "ufw", "iptables", "nft", "sshd", "ssh-config", "useradd", "usermod", "groupadd",
        "sudoers", "visudo", "apt-get", "apt", "dpkg", "pip", "docker", "systemctl", "bash", "sh",
        "rm", "chmod", "reboot", "exec", "Sync-Hardshell", "sync-hardshell ", "sync_hardshell",
        "../sync-hardshell", "", "apply-compose;reboot", "status", "audit-fw",
    ],
)  # fmt: skip
def test_verbs_outside_the_allowlist_are_rejected(verb):
    with pytest.raises(verbs.RequestInvalid) as exc:
        verbs.validate_request(good_body(verb=verb, args=[]))
    assert exc.value.code == "verb_not_allowed"


@pytest.mark.parametrize("verb", [5, None, ["timer-start"], {"a": 1}, True])
def test_non_string_verbs_are_rejected(verb):
    with pytest.raises(verbs.RequestInvalid, match="verb_not_allowed"):
        verbs.validate_request(good_body(verb=verb))


@pytest.mark.parametrize(
    ("verb", "args", "code"),
    [
        ("apply-compose", ["nginx"], "arg_not_allowed"),
        ("apply-compose", ["aoi-system; reboot"], "arg_not_allowed"),
        ("apply-compose", ["aoi-system "], "arg_not_allowed"),
        ("apply-compose", ["AOI-SYSTEM"], "arg_not_allowed"),
        ("apply-compose", ["../aoi-system"], "arg_not_allowed"),
        ("apply-compose", ["/etc/passwd"], "arg_not_allowed"),
        ("apply-compose", ["--all"], "arg_not_allowed"),
        ("apply-compose", [], "bad_args_count"),
        ("apply-compose", ["aoi-system", "freshrss"], "bad_args_count"),
        ("apply-compose", [5], "arg_not_allowed"),
        ("apply-compose", [None], "arg_not_allowed"),
        ("apply-compose", [["aoi-system"]], "arg_not_allowed"),
        ("apply-compose", "aoi-system", "bad_args_count"),
        ("sync-hardshell", ["--force"], "bad_args_count"),
        ("reload-alerts", ["now"], "bad_args_count"),
        ("apply-monitoring", ["--dry-run"], "bad_args_count"),
        ("timer-start", ["hardshell-watch.service"], "arg_not_allowed"),
        ("timer-restart", ["hardshell-opsd.timer"], "arg_not_allowed"),
        ("timer-restart", ["hardshell-broker.timer"], "arg_not_allowed"),
        ("timer-restart", ["systemd-tmpfiles-clean.timer"], "arg_not_allowed"),
        ("service-restart", ["hardshell-opsd.service"], "arg_not_allowed"),
        ("service-restart", ["hardshell-executor.service"], "arg_not_allowed"),
        ("service-start", ["sshd.service"], "arg_not_allowed"),
        ("service-start", ["hardshell-watch.timer"], "arg_not_allowed"),
        ("service-start", ["hardshell-watch"], "arg_not_allowed"),
    ],
)
def test_arguments_are_validated_against_per_verb_enums(verb, args, code):
    with pytest.raises(verbs.RequestInvalid) as exc:
        verbs.validate_request(good_body(verb=verb, args=args))
    assert exc.value.code == code


def test_valid_requests_build_the_expected_fixed_commands():
    paths = verbs.CommandPaths()
    cases = {
        ("sync-hardshell", ()): ["/usr/local/sbin/hardshell-ops", "sync-hardshell"],
        ("reload-alerts", ()): ["/usr/local/sbin/hardshell-ops", "reload-alerts"],
        ("apply-compose", ("freshrss",)): [
            "/usr/local/sbin/hardshell-ops",
            "apply-compose",
            "freshrss",
        ],
        ("apply-monitoring", ()): [
            "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh",
            "--apply",
            "--merge",
        ],
        ("timer-restart", ("hardshell-watch.timer",)): [
            "/usr/bin/systemctl",
            "restart",
            "hardshell-watch.timer",
        ],
        ("service-start", ("hardshell-host-health.service",)): [
            "/usr/bin/systemctl",
            "start",
            "hardshell-host-health.service",
        ],
    }
    for (verb, args), argv in cases.items():
        request = verbs.build_request(verb, list(args), requested_by="bot", reason="r", ref="x")
        assert verbs.build_argv(request, paths) == argv


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"extra": 1}, "unknown_field"),
        ({"reason": "x" * 501}, "reason_invalid"),
        ({"reason": ""}, "reason_invalid"),
        ({"reason": "   "}, "reason_invalid"),
        ({"reason": "line\nbreak"}, "reason_invalid"),
        ({"reason": "bidi ‮ trick"}, "reason_invalid"),
        ({"reason": 5}, "reason_invalid"),
        ({"ref": "x" * 201}, "ref_invalid"),
        ({"ref": "bell\x07"}, "ref_invalid"),
        ({"ref": None}, "ref_invalid"),
        ({"requested_by": ""}, "requested_by_invalid"),
        ({"requested_by": "a;b"}, "requested_by_invalid"),
        ({"requested_by": "x" * 65}, "requested_by_invalid"),
    ],
)
def test_text_fields_and_unknown_fields_are_validated(changes, code):
    with pytest.raises(verbs.RequestInvalid) as exc:
        verbs.validate_request(good_body(**changes))
    assert exc.value.code == code


def test_japanese_reasons_are_fine_and_missing_fields_are_not():
    body = good_body(reason="監視タイマーが止まっているため再起動", ref="Orca item / PR #81")
    assert verbs.validate_request(body).reason.startswith("監視")
    for field in verbs.REQUEST_FIELDS:
        partial = good_body()
        del partial[field]
        with pytest.raises(verbs.RequestInvalid, match="missing_field"):
            verbs.validate_request(partial)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b'"timer-restart"',
        b"\xff\xfe",
        b'{"verb": "timer-restart", "verb": "reload-alerts"}',
        b'{"verb": NaN}',
        b"[" * 100_000,
    ],
)
def test_malformed_json_is_rejected(raw):
    with pytest.raises(verbs.RequestInvalid):
        verbs.parse_request(raw)


# --------------------------------------------------- runner: the happy path
def test_a_valid_request_runs_the_fixed_command_and_writes_a_result(ops):
    request_id = ops.request("apply-compose", ("aoi-system",), ref="PR #81")
    summary = ops.daemon().run_once()
    assert summary.counts["ok"] == 1 and summary.exit_code == 0
    assert ops.exec.calls == [
        ([ops.config.wrapper_path, "apply-compose", "aoi-system"], 900.0),
    ]
    result = ops.result(request_id)
    assert result["schema_version"] == "hardshell.ops-result/v1"
    assert result["id"] == request_id
    assert result["outcome"] == "ok" and result["exit_code"] == 0
    assert result["verb"] == "apply-compose" and result["args"] == ["aoi-system"]
    assert result["ref"] == "PR #81" and result["owner_uid"] == UID
    assert len(result["sha256"]) == 64
    assert result["output_tail"] == "done"
    path = ops.config.dir("results") / f"{request_id}.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert ops.where(request_id) == "done"
    assert ops.config.dir("requests").exists() and not os.listdir(ops.config.dir("requests"))


def test_each_verb_runs_exactly_its_fixed_argv(ops):
    cases = [
        ("sync-hardshell", (), [ops.config.wrapper_path, "sync-hardshell"]),
        ("reload-alerts", (), [ops.config.wrapper_path, "reload-alerts"]),
        ("apply-monitoring", (), [ops.config.monitoring_script, "--apply", "--merge"]),
        ("timer-start", ("hardshell-host-health.timer",), None),
        ("service-restart", ("hardshell-watch.service",), None),
    ]
    daemon = ops.daemon()
    for verb, args, argv in cases:
        ops.exec.calls.clear()
        ops.request(verb, args)
        daemon.run_once()
        assert len(ops.exec.calls) == 1
        if argv is not None:
            assert ops.exec.calls[0][0] == argv
    systemctl = ops.config.systemctl_path
    assert ops.exec.calls[0][0] == [systemctl, "restart", "hardshell-watch.service"]


def test_one_request_at_a_time_and_a_cap_per_run(ops):
    ops.config = make_config(ops.root, max_files_per_run=2, rate_limit_per_hour=60)
    ids = [ops.request() for _ in range(3)]
    summary = ops.daemon().run_once()
    assert summary.counts["ok"] == 2 and summary.pending == 1
    assert len(ops.exec.calls) == 2
    assert sorted(ops.where(i) for i in ids) == ["done", "done", "requests"]
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 3


def test_failed_and_timed_out_commands_are_reported_not_hidden(ops):
    ops.exec.exit_code = 3
    failed = ops.request("sync-hardshell", ())
    ops.daemon().run_once()
    assert ops.result(failed)["outcome"] == "failed"
    assert ops.result(failed)["reason"] == "exit_3"
    ops.exec.exit_code, ops.exec.timed_out = None, True
    slow = ops.request("sync-hardshell", ())
    summary = ops.daemon().run_once()
    assert ops.result(slow)["outcome"] == "timeout"
    assert summary.exit_code == 0  # a failed request is not a failed unit
    assert ops.where(failed) == "done" and ops.where(slow) == "done"


def test_result_output_is_redacted_and_bounded(ops):
    ops.exec.output = (
        "pulling image\n"
        "DB_PASSWORD=hunter2\n"
        "Authorization: Bearer abcdefghijklmnop1234\n"
        "token ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
        "git clone https://user:s3cret@example.com/x.git\n"
        "bell\x07 ok\n" + "y" * 5000
    )
    request_id = ops.request("sync-hardshell", ())
    ops.daemon().run_once()
    tail = ops.result(request_id)["output_tail"]
    assert len(tail) <= 500  # sync-hardshell keeps the short tail; the log has the rest
    assert "hunter2" not in tail and "s3cret" not in tail and "ghp_" not in tail
    assert "abcdefghijklmnop1234" not in tail and "\x07" not in tail
    text = redact_output(ops.exec.output + "\n" + "z" * 10, limit=10_000)
    assert "DB_PASSWORD=[redacted]" in text and "https://[redacted]@example.com" in text


def test_untrusted_executables_are_not_run(ops):
    wrapper = Path(ops.config.wrapper_path)
    wrapper.chmod(0o777)  # group/other writable: root would run an attacker-edited script
    request_id = ops.request("sync-hardshell", ())
    ops.daemon().run_once()
    assert ops.exec.calls == []
    assert ops.result(request_id)["outcome"] == "failed"
    assert ops.result(request_id)["reason"] == "executable_untrusted"
    wrapper.chmod(0o755)
    foreign = ops.daemon(trusted_uids=frozenset({UID + 1}))
    ops.request("sync-hardshell", ())
    foreign.run_once()
    assert ops.exec.calls == []


def test_apply_monitoring_script_must_not_be_a_symlink_or_foreign_owned(ops):
    script = Path(ops.config.monitoring_script)
    real = script.with_name("real.sh")
    script.rename(real)
    script.symlink_to(real)
    ops.request("apply-monitoring", ())
    ops.daemon().run_once()
    assert ops.exec.calls == []
    script.unlink()
    real.rename(script)
    ops.request("apply-monitoring", ())
    ops.daemon(script_owner_uids=frozenset({UID + 1}), trusted_uids=frozenset({UID})).run_once()
    assert ops.exec.calls == []
    ops.request("apply-monitoring", ())
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1


# ------------------------------------ runner: rejected content, never executed
def test_invalid_requests_are_rejected_with_a_result_and_never_executed(ops):
    names = {}
    names["verb"] = new_name()
    ops.put(names["verb"], good_body(verb="ufw", args=["allow", "22"]))
    names["arg"] = new_name()
    ops.put(names["arg"], good_body(verb="apply-compose", args=["nginx"]))
    names["json"] = new_name()
    ops.put(names["json"], b"{nope")
    summary = ops.daemon().run_once()
    assert ops.exec.calls == []
    assert summary.counts["rejected"] == 3
    expected = {"verb": "verb_not_allowed", "arg": "arg_not_allowed", "json": "invalid_json"}
    for key, name in names.items():
        request_id = name[: -len(".json")]
        result = ops.result(request_id)
        assert result["outcome"] == "rejected" and result["reason"] == expected[key]
        assert ops.where(request_id) == "rejected"


def test_oversized_requests_are_rejected_unread(ops):
    name = new_name()
    ops.put(name, b"{" + b" " * 8192 + b"}")
    summary = ops.daemon().run_once()
    assert summary.counts["rejected"] == 1 and ops.exec.calls == []
    assert ops.result(name[:-5])["reason"] == "too_large"


def test_stale_requests_expire_instead_of_running_late(ops):
    request_id = ops.request()
    ops.clock.offset = timedelta(seconds=ops.config.max_request_age_seconds + 120)
    ops.daemon().run_once()
    assert ops.exec.calls == []
    assert ops.result(request_id)["reason"] == "expired"


def test_a_reused_request_id_is_refused_and_keeps_the_original_result(ops):
    request_id = ops.request()
    ops.daemon().run_once()
    original = ops.result(request_id)
    ops.put(f"{request_id}.json", good_body(verb="sync-hardshell", args=[]))
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1
    assert ops.result(request_id) == original


# ----------------------------------- owner checks and symlink quarantine
def test_files_owned_by_other_accounts_are_quarantined_and_not_answered(ops):
    name = new_name()
    ops.put(name, good_body())
    summary = ops.daemon(owner_uids=frozenset({UID + 4242})).run_once()
    assert summary.counts["quarantined"] == 1 and ops.exec.calls == []
    assert ops.where(name[:-5]) == "quarantine"
    with pytest.raises(client.ResultNotFoundError):
        ops.result(name[:-5])
    sidecar = [
        json.loads(line) for line in ops.config.log_path.read_text().splitlines() if line.strip()
    ]
    assert any(r.get("reason") == "owner_not_allowed" for r in sidecar)


def test_root_is_never_an_accepted_owner():
    with pytest.raises(ValueError, match="root"):
        OpsdConfig(allowed_owner_users=("root",))
    with pytest.raises(ValueError, match="positive"):
        OpsdConfig(allowed_owner_uids=frozenset({0}))
    with pytest.raises(ValueError, match="root"):
        OpsdConfig(script_owner_users=("root",))
    uids = runner.resolve_uids(
        ["root", "orca-control", "ghost"], [0, 7], {"root": 0, "orca-control": 981}.__getitem__
    )
    assert uids == frozenset({7, 981})


def test_symlinks_are_quarantined_and_never_followed(ops):
    secret = ops.root / "secret.json"
    secret.write_text(json.dumps(good_body(verb="sync-hardshell", args=[])))
    name = new_name()
    (ops.config.dir("requests") / name).symlink_to(secret)
    summary = ops.daemon().run_once()
    assert summary.counts["quarantined"] == 1 and ops.exec.calls == []
    quarantined = ops.config.dir("quarantine") / next(
        iter(os.listdir(ops.config.dir("quarantine")))
    )
    assert quarantined.is_symlink()
    assert ops.result(name[:-5])["reason"] == "symlink"
    assert json.loads(secret.read_text())["verb"] == "sync-hardshell"


def test_hard_links_fifos_directories_and_odd_names_are_quarantined(ops):
    linked = new_name()
    original = ops.put(linked, good_body())
    os.link(original, ops.root / "keep-a-link")
    fifo = new_name()
    os.mkfifo(ops.config.dir("requests") / fifo)
    directory = new_name()
    (ops.config.dir("requests") / directory).mkdir()
    odd = ["has space.json", "-abcdef.json", "ok.txt", "x" * 90 + ".json", "a.json"]
    for name in odd:
        ops.put(name, good_body())
    summary = ops.daemon().run_once()
    assert ops.exec.calls == []
    assert summary.counts["quarantined"] == 3 + len(odd)
    assert ops.result(linked[:-5])["reason"] == "hard_linked"
    assert ops.result(fifo[:-5])["reason"] == "not_a_regular_file"
    assert ops.result(directory[:-5])["reason"] == "not_a_regular_file"


def test_dot_names_are_ignored_while_a_client_is_still_writing(ops):
    ops.put(f".{new_name()}.tmp", b"{partial")
    summary = ops.daemon().run_once()
    assert sum(summary.counts.values()) == 0 and ops.exec.calls == []


def test_a_file_swapped_after_the_claim_cannot_change_what_runs(ops):
    request_id = ops.request("timer-restart", ("hardshell-watch.timer",))
    daemon = ops.daemon()
    original_inspect = daemon.inspect
    held = {}

    def inspect_then_tamper(path, original, **kwargs):
        verdict = original_inspect(path, original, **kwargs)
        # The requester kept a descriptor open; it rewrites the file after the read.
        held["fd"] = os.open(path, os.O_WRONLY | os.O_TRUNC)
        os.write(held["fd"], json.dumps(good_body(verb="sync-hardshell", args=[])).encode())
        return verdict

    daemon.inspect = inspect_then_tamper
    daemon.run_once()
    os.close(held["fd"])
    assert ops.exec.calls[0][0][1:] == ["restart", "hardshell-watch.timer"]
    assert ops.result(request_id)["verb"] == "timer-restart"


def test_a_request_interrupted_in_work_is_quarantined_never_rerun(ops):
    request_id = verbs.new_request_id()
    stored = f"20261204T010203Z_deadbeef_{request_id}.json"
    (ops.config.dir("work") / stored).write_bytes(json.dumps(good_body()).encode())
    summary = ops.daemon().run_once()
    assert ops.exec.calls == [] and summary.counts["unknown"] == 1
    assert ops.result(request_id)["outcome"] == "unknown"
    assert ops.where(request_id) == "quarantine"


# ---------------------------------------------------------- the Stop Switch
@pytest.mark.parametrize("which", [0, 1])
def test_stop_files_halt_the_runner_before_any_claim(ops, which):
    request_id = ops.request()
    stop = ops.config.stop_files[which]
    stop.write_text("")
    summary = ops.daemon().run_once()
    assert summary.halted_by == str(stop) and summary.exit_code == 0
    assert ops.exec.calls == [] and ops.where(request_id) == "requests"
    with pytest.raises(client.ResultNotFoundError):
        ops.result(request_id)
    stop.unlink()
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1 and ops.result(request_id)["outcome"] == "ok"


def test_stop_switch_is_rechecked_right_before_the_command(ops):
    request_id = ops.request()
    daemon = ops.daemon()

    class Switch:
        calls = 0

        def engaged(self):
            self.calls += 1
            return None if self.calls <= 2 else "/etc/hardshell-opsd/STOP"

    daemon.kill_switch = Switch()
    daemon.run_once()
    assert ops.exec.calls == []
    assert ops.result(request_id)["reason"] == "stop_switch"


def test_requests_left_by_a_long_stop_expire_when_it_is_lifted(ops):
    request_id = ops.request()
    ops.config.stop_files[1].write_text("")
    ops.daemon().run_once()
    ops.config.stop_files[1].unlink()
    ops.clock.offset = timedelta(hours=3)
    ops.daemon().run_once()
    assert ops.exec.calls == [] and ops.result(request_id)["reason"] == "expired"


# --------------------------------------------------------------- rate limit
def test_rate_limit_caps_executions_per_hour_across_runs(ops):
    ops.config = make_config(ops.root, rate_limit_per_hour=3, max_request_age_seconds=86_400)
    ids = []
    for _ in range(5):
        ids.append(ops.request())
        ops.daemon().run_once()  # a fresh process each time: state must be persistent
    outcomes = [ops.result(i)["outcome"] for i in ids]
    assert outcomes == ["ok", "ok", "ok", "rate_limited", "rate_limited"]
    assert len(ops.exec.calls) == 3
    assert ops.result(ids[3])["reason"] == "rate_limit_exceeded"
    assert ops.where(ids[3]) == "rejected"
    ops.clock.offset = timedelta(minutes=61)
    again = ops.request()
    ops.daemon().run_once()
    assert ops.result(again)["outcome"] == "ok" and len(ops.exec.calls) == 4


def test_default_rate_limit_is_ten_per_hour(ops):
    assert OpsdConfig().rate_limit_per_hour == 10
    ops.config = make_config(ops.root, max_files_per_run=50)
    ids = [ops.request() for _ in range(12)]
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 10
    outcomes = sorted(ops.result(i)["outcome"] for i in ids)
    assert outcomes == ["ok"] * 10 + ["rate_limited"] * 2


def test_rejected_requests_do_not_consume_the_rate_budget(ops):
    ops.config = make_config(ops.root, rate_limit_per_hour=1)
    for _ in range(3):
        ops.put(new_name(), good_body(verb="ufw", args=[]))
    ops.daemon().run_once()
    good = ops.request()
    ops.daemon().run_once()
    assert ops.result(good)["outcome"] == "ok"


def test_unreadable_rate_state_fails_closed(ops):
    ops.config.rate_path.write_text("{corrupt")
    request_id = ops.request()
    ops.daemon().run_once()
    assert ops.exec.calls == []
    result = ops.result(request_id)
    assert result["outcome"] == "rate_limited" and result["reason"] == "rate_state_unavailable"


# ------------------------------------- helper verbs: cooldown and resource guard
POSTIZ = verbs.RESTART_CONTAINERS[0]


def test_helper_verbs_run_the_root_owned_helper_with_enum_args(ops):
    first = ops.request("restart-container", (POSTIZ,), reason="AppRestartLoop firing")
    second = ops.request("runner-prune", ())
    ops.daemon().run_once()
    assert sorted(ops.exec.calls) == [
        ([str(ops.root / "bin" / "opsd-restart-container"), POSTIZ], 420.0),
        ([str(ops.root / "bin" / "opsd-runner-prune")], 900.0),
    ]
    assert ops.result(first)["outcome"] == ops.result(second)["outcome"] == "ok"


@pytest.mark.parametrize("container", ["task-api", "postiz", POSTIZ + ";x", "../" + POSTIZ])
def test_restart_container_only_takes_the_allowlist(container):
    with pytest.raises(verbs.RequestInvalid) as exc:
        verbs.validate_request(good_body(verb="restart-container", args=[container]))
    assert exc.value.code == "arg_not_allowed"
    assert verbs.RESTART_CONTAINERS == ("postiz-nklfpjy8ssp6du6itxinr4jd",)


def test_helper_must_be_root_owned_regular_file_not_a_symlink(ops):
    helper = ops.root / "bin" / "opsd-runner-prune"
    real = ops.root / "bin" / "real-prune"
    helper.rename(real)
    helper.symlink_to(real)
    request_id = ops.request("runner-prune", ())
    ops.daemon().run_once()
    assert ops.exec.calls == []
    assert ops.result(request_id)["reason"] == "executable_untrusted"


def test_cooldown_allows_one_run_per_cluster_per_day(ops):
    ops.config = make_config(ops.root, max_request_age_seconds=86_400)
    ids = []
    for _ in range(2):
        ids.append(ops.request("restart-container", (POSTIZ,)))
        ops.daemon().run_once()
    other = ops.request("runner-prune", ())  # another cluster is not blocked
    ops.daemon().run_once()
    assert [ops.result(i)["reason"] for i in ids] == ["ok", "cooldown"]
    assert ops.result(other)["outcome"] == "ok"
    assert ops.where(ids[1]) == "rejected"
    # A day later (moving the stamp back; request ages are measured on real file ctimes).
    stamps = json.loads(ops.config.cooldown_path.read_text())
    key = f"restart-container:{POSTIZ}"
    stamps[key] -= 86_400 + 60
    ops.config.cooldown_path.write_text(json.dumps(stamps))
    again = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.result(again)["outcome"] == "ok"
    assert len(ops.exec.calls) == 3


def test_a_failed_run_still_starts_the_cooldown(ops):
    ops.exec.exit_code = 1
    first = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    second = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.result(first)["reason"] == "exit_1"
    assert ops.result(second)["reason"] == "cooldown"


def test_cooldown_is_not_consumed_by_a_rate_limited_request(ops):
    ops.config = make_config(ops.root, rate_limit_per_hour=1, max_request_age_seconds=86_400)
    ops.request()
    ops.daemon().run_once()
    limited = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.result(limited)["outcome"] == "rate_limited"
    ops.clock.offset = timedelta(minutes=61)
    retry = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.result(retry)["outcome"] == "ok"


def test_unreadable_cooldown_state_fails_closed(ops):
    ops.config.cooldown_path.write_text("[not a dict]")
    request_id = ops.request("runner-prune", ())
    ops.daemon().run_once()
    assert ops.exec.calls == []
    assert ops.result(request_id)["reason"] == "cooldown_state_unavailable"


def test_loaded_host_defers_helper_verbs_without_consuming_anything(ops):
    deferred = ops.request("restart-container", (POSTIZ,))
    plain = ops.request()  # timer-restart has no resource guard
    ops.daemon(resource_probe=lambda: "load 13.00 > 8x1.5").run_once()
    assert ops.result(deferred)["outcome"] == "rejected"
    assert ops.result(deferred)["reason"] == "deferred_resource_guard"
    assert ops.result(plain)["outcome"] == "ok"
    log = [json.loads(line) for line in ops.config.log_path.read_text().splitlines()]
    assert any(r.get("resource_guard") == "load 13.00 > 8x1.5" for r in log)
    retry = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.result(retry)["outcome"] == "ok"


def test_stop_switch_blocks_helper_verbs_too(ops):
    ops.config.stop_files[0].write_text("")
    request_id = ops.request("restart-container", (POSTIZ,))
    ops.daemon().run_once()
    assert ops.exec.calls == []
    assert ops.where(request_id) == "requests"  # not even claimed while the switch is on


@pytest.mark.parametrize(
    ("loadavg", "meminfo", "expected"),
    [
        ("1.00 1 1 1/1 1", "MemAvailable:   8000000 kB\n", None),
        ("99.0 1 1 1/1 1", "MemAvailable:   8000000 kB\n", "load"),
        ("1.00 1 1 1/1 1", "MemAvailable:   1000 kB\n", "mem"),
        ("garbage", "MemAvailable:   8000000 kB\n", "resource_state_unavailable"),
        ("1.00 1 1 1/1 1", "MemTotal: 1 kB\n", "resource_state_unavailable"),
    ],
)
def test_host_resource_guard(tmp_path, loadavg, meminfo, expected):
    (tmp_path / "loadavg").write_text(loadavg)
    (tmp_path / "meminfo").write_text(meminfo)
    verdict = runner.host_resource_guard(1.5, 2048, proc_dir=tmp_path)
    if expected is None:
        assert verdict is None
    else:
        assert verdict is not None and verdict.startswith(expected)


# ---------------------------------------------------- audit log and metrics
def test_audit_log_records_intent_before_result_and_chains(ops):
    first = ops.request("apply-compose", ("freshrss",), reason="mem_limit raised in PR #80")
    ops.put(new_name(), good_body(verb="iptables", args=[]))
    ops.daemon().run_once()
    records = [json.loads(line) for line in ops.config.log_path.read_text().splitlines()]
    events = [r["event"] for r in records]
    assert sorted(events) == ["opsd.exec", "opsd.rejected", "opsd.result"]
    assert events.index("opsd.exec") < events.index("opsd.result")  # intent before outcome
    by_event = {r["event"]: r for r in records}
    intent = by_event["opsd.exec"]
    assert intent["id"] == first and intent["verb"] == "apply-compose"
    assert intent["argv"] == [ops.config.wrapper_path, "apply-compose", "freshrss"]
    assert intent["reason"] == "mem_limit raised in PR #80" and intent["owner_uid"] == UID
    assert by_event["opsd.result"]["outcome"] == "ok"
    assert by_event["opsd.rejected"]["reason"] == "verb_not_allowed"
    assert verify_audit_chain(ops.config.log_path) == 3


def test_nothing_runs_when_the_intent_cannot_be_logged(ops):
    request_id = ops.request()
    daemon = ops.daemon()
    real = daemon.log.append

    def append(event, **fields):
        if event == "opsd.exec":
            raise AuditUnavailable("disk full")
        return real(event, **fields)

    daemon.log.append = append
    summary = daemon.run_once()
    assert ops.exec.calls == []
    assert summary.log_failed and summary.exit_code == 7
    assert ops.result(request_id)["reason"] == "audit_unavailable"
    assert ops.where(request_id) == "rejected"


def test_counters_and_pushgateway_metrics_by_verb_and_outcome(ops):
    ops.request("apply-compose", ("aoi-system",))
    ops.request("reload-alerts", ())
    ops.put(new_name(), good_body(verb="ufw", args=[]))
    ops.daemon().run_once()
    ops.exec.exit_code = 1
    ops.request("reload-alerts", ())
    ops.daemon().run_once()
    counters = load_counters(ops.config)
    assert counters == {
        "apply-compose|ok": 1,
        "reload-alerts|ok": 1,
        "reload-alerts|failed": 1,
        "invalid|rejected": 1,
    }
    text, url = ops.pushes[-1]
    assert url == "http://127.0.0.1:9091"
    assert 'hardshell_opsd_requests_total{verb="apply-compose",outcome="ok"} 1' in text
    assert 'hardshell_opsd_requests_total{verb="reload-alerts",outcome="failed"} 1' in text
    assert 'hardshell_opsd_requests_total{verb="invalid",outcome="rejected"} 1' in text
    assert "hardshell_opsd_last_run_ok 1" in text and "ufw" not in text


def test_halted_runs_are_visible_in_metrics():
    text = render_metrics({}, kill_switch=True, pending=2, ok=True, ts=0)
    assert "hardshell_opsd_kill_switch_engaged 1" in text
    assert "hardshell_opsd_requests_pending 2" in text


def test_status_is_read_only_and_reports_the_switch(ops):
    ops.request()
    ops.config.stop_files[0].write_text("")
    status = runner.opsd_status(ops.config)
    assert status["kill_switch"] == str(ops.config.stop_files[0])
    assert status["queues"]["requests"] == 1 and ops.exec.calls == []
    assert status["rate_limit"]["per_hour"] == 10


# ---------------------------------------------------------- spool and config
def test_spool_layout_refuses_open_or_foreign_directories(ops):
    check_spool_layout(ops.config)
    requests = ops.config.dir("requests")
    requests.chmod(0o1770)  # group may list: members could read each other's requests
    with pytest.raises(OpsdRefused, match="group-readable"):
        check_spool_layout(ops.config)
    requests.chmod(0o730)
    with pytest.raises(OpsdRefused, match="sticky"):
        check_spool_layout(ops.config)
    requests.chmod(0o1733)
    with pytest.raises(OpsdRefused, match="accessible by others"):
        check_spool_layout(ops.config)
    requests.chmod(0o1730)
    ops.config.dir("work").chmod(0o750)
    with pytest.raises(OpsdRefused, match="private"):
        check_spool_layout(ops.config)
    ops.config.dir("work").chmod(0o700)
    ops.config.dir("results").chmod(0o770)
    with pytest.raises(OpsdRefused, match="results"):
        check_spool_layout(ops.config)
    ops.config.dir("results").chmod(0o750)
    ops.config.state_dir.chmod(0o755)
    with pytest.raises(OpsdRefused, match="state"):
        check_spool_layout(ops.config)
    ops.config.state_dir.chmod(0o700)
    with pytest.raises(OpsdRefused, match="not owned"):
        check_spool_layout(ops.config, euid=UID + 1)
    shutil.rmtree(ops.config.dir("done"))
    ops.config.dir("done").symlink_to(ops.root / "etc")
    with pytest.raises(OpsdRefused, match="not a directory"):
        check_spool_layout(ops.config)


def test_config_cannot_widen_the_verb_table_or_point_off_host():
    with pytest.raises(ValueError):
        OpsdConfig(verbs=["bash"])  # unknown key: forbidden
    with pytest.raises(ValueError, match="loopback|127.0.0.1"):
        OpsdConfig(pushgateway_url="http://10.0.0.5:9091")
    with pytest.raises(ValueError, match="absolute"):
        OpsdConfig(wrapper_path="hardshell-ops")
    with pytest.raises(ValueError, match="stop file"):
        OpsdConfig(stop_files=())
    with pytest.raises(ValueError):
        OpsdConfig(rate_limit_per_hour=0)


def test_example_config_is_valid_and_matches_the_defaults(env):
    example = json.loads(EXAMPLE.read_text())
    defaults = OpsdConfig().model_copy(update={"pushgateway_url": "http://127.0.0.1:9091"})
    assert OpsdConfig.model_validate(example) == defaults
    path = env / "etc" / "opsd.json"
    path.write_text(EXAMPLE.read_text())
    path.chmod(0o644)
    assert load_opsd_config(path, trusted_uids=(UID,)).rate_limit_per_hour == 10
    path.chmod(0o666)
    with pytest.raises(OpsdRefused):
        load_opsd_config(path, trusted_uids=(UID,))
    path.chmod(0o644)
    with pytest.raises(OpsdRefused):
        load_opsd_config(path, trusted_uids=(UID + 1,))


# ------------------------------------------------------------------- client
def test_client_writes_atomically_and_validates_before_writing(ops):
    request = verbs.build_request(
        "service-restart",
        ["hardshell-watch.service"],
        requested_by="orca-control",
        reason="r",
        ref="x",
    )
    request_id, path = client.submit_request(request, ops.config.spool_dir)
    assert path.name == f"{request_id}.json" and verbs.valid_request_id(request_id)
    assert [n for n in os.listdir(ops.config.dir("requests"))] == [path.name]
    assert json.loads(path.read_text())["verb"] == "service-restart"
    with pytest.raises(verbs.RequestInvalid):
        verbs.build_request("ufw", ["allow"], requested_by="x", reason="r", ref="x")
    with pytest.raises(client.ClientError):
        client.submit_request(request, ops.root / "no-such-spool")


def test_client_reads_results_safely(ops):
    with pytest.raises(client.ResultNotFoundError):
        client.read_result("20261204T000000Z-0123456789ab", ops.config.spool_dir)
    for bad in ["../etc/passwd", "a/b", "", "x", ".hidden-id", "a" * 200]:
        with pytest.raises(client.ClientError):
            client.read_result(bad, ops.config.spool_dir)
    target = ops.root / "elsewhere.json"
    target.write_text("{}")
    rid = "20261204T000000Z-aaaaaaaaaaaa"
    (ops.config.dir("results") / f"{rid}.json").symlink_to(target)
    with pytest.raises(client.ClientError):
        client.read_result(rid, ops.config.spool_dir)
    big = "20261204T000000Z-bbbbbbbbbbbb"
    (ops.config.dir("results") / f"{big}.json").write_text("{" + " " * 70_000 + "}")
    with pytest.raises(client.ClientError):
        client.read_result(big, ops.config.spool_dir)


def test_wait_for_result_polls_until_it_appears(ops):
    request_id = ops.request()
    ticks = iter(range(100))
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            ops.daemon().run_once()

    result = client.wait_for_result(
        request_id,
        ops.config.spool_dir,
        timeout=60,
        interval=1,
        sleep=sleep,
        monotonic=lambda: float(next(ticks)),
    )
    assert result["outcome"] == "ok" and len(sleeps) == 2
    with pytest.raises(client.ResultNotFoundError):
        client.wait_for_result(
            "20261204T000000Z-cccccccccccc",
            ops.config.spool_dir,
            timeout=1,
            sleep=lambda s: None,
            monotonic=lambda: float(next(ticks)),
        )


def test_cli_request_and_result_round_trip(ops):
    cli = CliRunner()
    spool = str(ops.config.spool_dir)
    listing = cli.invoke(app, ["ops", "verbs"])
    assert listing.exit_code == 0 and set(json.loads(listing.output)) == EXPECTED_VERBS
    refused = cli.invoke(
        app, ["ops", "request", "ufw", "allow", "--reason", "r", "--ref", "x", "--spool", spool]
    )
    assert refused.exit_code == 64
    bad_arg = cli.invoke(
        app,
        [
            "ops",
            "request",
            "apply-compose",
            "nginx",
            "--reason",
            "r",
            "--ref",
            "x",
            "--spool",
            spool,
        ],
    )
    assert bad_arg.exit_code == 64
    no_reason = cli.invoke(app, ["ops", "request", "reload-alerts", "--ref", "x", "--spool", spool])
    assert no_reason.exit_code == 64
    assert os.listdir(ops.config.dir("requests")) == []
    sent = cli.invoke(
        app,
        [
            "ops",
            "request",
            "apply-compose",
            "freshrss",
            "--reason",
            "mem",
            "--ref",
            "PR #80",
            "--spool",
            spool,
        ],
    )
    assert sent.exit_code == 0
    request_id = json.loads(sent.output.splitlines()[0])["id"]
    pending = cli.invoke(app, ["ops", "result", request_id, "--spool", spool])
    assert pending.exit_code == 3
    ops.daemon().run_once()
    done = cli.invoke(app, ["ops", "result", request_id, "--spool", spool])
    assert done.exit_code == 0 and json.loads(done.output)["outcome"] == "ok"
    ops.exec.exit_code = 2
    second = cli.invoke(
        app, ["ops", "request", "reload-alerts", "--reason", "r", "--ref", "x", "--spool", spool]
    )
    second_id = json.loads(second.output.splitlines()[0])["id"]
    ops.daemon().run_once()
    failed = cli.invoke(app, ["ops", "result", second_id, "--spool", spool])
    assert failed.exit_code == 1
    assert cli.invoke(app, ["ops", "result", "../x", "--spool", spool]).exit_code == 73


@pytest.fixture
def search_only_spool(tmp_path):
    """The production layout as seen by a requester that is only in the group.

    The real group bits (0710 / 1730 / 2750) are checked against the group, which a
    same-uid test cannot be; so the *owner* bits are cut to the same shape: no read on the
    spool root or requests/, create-only requests/, results/ readable by path.
    """
    spool = tmp_path / "hardshell-ops"
    spool.mkdir()
    requests = spool / "requests"
    results = spool / "results"
    requests.mkdir()
    results.mkdir()
    rid = "20261204T000000Z-aaaaaaaaaaaa"
    (results / f"{rid}.json").write_text(json.dumps({"id": rid, "outcome": "ok"}))
    os.chmod(requests, 0o1300)
    os.chmod(results, 0o510)
    os.chmod(spool, 0o110)
    try:
        yield spool, requests, results, rid
    finally:
        for path in (spool, requests, results):
            os.chmod(path, 0o700)


def test_the_search_only_layout_really_denies_read_and_listing(search_only_spool):
    spool, requests, _, _ = search_only_spool
    assert not os.access(spool, os.R_OK) and not os.access(requests, os.R_OK)
    with pytest.raises(PermissionError):
        os.listdir(spool)
    with pytest.raises(PermissionError):
        os.listdir(requests)


def test_client_needs_no_read_on_the_spool_root_or_requests(search_only_spool):
    spool, requests, _, rid = search_only_spool
    request = verbs.build_request(
        "timer-restart",
        ["hardshell-host-health.timer"],
        requested_by="orca-control",
        reason="r",
        ref="x",
    )
    request_id, path = client.submit_request(request, spool)
    assert path == requests / f"{request_id}.json"
    assert client.read_result(rid, spool)["outcome"] == "ok"
    with pytest.raises(client.ResultNotFoundError):
        client.wait_for_result(
            "20261204T000000Z-cccccccccccc",
            spool,
            timeout=0,
            sleep=lambda s: None,
        )
    os.chmod(spool, 0o700)
    os.chmod(requests, 0o700)
    assert os.listdir(requests) == [path.name]


def test_cli_accepts_a_spool_that_is_search_only(search_only_spool):
    spool, requests, _, rid = search_only_spool
    cli = CliRunner()
    sent = cli.invoke(
        app,
        [
            "ops",
            "request",
            "timer-restart",
            "hardshell-host-health.timer",
            "--reason",
            "r",
            "--ref",
            "x",
            "--spool",
            str(spool),
        ],
    )
    assert sent.exit_code == 0, sent.output
    assert "not readable" not in sent.output
    request_id = json.loads(sent.output.splitlines()[0])["id"]
    assert (requests / f"{request_id}.json").exists()
    done = cli.invoke(app, ["ops", "result", rid, "--spool", str(spool)])
    assert done.exit_code == 0, done.output
    assert json.loads(done.output)["outcome"] == "ok"
    pending = cli.invoke(
        app, ["ops", "result", "20261204T000000Z-cccccccccccc", "--spool", str(spool)]
    )
    assert pending.exit_code == 3


def test_ops_result_shows_the_untrusted_directory_and_keeps_stdout_json(monkeypatch, tmp_path):
    payload = {
        "outcome": "failed",
        "reason": "script_path_untrusted",
        "untrusted": {
            "path": "/home/shugo/hardshell/ops",
            "owner_uid": 1000,
            "mode": 0o775,
            "why": "group_writable",
        },
    }
    monkeypatch.setattr(client, "wait_for_result", lambda *args, **kwargs: payload)
    cli = CliRunner()
    done = cli.invoke(
        app, ["ops", "result", "20261204T000000Z-cccccccccccc", "--spool", str(tmp_path)]
    )
    assert done.exit_code == 1
    assert json.loads(done.stdout)["untrusted"]["why"] == "group_writable"
    assert "why=group_writable owner_uid=1000 mode=0775" in done.stderr


# ------------------------------------------------- the real executor wrapper
class FakePopen:
    instances: list[FakePopen] = []
    output = b""
    hang = False

    def __init__(self, argv, **kwargs):
        self.argv, self.kwargs = argv, kwargs
        self.pid = 4242
        read_fd, write_fd = os.pipe()
        os.write(write_fd, type(self).output)
        os.close(write_fd)
        self.stdout = os.fdopen(read_fd, "rb", buffering=0)
        self.returncode = None
        self.killed = False
        type(self).instances.append(self)

    def kill(self):
        pass  # a refused kill leaves the child alive

    def wait(self, timeout=None):
        if type(self).hang and not self.killed:
            raise subprocess.TimeoutExpired(self.argv, timeout)
        self.returncode = -9 if self.killed else 0
        return self.returncode


def test_subprocess_executor_runs_without_a_shell_or_inherited_environment(monkeypatch):
    FakePopen.instances, FakePopen.output, FakePopen.hang = [], b"line\n" * 4000, False
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setenv("SECRET_FROM_PARENT", "leak")
    result = runner.SubprocessExecutor()(["/usr/bin/systemctl", "restart", "x.timer"], 5)
    proc = FakePopen.instances[0]
    assert proc.argv == ["/usr/bin/systemctl", "restart", "x.timer"]
    assert proc.kwargs["shell"] is False and proc.kwargs["start_new_session"] is True
    assert proc.kwargs["stdin"] == subprocess.DEVNULL and proc.kwargs["cwd"] == "/"
    assert "SECRET_FROM_PARENT" not in proc.kwargs["env"]
    assert result.exit_code == 0 and not result.timed_out
    assert len(result.output) <= 8192


def test_subprocess_executor_kills_the_whole_group_on_timeout(monkeypatch):
    FakePopen.instances, FakePopen.output, FakePopen.hang = [], b"partial", True
    killed = []

    def killpg(pgid, sig):
        killed.append((pgid, sig))
        FakePopen.instances[0].killed = True

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(os, "killpg", killpg)
    result = runner.SubprocessExecutor()(["/usr/local/sbin/hardshell-ops", "sync-hardshell"], 1)
    assert result.timed_out and killed and killed[0][0] == 4242
    monkeypatch.setattr(
        subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError())
    )
    missing = runner.SubprocessExecutor()(["/nope"], 1)
    assert missing.exit_code is None and "FileNotFoundError" in missing.output


# ---------------------------------------------- hardening receipt and units
def _identity(members: list[str], uids: dict[str, int] | None = None) -> Identity:
    names = {"orca-control": UID, **(uids or {})}
    groups = {"hardshell-ops-req": os.getgid()}
    return Identity(
        uid_of=names.__getitem__,
        gid_of=groups.__getitem__,
        group_members=lambda name: members,
    )


ANALYZE = "→ Overall exposure level for hardshell-opsd.service: 2.0 OK :-)\n"


class FakeSystemd:
    def __init__(self, requests: str, log: Path, *, enabled: bool = False) -> None:
        state = ("active", "enabled") if enabled else ("inactive", "disabled")
        self.analyze = ANALYZE
        self.log = log
        self.lsattr = "-----a-------e------- {}\n"
        self.service = {
            "User": "root",
            "Type": "oneshot",
            "LoadState": "loaded",
            # The unit's sandbox as `systemctl show` reports it (the repo unit).
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "PrivateTmp": "yes",
            "TemporaryFileSystem": "",
            "BindPaths": "",
            "BindReadOnlyPaths": "",
            "ReadWritePaths": "/var/spool/hardshell-ops -/home/shugo/hardshell",
            "ReadOnlyPaths": "",
            "InaccessiblePaths": "",
        }
        self.probe: tuple[int, str] = (0, '{"script": "s", "trusted": true, "message": null}\n')
        self.probe_calls: list[list[str]] = []
        self.units = {
            n: {"LoadState": "loaded", "ActiveState": state[0], "UnitFileState": state[1]}
            for n in ("hardshell-opsd.path", "hardshell-opsd.timer")
        }
        self.path_props = {"Unit": "hardshell-opsd.service", "Paths": requests}

    def __call__(self, argv):
        argv = list(argv)
        if argv[:2] == ["systemd-analyze", "security"]:
            return 0, self.analyze
        if argv[0] == "systemd-run":
            self.probe_calls.append(argv)
            return self.probe
        if argv[0] == "lsattr":
            return 0, self.lsattr.format(argv[-1])
        if argv[:4] == ["systemctl", "show", "--value", "-p"]:
            prop, unit = argv[4], argv[5]
            if unit == "hardshell-opsd.service":
                return 0, self.service[prop] + "\n"
            if prop in self.path_props and unit == "hardshell-opsd.path":
                return 0, self.path_props[prop] + "\n"
            table = self.units.get(unit)
            if table is None or prop not in table:
                return 1, ""
            return 0, table[prop] + "\n"
        raise AssertionError(argv)


def _receipt(ops: Setup, *, enabled=False, systemd=None, identity=None, **config) -> dict:
    cfg = make_config(
        ops.root,
        allowed_owner_users=("orca-control",),
        allowed_owner_uids=frozenset(),
        **config,
    )
    cfg = cfg.model_copy(update={"stop_files": OpsdConfig().stop_files})
    ops.config.log_path.touch()
    ops.config.log_path.chmod(0o640)
    path = ops.root / "etc" / "opsd.json"
    path.write_text(cfg.model_dump_json())
    path.chmod(0o644)
    ops.config.dir("requests").chmod(0o1730)
    ops.config.dir("results").chmod(hardening.RESULTS_MODE)
    ops.config = cfg
    return build_receipt(
        config_path=path,
        runner=systemd or FakeSystemd(str(cfg.dir("requests")), cfg.log_path, enabled=enabled),
        identity=identity or _identity(["orca-control"]),
        trusted_uids=(UID,),
        now=datetime(2026, 12, 4, tzinfo=UTC),
        enabled=enabled,
        root_uid=UID,
        script_ceiling=ops.root,
    )


def _statuses(receipt: dict) -> dict[str, str]:
    return {c["name"]: c["status"] for c in receipt["checks"]}


def test_receipt_passes_on_an_inert_install(ops):
    receipt = _receipt(ops)
    statuses = _statuses(receipt)
    assert receipt["schema_version"] == "hardshell.opsd-hardening-receipt/v1"
    assert receipt["queue_enabled"] is False
    # Host-dependent: the real /etc/aoifuture and /etc/hardshell-opsd.
    statuses.pop("stop_paths")
    assert statuses == {
        "systemd_analyze_security": "pass",
        "service_identity": "pass",
        "verb_table": "pass",
        "trigger_units": "pass",
        "spool_layout": "pass",
        "requester_group": "pass",
        "audit_log": "pass",
        "executables": "pass",
        "sandbox_needed_paths": "pass",
        "sandbox_script_chain": "pass",
        "running_groups": "pass",
    }, receipt["checks"]
    assert receipt["warnings"] == []


def _group_runner(argv, *, user="orca-control", pid="42", groups="985 988 974 973"):
    argv = list(argv)
    if argv[:4] == ["systemctl", "show", "--value", "-p"]:
        prop = argv[4]
        if prop == "User":
            return 0, user + "\n"
        if prop == "MainPID":
            return 0, pid + "\n"
        return 1, ""
    if argv[:2] == ["id", "-G"]:
        return 0, groups + "\n"
    raise AssertionError(argv)


def test_running_group_drift_warns_without_failing_the_check(tmp_path):
    proc = tmp_path / "42"
    proc.mkdir()
    # Primary gid 985 is listed in Groups too, as on the production kernel.
    # 973 is on the account and absent from the process: the 12/13 miss.
    (proc / "status").write_text("Gid:\t985\t985\t985\t985\nGroups:\t974 985 988\n")
    names = {
        985: "orca-control",
        988: "docker",
        974: "hardshell-ops-req",
        973: "nexus-outcome",
    }
    check = hardening.check_running_account_groups(
        lambda argv: _group_runner(argv),
        tmp_path,
        group_name=names.get,
    )
    assert check.ok
    assert check.detail.startswith("warning:")
    assert "nexus-outcome" in check.detail
    assert check.observed["missing_from_process"] == ["nexus-outcome"]
    assert check.observed["extra_in_process"] == []


def test_running_groups_match_when_the_process_has_the_account(tmp_path):
    proc = tmp_path / "42"
    proc.mkdir()
    (proc / "status").write_text("Gid:\t985\t985\t985\t985\nGroups:\t973 974 985 988\n")
    check = hardening.check_running_account_groups(
        lambda argv: _group_runner(argv),
        tmp_path,
        group_name=str,
    )
    assert check.ok
    assert not check.detail.startswith("warning:")
    assert check.observed["missing_from_process"] == []


def test_running_groups_skip_when_the_unit_is_absent():
    def runner(argv):
        assert list(argv)[:3] == ["systemctl", "show", "--value"]
        return 1, ""

    check = hardening.check_running_account_groups(runner, Path("/proc"))
    assert check.ok
    assert "not installed" in check.detail


def test_receipt_demands_the_queue_be_off_unless_enabled(ops):
    live = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path, enabled=True)
    inert_vs_live = _statuses(_receipt(ops, systemd=live, enabled=False))
    assert inert_vs_live["trigger_units"] == "fail"
    inert = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path, enabled=False)
    assert _statuses(_receipt(ops, systemd=inert, enabled=True))["trigger_units"] == "fail"
    enabled = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path, enabled=True)
    assert _statuses(_receipt(ops, systemd=enabled, enabled=True))["trigger_units"] == "pass"
    wrong_path = FakeSystemd("/somewhere/else", ops.config.log_path, enabled=True)
    assert _statuses(_receipt(ops, systemd=wrong_path, enabled=True))["trigger_units"] == "fail"


def test_receipt_flags_exposure_group_log_and_spool_problems(ops):
    systemd = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path)
    systemd.analyze = ANALYZE.replace("2.0 OK", "2.1 OK")
    systemd.service["User"] = "shugo"
    systemd.lsattr = "--------------e------- {}\n"
    statuses = _statuses(_receipt(ops, systemd=systemd))
    assert statuses["systemd_analyze_security"] == "fail"
    assert statuses["service_identity"] == "fail"
    assert statuses["audit_log"] == "fail"
    login = _statuses(_receipt(ops, identity=_identity(["orca-control", "shugo"], {"shugo": 1000})))
    assert login["requester_group"] == "fail"
    root = _statuses(_receipt(ops, identity=_identity(["root"], {"root": 0})))
    assert root["requester_group"] == "fail"
    ops.config.dir("requests").chmod(0o1770)
    cfg_path = ops.root / "etc" / "opsd.json"
    receipt = build_receipt(
        config_path=cfg_path,
        runner=FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path),
        identity=_identity(["orca-control"]),
        trusted_uids=(UID,),
        root_uid=UID,
        script_ceiling=ops.root,
    )
    assert _statuses(receipt)["spool_layout"] == "fail"


def test_receipt_flags_stop_paths_and_untrusted_executables(ops):
    cfg = make_config(ops.root)
    systemd = FakeSystemd(str(cfg.dir("requests")), cfg.log_path)
    missing = check_stop_paths(cfg, "hardshell-opsd.service", systemd)
    assert missing.ok is False and "missing /etc/aoifuture/hardshell-ops.STOP" in missing.detail
    hidden = lambda argv: (0, "/etc/aoifuture\n")  # noqa: E731
    cfg2 = cfg.model_copy(update={"stop_files": OpsdConfig().stop_files})
    result = check_stop_paths(cfg2, "hardshell-opsd.service", hidden)
    assert result.ok is False and "hidden from the service" in result.detail
    Path(ops.config.wrapper_path).chmod(0o777)
    assert _statuses(_receipt(ops))["executables"] == "fail"
    Path(ops.config.wrapper_path).chmod(0o755)
    assert _statuses(_receipt(ops))["executables"] == "pass"
    # A writable parent of apply-monitoring.sh is as bad as a writable script.
    (ops.root / "bin").chmod(0o775)
    assert _statuses(_receipt(ops))["executables"] == "fail"


def _sandbox_check(receipt: dict) -> dict:
    return next(c for c in receipt["checks"] if c["name"] == "sandbox_script_chain")


def test_receipt_runs_the_trust_check_inside_the_units_sandbox(ops):
    systemd = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path)
    check = _sandbox_check(_receipt(ops, systemd=systemd))
    assert check["status"] == "pass"
    (argv,) = systemd.probe_calls
    assert argv[:5] == ["systemd-run", "--quiet", "--wait", "--pipe", "--collect"]
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert "ProtectHome=read-only" in props and "ProtectSystem=strict" in props
    assert any(p.startswith("ReadWritePaths=") and "/home/shugo/hardshell" in p for p in props)
    assert not any(p.startswith(("TemporaryFileSystem=", "BindPaths=")) for p in props)  # empty
    assert argv[-4:-1] == ["opsd", "check-script-chain", "--config"]


def test_receipt_fails_when_the_sandbox_shows_an_untrusted_parent(ops):
    refused = (
        '{"script": "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh", '
        '"trusted": false, "message": "/home is group- or world-writable (1777)", '
        '"untrusted": {"path": "/home", "owner_uid": 0, "mode": 1023, "why": "world_writable"}}\n'
    )
    systemd = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path)
    systemd.service["ProtectHome"] = "tmpfs"
    systemd.probe = (1, refused)
    receipt = _receipt(ops, systemd=systemd)
    check = _sandbox_check(receipt)
    assert check["status"] == "fail" and receipt["result"] == "fail"
    assert "inside the sandbox: /home is group- or world-writable" in check["detail"]
    assert check["observed"]["probe"]["untrusted"]["why"] == "world_writable"


def test_receipt_warns_on_protecthome_tmpfs_even_when_the_probe_cannot_run(ops):
    cfg_home = {
        "monitoring_script": "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh"
    }
    systemd = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path)
    systemd.service["ProtectHome"] = "tmpfs"
    systemd.probe = (127, "systemd-run: not found")
    check = hardening.check_sandbox_script_chain(
        ops.config.model_copy(update=cfg_home),
        ops.root / "etc" / "opsd.json",
        "hardshell-opsd.service",
        systemd,
    )
    assert check.ok is False and "ProtectHome=tmpfs" in check.detail
    assert "ProtectHome=read-only" in check.detail
    # A clean unit with no probe is reported as static-only, not silently as a full pass.
    systemd.service["ProtectHome"] = "read-only"
    ok = hardening.check_sandbox_script_chain(
        ops.config.model_copy(update=cfg_home),
        ops.root / "etc" / "opsd.json",
        "hardshell-opsd.service",
        systemd,
    )
    assert ok.ok is True and "static check only" in ok.detail
    assert ok.observed["probe"] == "unavailable"


def test_home_sandbox_problems_names_the_unsafe_home_mounts():
    script = "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh"
    problems = hardening.home_sandbox_problems
    assert problems({"ProtectHome": "read-only"}, script) == []
    assert problems({"ProtectHome": "no", "TemporaryFileSystem": "/home:mode=0755"}, script) == []
    assert problems({"ProtectHome": "tmpfs"}, "/opt/x/apply-monitoring.sh") == []
    assert "ProtectHome=tmpfs" in problems({"ProtectHome": "tmpfs"}, script)[0]
    assert "no mode" in problems({"TemporaryFileSystem": "/home"}, script)[0]
    assert "mode 1777" in problems({"TemporaryFileSystem": "/home:mode=1777"}, script)[0]
    assert "mode 0775" in problems({"TemporaryFileSystem": "/home:rw,mode=0775"}, script)[0]
    assert problems({"TemporaryFileSystem": "/var/tmp:mode=1777"}, script) == []


def test_receipt_fails_when_a_leftover_dropin_hides_home(ops):
    """The legacy 60-home-mode.conf on top of a unit without BindPaths (2026-12-14)."""
    systemd = FakeSystemd(str(ops.config.dir("requests")), ops.config.log_path)
    systemd.service["ProtectHome"] = "no"
    systemd.service["TemporaryFileSystem"] = "/home:mode=0755"
    check = hardening.check_sandbox_needed_paths(
        ops.config.model_copy(update={"monitoring_script": _SCRIPT}),
        "hardshell-opsd.service",
        systemd,
    )
    assert check.ok is False
    for path in (_SCRIPT, hardening.RUNNER_DIR):
        assert f"{path} is hidden by TemporaryFileSystem=/home:mode=0755" in check.detail
    # The probe saying "trusted" does not rescue the receipt.
    receipt = _receipt(ops, systemd=systemd)
    assert _statuses(receipt)["sandbox_needed_paths"] == "fail" and receipt["result"] == "fail"


def test_receipt_fails_when_the_hiding_properties_cannot_be_read(ops):
    def failing(argv):
        return 1, ""

    check = hardening.check_sandbox_needed_paths(ops.config, "hardshell-opsd.service", failing)
    assert check.ok is False and "systemctl show TemporaryFileSystem failed" in check.detail


_SCRIPT = "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh"


@pytest.mark.parametrize(
    ("props", "hidden"),
    [
        ({"ProtectHome": "read-only"}, []),
        ({"ProtectHome": "no"}, []),
        ({"ProtectHome": "yes"}, ["script", "runner"]),
        ({"ProtectHome": "tmpfs"}, ["script", "runner"]),
        ({"TemporaryFileSystem": "/home"}, ["script", "runner"]),
        ({"TemporaryFileSystem": "/var/tmp:mode=0755 /home/shugo:ro"}, ["script"]),
        (
            {"ProtectHome": "tmpfs", "BindPaths": "/home/shugo/hardshell:/home/shugo/hardshell"},
            ["runner"],
        ),
        (
            {
                "TemporaryFileSystem": "/home:mode=0755",
                "BindPaths": "-/home/shugo/hardshell:/home/shugo/hardshell:rbind",
                "BindReadOnlyPaths": "/home/runner-user/actions-runner",
            },
            [],
        ),
        # A bind above the tmpfs is covered by it again.
        ({"TemporaryFileSystem": "/home/shugo", "BindPaths": "/home:/home:rbind"}, ["script"]),
        # Bound somewhere else: the needed path itself stays empty.
        ({"TemporaryFileSystem": "/home", "BindPaths": "/home:/mnt/home"}, ["script", "runner"]),
    ],
)
def test_hidden_path_problems(props, hidden):
    paths = {"script": _SCRIPT, "runner": hardening.RUNNER_DIR}
    problems = hardening.hidden_path_problems(props, list(paths.values()))
    assert [p.split(" is hidden by ")[0] for p in problems] == [paths[h] for h in hidden]


def test_the_needed_runner_dir_is_the_one_runner_prune_and_the_unit_use():
    helper = (ROOT / "operations" / "opsd" / "opsd-runner-prune.sh").read_text()
    assert f'RUNNER_DIR="${{OPSD_RUNNER_DIR:-{hardening.RUNNER_DIR}}}"' in helper
    assert f"-{hardening.RUNNER_DIR}" in SERVICE.read_text()


def test_script_chain_report_uses_the_runners_own_check(ops):
    path = ops.root / "etc" / "opsd.json"
    path.write_text(ops.config.model_dump_json())
    path.chmod(0o644)
    good = hardening.script_chain_report(path, trusted_uids=(UID,), ceiling=ops.root)
    assert good["trusted"] is True and good["untrusted"] is None
    ops.root.chmod(0o1777)
    try:
        bad = hardening.script_chain_report(path, trusted_uids=(UID,), ceiling=ops.root)
    finally:
        ops.root.chmod(0o755)
    assert bad["trusted"] is False
    assert bad["untrusted"]["why"] == "world_writable"
    assert bad["untrusted"]["path"] == str(ops.root)


def test_check_script_chain_command_refuses_an_untrusted_config(ops):
    path = ops.root / "etc" / "opsd.json"
    path.write_text(ops.config.model_dump_json())
    path.chmod(0o644)
    result = CliRunner().invoke(app, ["opsd", "check-script-chain", "--config", str(path)])
    assert result.exit_code == 78  # owned by this non-root uid, so not a trusted config


def test_a_sticky_world_writable_parent_is_still_untrusted(tmp_path):
    """Regression for the ProtectHome=tmpfs sandbox: /home was a 1777 tmpfs there.

    The trust check must NOT be relaxed to accept it. Sticky stops other users deleting
    entries, but anyone can still create entries in it, so it is never a trusted parent.
    """
    base = tmp_path.resolve()
    script = _script_in(base)
    base.chmod(0o1777)
    try:
        fault = runner.untrusted_component(str(script), {UID}, ceiling=base)
        message = runner.unsafe_script_chain(str(script), {UID}, ceiling=base)
    finally:
        base.chmod(0o755)
    assert fault is not None
    assert fault[1] == {
        "path": str(base),
        "owner_uid": UID,
        "mode": 0o1777,
        "why": "world_writable",
    }
    assert message is not None and "group- or world-writable" in message
    # The same directory without the world-writable bit is trusted again.
    assert runner.untrusted_component(str(script), {UID}, ceiling=base) is None


def test_the_service_unit_keeps_home_the_real_read_only_directory():
    text = SERVICE.read_text()
    lines = [ln.strip() for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    assert "ProtectHome=read-only" in lines
    # tmpfs (mode 1777) is what made the trust check refuse /home on every run.
    assert not any(ln.startswith("ProtectHome=") and ln != "ProtectHome=read-only" for ln in lines)
    assert not any(ln.startswith(("TemporaryFileSystem=", "BindPaths=")) for ln in lines)
    writable = " ".join(ln for ln in lines if ln.startswith("ReadWritePaths="))
    assert "-/home/shugo/hardshell" in writable and "-/home/shugo/services" in writable


def test_the_service_unit_lets_the_resource_guard_read_proc():
    """ProcSubset=pid hides /proc/loadavg and /proc/meminfo: every guarded verb would defer."""
    lines = [ln.strip() for ln in SERVICE.read_text().splitlines()]
    assert "ProcSubset=pid" not in lines
    assert "ProtectProc=invisible" in lines and "ProtectKernelTunables=yes" in lines


def test_the_service_unit_is_a_bounded_root_oneshot():
    text = SERVICE.read_text()
    assert "Type=oneshot" in text and "User=root" in text
    assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text
    assert "IPAddressDeny=any" in text and "IPAddressAllow=127.0.0.1" in text
    assert "RestrictAddressFamilies=AF_UNIX AF_INET\n" in text
    # No [Install] section: only the path unit and the timer can start it.
    assert not any(line.strip() == "[Install]" for line in text.splitlines())
    exec_start = next(ln for ln in text.splitlines() if ln.startswith("ExecStart="))
    assert exec_start == (
        "ExecStart=/opt/hardshell-executor/venv/bin/hardshell opsd run-once "
        "--config /etc/hardshell-opsd/opsd.json"
    )
    caps = next(ln for ln in text.splitlines() if ln.startswith("CapabilityBoundingSet="))
    for forbidden in (
        "SYS_ADMIN",
        "NET_ADMIN",
        "SYS_MODULE",
        "SYS_PTRACE",
        "CHOWN",
        "NET_RAW",
    ):
        assert forbidden not in caps
    assert "CAP_KILL" in caps  # killpg on timeout must work for children that changed uid
    assert "StartLimitIntervalSec=0" in text  # a flood must not wedge the unit


def test_path_and_timer_units_trigger_the_service_and_are_not_self_enabling():
    path = PATH_UNIT.read_text()
    assert "PathChanged=/var/spool/hardshell-ops/requests" in path
    assert "Unit=hardshell-opsd.service" in path and "TriggerLimitBurst=6" in path
    assert "TriggerLimitIntervalSec=60s" in path
    timer = TIMER.read_text()
    assert "OnBootSec=" in timer and "Unit=hardshell-opsd.service" in timer


def test_group_and_spool_modes_match_the_design():
    assert "RESULTS_MODE = 0o2750" in Path(hardening.__file__).read_text()
    assert SYSUSERS.read_text().count("g hardshell-ops-req -") == 1
    assert "m orca-control" not in SYSUSERS.read_text()  # never implicit
    rules = {
        line.split()[1]: line.split()
        for line in TMPFILES.read_text().splitlines()
        if line.startswith("d ")
    }
    spool = "/var/spool/hardshell-ops"
    assert rules[f"{spool}/requests"][2:5] == ["1730", "root", "hardshell-ops-req"]
    assert rules[f"{spool}/results"][2:5] == ["2750", "root", "hardshell-ops-req"]
    for name in ("work", "done", "rejected", "quarantine"):
        assert rules[f"{spool}/{name}"][2:5] == ["0700", "root", "root"]
    assert rules[f"{spool}/work"][5] == "-"  # in-flight files never age out
    assert rules["/var/lib/hardshell-opsd"][2] == "0700"


TRIGGERS = ("hardshell-opsd.path", "hardshell-opsd.timer", "hardshell-autoremediate.timer")


def _fake_systemctl(
    bin_dir: Path, installed: tuple = (), active: tuple = (), enabled: tuple = ()
) -> str:
    """A read-only stand-in so the installer never sees this host's units. Returns a PATH."""
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "systemctl"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        'verb="$1"; unit="${@: -1}"\n'
        'case "$verb" in\n'
        f'  cat) [[ " {" ".join(installed)} " == *" $unit "* ]] ;;\n'
        f'  is-active) [[ " {" ".join(active)} " == *" $unit "* ]] ;;\n'
        f'  is-enabled) [[ " {" ".join(enabled)} " == *" $unit "* ]] ;;\n'
        "  *) exit 99 ;;\n"
        "esac\n"
    )
    fake.chmod(0o755)
    return f"{bin_dir}{os.pathsep}{os.environ['PATH']}"


def _install(
    *flags: str, dropin_dir: Path | None = None, **units: tuple
) -> subprocess.CompletedProcess:
    # Always --dry-run: it only prints; it cannot touch this host. The unit's drop-in dir
    # is redirected too, so a drop-in on this host does not change the output.
    with tempfile.TemporaryDirectory(prefix="ho-bin-") as tmp:
        return subprocess.run(
            ["bash", str(INSTALL), "--dry-run", *flags],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "PATH": _fake_systemctl(Path(tmp) / "bin", **units),
                "OPSD_INSTALL_UNIT_DROPIN_DIR": str(dropin_dir or Path(tmp) / "none.d"),
            },
        )


def _commands(out: subprocess.CompletedProcess) -> list[str]:
    assert out.returncode == 0, out.stderr
    return [
        line.removeprefix("[dry-run] ")
        for line in out.stdout.splitlines()
        if line.startswith("[dry-run] ")
    ]


@pytest.mark.parametrize("flags", [(), ("--enable-queue",)])
def test_installer_stops_the_triggers_before_rewriting_and_starts_them_after_reload(flags):
    cmds = _commands(_install(*flags, installed=TRIGGERS, active=TRIGGERS, enabled=TRIGGERS))
    stops = [cmds.index(f"systemctl stop {unit}") for unit in TRIGGERS]
    writes = [i for i, c in enumerate(cmds) if c.startswith(("install ", "systemd-"))]
    wait = next(i for i, c in enumerate(cmds) if c.startswith("wait: until hardshell-opsd.service"))
    assert max(stops) < wait < min(writes)
    last_reload = max(i for i, c in enumerate(cmds) if c == "systemctl daemon-reload")
    assert max(writes) < last_reload
    if flags:
        starts = [
            cmds.index("systemctl enable --now hardshell-opsd.path hardshell-opsd.timer"),
            cmds.index("systemctl enable --now hardshell-autoremediate.timer"),
        ]
    else:
        starts = [cmds.index("systemctl start " + " ".join(TRIGGERS))]
        assert not any(c.startswith("systemctl enable") for c in cmds)
    assert last_reload < min(starts)
    assert not any("stop hardshell-opsd.service" in c for c in cmds)  # never cut a run


def test_installer_restores_only_what_was_active_or_enabled():
    out = _install(
        installed=TRIGGERS,
        active=("hardshell-opsd.path",),
        enabled=("hardshell-opsd.timer",),
    )
    cmds = _commands(out)
    assert "systemctl stop hardshell-autoremediate.timer" in cmds
    assert "systemctl start hardshell-opsd.path hardshell-opsd.timer" in cmds
    assert "triggers were started again" in out.stdout
    stopped = _commands(_install(installed=TRIGGERS))
    assert "systemctl stop hardshell-opsd.path" in stopped
    assert not any(c.startswith("systemctl start") for c in stopped)


def test_installer_skips_triggers_that_are_not_installed():
    cmds = _commands(_install(installed=TRIGGERS[:2]))
    assert "systemctl stop hardshell-opsd.timer" in cmds
    assert "systemctl stop hardshell-autoremediate.timer" not in cmds
    assert not any(c.startswith("systemctl stop") for c in _commands(_install()))


@pytest.mark.parametrize(("busy_polls", "code"), [(2, 0), (10_000, 1)])
def test_installer_waits_for_a_running_runner_and_gives_up_in_the_end(tmp_path, busy_polls, code):
    function = re.search(r"^wait_for_runner\(\) \{$.*?^\}$", INSTALL.read_text(), re.M | re.S)
    assert function
    count = tmp_path / "count"
    script = (
        "set -euo pipefail\n"
        "DRY_RUN=0 UNIT_NAME=hardshell-opsd.service\n"
        "RUNNER_WAIT_SECONDS=20 RUNNER_POLL_SECONDS=5\n"
        f"sleep() {{ echo >>{count}; }}\n"
        "systemctl() {\n"
        f"  if [[ -e {count} && $(wc -l <{count}) -ge {busy_polls} ]]; then\n"
        "    echo inactive; return 3\n"
        "  fi\n"
        "  echo activating; return 3\n"
        "}\n"
        f"{function.group(0)}\nwait_for_runner\n"
    )
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert out.returncode == code, out.stderr
    assert len(count.read_text().splitlines()) == min(busy_polls, 4)
    assert ("still activating after 20s" in out.stderr) is bool(code)


def test_installer_ships_inert_and_enables_only_with_its_own_flag():
    plain = _install()
    assert plain.returncode == 0, plain.stderr
    assert "systemctl enable" not in plain.stdout and "systemctl start" not in plain.stdout
    assert "NOT enabled or started" in plain.stdout
    assert "usermod -aG hardshell-ops-req orca-control" in plain.stdout
    assert "chattr +a /var/log/hardshell-opsd/opsd.jsonl" in plain.stdout
    assert "Rollback:" in plain.stdout and "hardshell-opsd.path" in plain.stdout
    assert "shugo" not in plain.stdout.split("Rollback:")[0].replace("/home/shugo", "")
    enabled = _install("--enable-queue")
    assert enabled.returncode == 0, enabled.stderr
    assert "systemctl enable --now hardshell-opsd.path hardshell-opsd.timer" in enabled.stdout
    assert enabled.stdout.index("--disabled") < enabled.stdout.index("systemctl enable")


def test_installer_verify_prints_the_checks_and_the_right_receipt_flag():
    inert = _install("--verify")
    assert inert.returncode == 0, inert.stderr
    assert "systemd-analyze security" not in inert.stderr
    assert "hardening-receipt" in inert.stdout and "--disabled" in inert.stdout
    assert "NOT enabled and NOT active (inert)" in inert.stdout
    live = _install("--verify", "--enable-queue")
    assert "--enabled" in live.stdout and "enabled and active" in live.stdout
    assert _install("--verify", "--threshold", "nope").returncode == 64
    assert _install("--bogus").returncode == 64


# ------------------------------------------------- review fixes (PR #82 findings)
def _audit_records(ops: Setup) -> list[dict]:
    lines = ops.config.log_path.read_text().splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_age_comes_from_the_real_ctime_before_the_claim_rename(ops):
    # Real file ctime and the real clock: no fake offset. The claim rename bumps ctime,
    # so measuring after it would always give an age of about zero.
    ops.config = ops.config.model_copy(update={"max_request_age_seconds": 1})
    fresh = ops.request()
    ops.daemon().run_once()
    assert ops.result(fresh)["outcome"] == "ok"
    stale = ops.request()
    time.sleep(1.6)
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1
    assert ops.result(stale)["reason"] == "expired" and ops.where(stale) == "rejected"


def test_a_file_replaced_between_stat_and_claim_is_quarantined(ops):
    request_id = ops.request()
    daemon = ops.daemon()
    real_lstat = os.lstat
    other = ops.root / "other.json"
    other.write_text("{}")

    def lstat(path, *args, **kwargs):
        # The first stat of the request (before the rename) sees a different inode.
        if str(path).endswith(f"{request_id}.json") and "requests" in str(path):
            return real_lstat(other)
        return real_lstat(path, *args, **kwargs)

    runner.os.lstat = lstat
    try:
        daemon.run_once()
    finally:
        runner.os.lstat = real_lstat
    assert ops.exec.calls == []
    assert ops.result(request_id)["reason"] == "replaced_during_claim"


def test_apply_monitoring_refuses_a_script_below_a_writable_parent(ops):
    tree = ops.root / "tree"
    tree.mkdir()
    tree.chmod(0o755)
    script = tree / "apply-monitoring.sh"
    shutil.move(ops.config.monitoring_script, script)
    ops.config = make_config(ops.root, monitoring_script=str(script))
    ops.request("apply-monitoring", ())
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1  # a clean chain runs
    tree.chmod(0o775)  # group-writable parent: whoever has the group can swap the script
    refused = ops.request("apply-monitoring", ())
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1
    assert ops.result(refused)["reason"] == "script_path_untrusted"
    assert ops.result(refused)["untrusted"] == {
        "path": str(tree),
        "owner_uid": UID,
        "mode": 0o775,
        "why": "group_writable",
    }
    refusals = [r for r in _audit_records(ops) if r["event"] == "opsd.script_untrusted"]
    assert refusals and refusals[-1]["untrusted"]["why"] == "group_writable"
    tree.chmod(0o755)
    ops.root.chmod(0o777)  # the whole chain up to the ceiling is checked, not just the parent
    try:
        again = ops.request("apply-monitoring", ())
        ops.daemon().run_once()
    finally:
        ops.root.chmod(0o755)
    assert ops.result(again)["reason"] == "script_path_untrusted"
    assert ops.result(again)["untrusted"]["why"] == "world_writable"
    assert ops.result(again)["untrusted"]["path"] == str(ops.root)
    assert len(ops.exec.calls) == 1


def test_script_chain_check_walks_to_root_and_checks_owners(ops):
    script = ops.config.monitoring_script
    assert runner.unsafe_script_chain(script, {UID}, ceiling=ops.root) is None
    assert "not trusted" in runner.unsafe_script_chain(script, {UID + 1}, ceiling=ops.root)
    # Default ceiling is "/": the sticky, world-writable temp dir above the tree is refused.
    if os.stat(tempfile.gettempdir()).st_mode & 0o002:
        assert "writable" in (runner.unsafe_script_chain(script, {UID, 0}) or "")


def _script_in(base: Path, *parts: str) -> Path:
    """A script under ``base/tree``: the tree is the first directory the check reads."""
    tree = base / "tree"
    tree.mkdir(exist_ok=True)
    tree.chmod(0o755)
    script = tree / "apply-monitoring.sh"
    script.write_text("#!/bin/sh\n")
    return script


def test_untrusted_clean_chain_names_nothing(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    script = _script_in(base)
    assert runner.untrusted_component(str(script), {UID}, ceiling=base) is None


def test_untrusted_names_owner_when_a_directory_is_foreign(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    script = _script_in(base)
    message, untrusted = runner.untrusted_component(str(script), {UID + 1}, ceiling=base)
    assert "not trusted" in message
    assert untrusted == {
        "path": str(base / "tree"),
        "owner_uid": UID,
        "mode": 0o755,
        "why": "owner",
    }


def test_untrusted_names_group_writable_directory(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    script = _script_in(base)
    (base / "tree").chmod(0o775)
    message, untrusted = runner.untrusted_component(str(script), {UID}, ceiling=base)
    assert "group- or world-writable" in message
    assert untrusted == {
        "path": str(base / "tree"),
        "owner_uid": UID,
        "mode": 0o775,
        "why": "group_writable",
    }


def test_untrusted_names_world_writable_directory(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    script = _script_in(base)
    (base / "tree").chmod(0o757)
    _, untrusted = runner.untrusted_component(str(script), {UID}, ceiling=base)
    assert untrusted == {
        "path": str(base / "tree"),
        "owner_uid": UID,
        "mode": 0o757,
        "why": "world_writable",
    }


def test_untrusted_names_missing_directory_as_not_found(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    script = base / "missing" / "apply-monitoring.sh"
    message, untrusted = runner.untrusted_component(str(script), {UID}, ceiling=base)
    assert "cannot be inspected" in message
    assert untrusted == {
        "path": str(base / "missing"),
        "owner_uid": None,
        "mode": None,
        "why": "not_found",
    }


def test_untrusted_symlink_has_no_structured_field(tmp_path):
    base = tmp_path.resolve()
    base.chmod(0o755)
    target = _script_in(base)
    link = base / "link.sh"
    link.symlink_to(target)
    message, untrusted = runner.untrusted_component(str(link), {UID}, ceiling=base)
    assert "symlink" in message
    assert untrusted is None


def test_untrusted_field_is_bounded_to_300_chars():
    long_path = Path("/" + "a" * 500)
    assert len(runner._untrusted(long_path, 0, 0o755, "owner")["path"]) < 300


def test_a_junk_flood_is_bounded_per_run_and_oversize_files_are_deleted(ops):
    ops.config = make_config(ops.root, max_files_per_run=5)
    for _ in range(30):
        ops.put(new_name(), b"{" + b" " * 8192 + b"}")
    summary = ops.daemon().run_once()
    assert summary.counts["rejected"] == 5 and summary.stopped_by == "claim_budget"
    assert summary.pending == 25 and ops.exec.calls == []
    # Oversize files are deleted, not kept; size and name are in the audit log only.
    assert os.listdir(ops.config.dir("rejected")) == []
    assert os.listdir(ops.config.dir("work")) == []
    records = [r for r in _audit_records(ops) if r["event"] == "opsd.rejected"]
    assert len(records) == 5 and all(r["size"] == 8194 and r["file"] for r in records)
    assert "hardshell_opsd_requests_pending 25" in ops.pushes[-1][0]


def test_every_claim_counts_against_the_budget_even_when_it_vanishes(ops):
    ops.config = make_config(ops.root, max_files_per_run=3)
    ids = [ops.request() for _ in range(6)]
    daemon = ops.daemon()
    real_claim = daemon._claim
    seen = []

    def claim(name, summary):
        seen.append(name)
        return None  # every file "taken back" by its requester

    daemon._claim = claim
    summary = daemon.run_once()
    assert len(seen) == 3 and summary.pending == 6
    assert real_claim and all(ops.where(i) == "requests" for i in ids)


def test_retained_rejected_quarantine_and_results_are_capped(ops):
    ops.config = make_config(
        ops.root, max_files_per_run=50, max_retained_per_dir=10, rate_limit_per_hour=60
    )
    for _ in range(25):
        ops.put(new_name(), b"{nope")
    for _ in range(15):
        os.mkfifo(ops.config.dir("requests") / new_name())
    ops.daemon().run_once()
    assert len(os.listdir(ops.config.dir("rejected"))) == 10
    assert len(os.listdir(ops.config.dir("quarantine"))) == 10
    assert len(os.listdir(ops.config.dir("results"))) == 10
    pruned = [r for r in _audit_records(ops) if r["event"] == "opsd.pruned"]
    assert {r["directory"] for r in pruned} >= {"rejected", "quarantine", "results"}


def test_run_stops_claiming_when_the_longest_verb_no_longer_fits(ops):
    clock = {"t": 0.0}
    ops.exec.on_call = lambda: clock.__setitem__("t", clock["t"] + 1000.0)
    ids = [ops.request() for _ in range(3)]
    summary = ops.daemon(monotonic=lambda: clock["t"]).run_once()
    # budget 2400 s; each claim needs 900 s (longest verb) + 60 s margin left: 2 fit.
    assert len(ops.exec.calls) == 2
    assert summary.stopped_by == "time_budget" and summary.pending == 1
    assert sorted(ops.where(i) for i in ids) == ["done", "done", "requests"]
    assert summary.exit_code == 0
    ops.exec.on_call = None
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 3


def test_run_budget_stays_below_the_unit_timeout():
    unit = SERVICE.read_text()
    assert "TimeoutStartSec=45min" in unit
    limit = OpsdConfig.model_fields["run_budget_seconds"]
    ceiling = next(m.le for m in limit.metadata if hasattr(m, "le"))
    longest = max(spec.timeout_seconds for spec in verbs.VERBS.values())
    assert ceiling + runner.TIME_MARGIN_SECONDS <= 45 * 60
    assert OpsdConfig().run_budget_seconds >= longest + runner.TIME_MARGIN_SECONDS


def test_a_second_run_exits_cleanly_while_one_holds_the_lock(ops, caplog):
    request_id = ops.request()
    holder = os.open(ops.config.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        with caplog.at_level(logging.INFO, logger="hardshell.opsd"):
            summary = ops.daemon().run_once()
    finally:
        os.close(holder)
    assert summary.stopped_by == "lock_held" and summary.exit_code == 0
    assert ops.exec.calls == [] and ops.where(request_id) == "requests"
    assert ops.pushes == []  # the holder owns the counters; this run touches no state
    assert "holds" in caplog.text
    ops.daemon().run_once()
    assert ops.result(request_id)["outcome"] == "ok"


def test_the_lock_is_released_after_every_run(ops):
    ops.daemon().run_once()
    probe = os.open(ops.config.lock_path, os.O_RDWR)
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(probe)


def test_a_refused_kill_is_logged_and_marked_not_swallowed(monkeypatch, caplog):
    FakePopen.instances, FakePopen.output, FakePopen.hang = [], b"partial", True

    def killpg(pgid, sig):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(os, "killpg", killpg)
    with caplog.at_level(logging.ERROR, logger="hardshell.opsd"):
        result = runner.SubprocessExecutor()(["/usr/local/sbin/hardshell-ops", "x"], 1)
    assert result.timed_out and result.kill_failed
    assert "killpg" in caplog.text and "Operation not permitted" in caplog.text


def test_timeout_kill_failed_is_reported_in_the_result(ops):
    ops.exec = FakeExec(exit_code=None, timed_out=True, kill_failed=True)
    request_id = ops.request("sync-hardshell", ())
    ops.daemon().run_once()
    result = ops.result(request_id)
    assert result["outcome"] == "timeout" and result["reason"] == "timeout_kill_failed"


def test_a_request_id_stays_unusable_after_its_result_is_gone(ops):
    ops.exec.exit_code = 1
    request_id = ops.request()
    ops.daemon().run_once()
    (ops.config.dir("results") / f"{request_id}.json").unlink()  # pruned or lost
    ops.put(f"{request_id}.json", good_body(verb="sync-hardshell", args=[]))
    ops.daemon().run_once()
    assert len(ops.exec.calls) == 1
    assert ops.result(request_id)["reason"] == "duplicate_id"
    ops.config.seen_path.write_text("{corrupt")
    other = ops.request()
    ops.daemon().run_once()
    assert ops.result(other)["reason"] == "seen_state_unavailable"
    assert len(ops.exec.calls) == 1


def test_the_requester_gets_a_short_tail_and_a_log_reference(ops):
    ops.exec.output = "noise " * 1000
    for verb, args, limit in (("apply-monitoring", (), 500), ("sync-hardshell", (), 500)):
        request_id = ops.request(verb, args)
        ops.daemon().run_once()
        result = ops.result(request_id)
        assert len(result["output_tail"]) <= limit and result["exit_code"] == 0
        assert result["log_ref"] == f"opsd.jsonl#id={request_id}"
    other = ops.request("timer-restart", ("hardshell-watch.timer",))
    ops.daemon().run_once()
    assert 500 < len(ops.result(other)["output_tail"]) <= 2000
    logged = [r for r in _audit_records(ops) if r["event"] == "opsd.result"]
    assert logged and all(len(r["output_tail"]) <= 2000 for r in logged)


LEGACY_DROPIN = "[Service]\nProtectHome=no\nTemporaryFileSystem=/home:mode=0755\n"


@pytest.mark.parametrize(
    "text",
    [LEGACY_DROPIN, "# added by hand\n\n" + LEGACY_DROPIN.replace("\n", "  \r\n")],
)
def test_installer_removes_the_legacy_home_dropin_before_the_reload(tmp_path, text):
    legacy = tmp_path / "60-home-mode.conf"
    legacy.write_text(text)
    cmds = _commands(_install(dropin_dir=tmp_path, installed=TRIGGERS, active=TRIGGERS))
    removal = cmds.index(f"rm -f -- {legacy}")
    assert cmds[removal + 1] == f"rmdir --ignore-fail-on-non-empty -- {tmp_path}"
    assert cmds[removal + 2] == "systemctl daemon-reload"
    assert cmds.index("systemctl stop hardshell-opsd.path") < removal
    assert legacy.exists()  # --dry-run changes nothing


@pytest.mark.parametrize(
    "text",
    [
        LEGACY_DROPIN + "BindPaths=/home/shugo/hardshell\n",
        LEGACY_DROPIN.replace("0755", "0700"),
        "[Service]\nTemporaryFileSystem=/home:mode=0755\n",
        "",
    ],
)
def test_installer_stops_on_an_unrecognised_home_dropin_before_changing_anything(tmp_path, text):
    legacy = tmp_path / "60-home-mode.conf"
    legacy.write_text(text)
    out = _install(dropin_dir=tmp_path, installed=TRIGGERS, active=TRIGGERS)
    assert out.returncode == 1
    assert f"refusing to install: {legacy} is not the known legacy drop-in" in out.stderr
    assert "[dry-run]" not in out.stdout


def test_installer_refuses_a_symlinked_home_dropin_and_ignores_other_dropins(tmp_path):
    (tmp_path / "70-other.conf").write_text("[Service]\nCPUQuota=10%\n")
    assert not any(c.startswith("rm ") for c in _commands(_install(dropin_dir=tmp_path)))
    (tmp_path / "real").write_text(LEGACY_DROPIN)
    (tmp_path / "60-home-mode.conf").symlink_to(tmp_path / "real")
    assert _install(dropin_dir=tmp_path).returncode == 1


def test_installer_checks_the_venv_and_prints_the_extra_rollback_steps():
    text = INSTALL.read_text()
    assert "check_venv" in text and "-perm /022" in text
    assert 'systemctl is-enabled --quiet "$TIMER_NAME"' in text
    plain = _install()
    rollback = plain.stdout.split("Rollback:")[1]
    assert "systemctl stop hardshell-opsd.service" in rollback
    assert "systemctl reset-failed 'hardshell-opsd.*'" in rollback
    verify = _install("--verify")
    assert "parents are root-owned" in verify.stdout and "up to /" in verify.stdout
    assert "INSIDE the unit's sandbox" in verify.stdout and "ProtectHome=tmpfs" in verify.stdout


# ------------------------------------------- sandboxed requester (--requester-unit)
DROPIN_SRC = SYSTEMD / "50-hardshell-ops-queue.conf"
DROPIN_PATH = "/etc/systemd/system/orca-server.service.d/50-hardshell-ops-queue.conf"


def test_requester_dropin_grants_only_the_requests_dir():
    assert DROPIN_SRC.read_text() == (
        "[Service]\nReadWritePaths=/var/spool/hardshell-ops/requests\n"
    )


def test_requester_unit_dry_run_installs_the_dropin_and_never_restarts():
    out = _install("--requester-unit", "orca-server.service")
    assert out.returncode == 0, out.stderr
    assert "[dry-run] install -m 0644 -o root -g root" in out.stdout
    assert DROPIN_PATH in out.stdout
    assert "[dry-run] systemctl daemon-reload" in out.stdout
    assert "[dry-run] systemctl restart" not in out.stdout
    assert "restart orca-server.service (not done here)" in out.stdout
    assert "/var/spool/hardshell-ops/results" not in DROPIN_SRC.read_text()


def test_requester_unit_rollback_removes_the_dropin():
    rollback = _install("--requester-unit", "orca-server.service").stdout.split("Rollback:")[1]
    assert f"sudo rm -f {DROPIN_PATH}" in rollback
    assert "sudo systemctl restart orca-server.service" in rollback
    assert "orca-server" not in _install().stdout


@pytest.mark.parametrize(
    "unit", ["../evil.service", "orca-server", "orca server.service", "-x.service"]
)
def test_requester_unit_name_is_validated_strictly(unit):
    assert _install("--requester-unit", unit).returncode == 64


def test_verify_reports_the_requester_unit_as_a_warning_only():
    without = _install("--verify")
    assert without.returncode == 0, without.stderr
    assert "warning: no --requester-unit given" in without.stdout
    with_unit = _install("--verify", "--requester-unit", "orca-server.service")
    assert with_unit.returncode == 0, with_unit.stderr
    assert "warning: no --requester-unit" not in with_unit.stdout
    assert (
        "[dry-run] check: systemctl show -p ReadWritePaths --value orca-server.service "
        "must list /var/spool/hardshell-ops/requests"
    ) in with_unit.stdout
