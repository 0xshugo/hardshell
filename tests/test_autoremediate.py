"""hardshell.opsq.autoremediate: triggers -> queue requests, results -> §3-4 reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from hardshell.opsq import autoremediate as ar
from hardshell.opsq.verbs import RESTART_CONTAINERS, parse_request

POSTIZ = RESTART_CONTAINERS[0]


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 12, 14, 4, 10, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.at


@pytest.fixture
def spool(tmp_path: Path) -> Path:
    for name in ("requests", "results"):
        (tmp_path / "spool" / name).mkdir(parents=True)
    return tmp_path / "spool"


def _report(tmp_path: Path, locations: list[tuple[str, str]]) -> Path:
    path = tmp_path / "daily-latest.json"
    findings = [{"id": f"CVE-{i}", "location": loc, "severity": sev} for i, (loc, sev) in
                enumerate(locations)]  # fmt: skip
    path.write_text(json.dumps({"summary": {}, "findings": findings}))
    return path


def _make(tmp_path: Path, spool: Path, **kw) -> ar.AutoRemediator:
    out: list[str] = []
    sent: list[str] = []
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    kw.setdefault("loops", lambda url: [])
    kw.setdefault("report", tmp_path / "missing.json")
    kw.setdefault("drift", lambda url: False)
    kw.setdefault("stop", lambda: False)
    r = ar.AutoRemediator(
        state_dir=state, spool_dir=spool, now=Clock(), out=out.append,
        notify=lambda text: sent.append(text) or True, **kw,
    )  # fmt: skip
    r.outputs = out  # type: ignore[attr-defined]
    r.sent = sent  # type: ignore[attr-defined]
    return r


def _requests(spool: Path) -> list[tuple[str, dict]]:
    out = []
    for path in sorted((spool / "requests").glob("*.json")):
        out.append((path.stem, parse_request(path.read_bytes()).as_dict()))
    return out


def _answer(spool: Path, request_id: str, outcome: str, reason: str, tail: str | None) -> None:
    (spool / "requests" / f"{request_id}.json").unlink()
    (spool / "results" / f"{request_id}.json").write_text(
        json.dumps(
            {
                "outcome": outcome,
                "reason": reason,
                "started_at": "2026-12-14T04:10:00+00:00",
                "output_tail": tail,
                "log_ref": f"opsd.jsonl#id={request_id}",
            }
        )
    )


LOOP = [{"alertname": "AppRestartLoop", "container": POSTIZ, "app": "orchestrator"}]


def test_firing_loop_requests_one_restart_per_day(tmp_path: Path, spool: Path) -> None:
    alerts = LOOP + [{"alertname": "AppRestartLoop", "container": "task-api", "app": "x"}]
    r = _make(tmp_path, spool, loops=lambda url: alerts)
    summary = r.run()
    reqs = _requests(spool)
    assert len(reqs) == 1
    assert reqs[0][1]["verb"] == "restart-container" and reqs[0][1]["args"] == [POSTIZ]
    assert "orchestrator" in reqs[0][1]["reason"]
    assert reqs[0][1]["requested_by"] == "orca-control"
    assert summary["requested"][0]["verb"] == "restart-container"
    r.run()  # still firing: no second request within 24 h
    assert len(_requests(spool)) == 1


def test_completion_report_after_a_verified_restart(tmp_path: Path, spool: Path) -> None:
    r = _make(tmp_path, spool, loops=lambda url: LOOP)
    r.run()
    ((request_id, _),) = _requests(spool)
    helper = {
        "verb": "restart-container", "container": POSTIZ, "ok": True, "stage": "verified",
        "before": "true healthy", "after_120s": "true healthy",
        "pm2_60s": [{"name": "orchestrator", "restarts": 0}],
        "pm2_120s": [{"name": "orchestrator", "restarts": 0}],
    }  # fmt: skip
    _answer(spool, request_id, "ok", "ok", "restarted\nREPORT " + json.dumps(helper) + "\n")
    r.loops = lambda url: []
    summary = r.run()
    assert summary["reported"] == [request_id]
    text = (tmp_path / "state" / "reports" / f"{request_id}.md").read_text()
    assert text.startswith(f"### ✅ 自動修復完了: {POSTIZ} をコンテナ単位で再起動")
    assert "（SOC-A / Tier 1）" in text
    assert "実行者: hardshell-opsd（verb: restart-container）" in text
    assert "pm2 restart_time（60 秒後 → 120 秒後）: orchestrator=0 → orchestrator=0" in text
    assert f"/var/log/hardshell-opsd/opsd.jsonl#id={request_id}" in text
    assert r.sent == [text] and text in r.outputs
    r.run()  # reported once only
    assert r.sent == [text]


def test_deferred_request_is_retried_next_cycle(tmp_path: Path, spool: Path) -> None:
    r = _make(tmp_path, spool, loops=lambda url: LOOP)
    r.run()
    ((request_id, _),) = _requests(spool)
    _answer(spool, request_id, "rejected", "deferred_resource_guard", None)
    r.run()
    assert "次の周期で再依頼する" in r.sent[0]
    reqs = _requests(spool)
    assert len(reqs) == 1 and reqs[0][0] != request_id  # a new request for the same target


def test_failed_verify_is_reported_and_not_retried(tmp_path: Path, spool: Path) -> None:
    r = _make(tmp_path, spool, loops=lambda url: LOOP)
    r.run()
    ((request_id, _),) = _requests(spool)
    tail = 'REPORT {"verb":"restart-container","ok":false,"stage":"verify_failed"}'
    _answer(spool, request_id, "failed", "exit_1", tail)
    r.run()
    assert r.sent[0].startswith(f"### ❌ 自動修復が完了しなかった: `restart-container {POSTIZ}`")
    assert "helper: verify_failed" in r.sent[0]
    assert "オーナー確認が必要" in r.sent[0]
    assert _requests(spool) == []
    r.now.at += timedelta(hours=24, minutes=1)  # type: ignore[attr-defined]
    r.run()
    assert len(_requests(spool)) == 1


def test_runner_prune_trigger_and_report(tmp_path: Path, spool: Path) -> None:
    report = _report(
        tmp_path,
        [
            ("home/runner-user/actions-runner/externals.2.338.0/node20/lib/x", "critical"),
            ("home/runner-user/actions-runner/externals.2.338.0/node24/lib/y", "high"),
            ("home/runner-user/actions-runner/externals.2.338.2/node24/lib/y", "high"),
            ("home/runner-user/actions-runner/_work/_update/externals/z", "high"),
            ("home/runner-user/actions-runner/_work/aoi-system/aoi-system/p", "critical"),
            ("/usr/lib/node_modules/npm/q", "critical"),
        ],
    )
    r = _make(tmp_path, spool, report=report)
    r.run()
    ((request_id, body),) = _requests(spool)
    assert body["verb"] == "runner-prune" and body["args"] == []
    assert "externals.2.338.0=2" in body["reason"]
    helper = {
        "verb": "runner-prune", "ok": True, "stage": "pruned",
        "current_externals": "externals.2.338.2", "service_before": "active",
        "service_after": "active", "backup": "/var/backups/hardshell/runner-prune-x.tar.gz",
        "backup_keep_days": 7, "bytes": 412_000_000,
        "removed": ["externals.2.338.0", "_work/_update"], "failed": [],
    }  # fmt: skip
    _answer(spool, request_id, "ok", "ok", "REPORT " + json.dumps(helper))
    r.run()
    text = r.sent[0]
    assert text.startswith("### ✅ 自動修復完了: runner の古いディレクトリを削除（SOC-A / Tier 1）")
    assert "対象 cluster: runner:externals.2.338.0, runner:_work/_update" in text
    assert "現行 externals → externals.2.338.2（symlink）" in text
    assert "runner サービス: active → active" in text
    # 2 findings in externals.2.338.0 + 1 in _update; current externals and _work/<repo> excluded.
    assert "解消見込み: 3 件（C1 / H2）" in text
    assert "runner-prune-x.tar.gz`（7 日保持）" in text
    r.run()  # the same report is not looked at twice
    assert _requests(spool) == []


def test_runner_prune_not_requested_for_current_dirs_only(tmp_path: Path, spool: Path) -> None:
    report = _report(
        tmp_path,
        [
            ("home/runner-user/actions-runner/externals.2.338.2/node24/lib/y", "high"),
            ("home/runner-user/actions-runner/_work/__externals__/node20/lib", "high"),
        ],
    )
    _make(tmp_path, spool, report=report).run()
    assert _requests(spool) == []


PRUNABLE = [("home/runner-user/actions-runner/_work/_update/x", "high")]


@pytest.mark.parametrize(
    "reason", ["deferred_resource_guard", "stop_switch", "rate_limit_exceeded"]
)
def test_deferred_prune_is_retried_on_the_same_report(
    tmp_path: Path, spool: Path, reason: str
) -> None:
    r = _make(tmp_path, spool, report=_report(tmp_path, PRUNABLE))
    r.run()
    ((request_id, _),) = _requests(spool)
    _answer(spool, request_id, "rejected", reason, None)
    r.run()  # same daily report, nothing ran: ask again
    reqs = _requests(spool)
    assert len(reqs) == 1 and reqs[0][0] != request_id
    assert reqs[0][1]["verb"] == "runner-prune"


def test_prune_report_is_kept_when_submission_fails(
    tmp_path: Path, spool: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = _make(tmp_path, spool, report=_report(tmp_path, PRUNABLE))

    def refuse(*args, **kwargs):
        raise ar.ClientError("spool_unwritable")

    monkeypatch.setattr(ar, "submit_request", refuse)
    summary = r.run()
    assert summary["errors"] and _requests(spool) == []
    monkeypatch.undo()
    r.run()
    assert [body["verb"] for _, body in _requests(spool)] == ["runner-prune"]


def test_nothing_to_prune_is_not_reported(tmp_path: Path, spool: Path) -> None:
    report = _report(tmp_path, [("home/runner-user/actions-runner/_work/_update/x", "high")])
    r = _make(tmp_path, spool, report=report)
    r.run()
    ((request_id, _),) = _requests(spool)
    _answer(spool, request_id, "ok", "ok", 'REPORT {"ok":true,"stage":"nothing_to_prune"}')
    summary = r.run()
    assert summary["reported"] == [] and r.sent == []


def test_dry_run_writes_nothing(tmp_path: Path, spool: Path) -> None:
    r = _make(tmp_path, spool, loops=lambda url: LOOP, dry_run=True)
    summary = r.run()
    assert summary["requested"] == [
        {"verb": "restart-container", "args": [POSTIZ], "dry_run": True}
    ]
    assert _requests(spool) == [] and not (tmp_path / "state" / "state.json").exists()


def test_prometheus_errors_are_reported_not_raised(tmp_path: Path, spool: Path) -> None:
    def broken(url: str) -> list[dict]:
        raise httpx.ConnectError("down")

    summary = _make(tmp_path, spool, loops=broken).run()
    assert summary["errors"] == ["prometheus: ConnectError"]


def test_firing_loops_queries_alerts() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.params["query"])
        body = {"data": {"result": [{"metric": {"container": POSTIZ, "app": "backend"}}]}}
        return httpx.Response(200, json=body)

    labels = ar.firing_loops("http://prom:9099/", transport=httpx.MockTransport(handler))
    assert labels == [{"container": POSTIZ, "app": "backend"}]
    assert seen == ['ALERTS{alertname="AppRestartLoop",alertstate="firing"}']


def test_parse_helper_report_takes_the_last_line() -> None:
    tail = 'x\nREPORT {"a": 1}\nREPORT {"a": 2}\n'
    assert ar.parse_helper_report(tail) == {"a": 2}
    assert ar.parse_helper_report("REPORT {broken") == {}
    assert ar.parse_helper_report(None) == {}


# ------------------------------------------------------------ install-wheel (wheel drift)
A, B, OLD = "a" * 40, "b" * 40, "0" * 40


def _version(tmp_path: Path, commit: str, **kw) -> Path:
    path = tmp_path / "version.json"
    wheel = {"code_drift": kw.pop("code_drift", True), "git_commit": OLD}
    body = {"git_commit": commit, "git_branch": "main", "git_dirty": False, **kw}
    path.write_text(json.dumps({**body, "executor_wheel": wheel}))
    return path


def _wheel(tmp_path: Path, spool: Path, **kw) -> ar.AutoRemediator:
    kw.setdefault("drift", lambda url: True)
    return _make(tmp_path, spool, version=tmp_path / "version.json", **kw)


def _wheel_tail(ok: bool, stage: str, commit: str) -> str:
    body = {"verb": "install-wheel", "ok": ok, "stage": stage, "git_commit": commit,
            "wheel_sha256": "c" * 64, "events_tick": "ok"}  # fmt: skip
    return "progress\nREPORT " + json.dumps(body) + "\n"


def _later(r: ar.AutoRemediator, **kw) -> None:
    r.now.at += timedelta(**kw)  # type: ignore[attr-defined]


def test_wheel_drift_requests_install_wheel_once_and_reports(tmp_path: Path, spool: Path) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)
    r.run()
    ((request_id, body),) = _requests(spool)
    assert body["verb"] == "install-wheel" and body["args"] == []
    assert body["requested_by"] == "orca-control"
    _later(r, hours=2)
    r.run()  # still waiting for the result
    assert len(_requests(spool)) == 1
    _answer(spool, request_id, "ok", "ok", _wheel_tail(True, "installed", A))
    r.run()
    text = r.sent[0]
    assert text.startswith("### ✅ 自動修復完了: executor の venv を本番ツリーのコードに更新")
    assert f"venv の commit: {OLD} → {A}" in text
    assert "hardshell-opsd（verb: install-wheel）" in text
    _later(r, days=2)
    r.run()  # the metric still says 1: the same commit is never installed twice
    assert _requests(spool) == [] and len(r.sent) == 1


def test_wheel_failure_is_reported_and_not_retried_until_the_commit_changes(
    tmp_path: Path, spool: Path
) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)
    r.run()
    ((request_id, _),) = _requests(spool)
    _answer(spool, request_id, "failed", "exit_1", _wheel_tail(False, "build_failed", A))
    r.run()
    assert r.sent[0].startswith("### ❌ 自動修復が完了しなかった: `install-wheel`")
    assert "helper: build_failed" in r.sent[0] and "commit が変わるまで" in r.sent[0]
    for _ in range(3):
        _later(r, days=1, minutes=1)
        r.run()
    assert _requests(spool) == [] and len(r.sent) == 1
    _version(tmp_path, B)
    r.run()
    assert [body["verb"] for _, body in _requests(spool)] == ["install-wheel"]


def test_wheel_commit_that_was_really_built_is_spent_too(tmp_path: Path, spool: Path) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)
    r.run()
    ((request_id, _),) = _requests(spool)
    # auto-sync moved the tree to B after version.json was written.
    _answer(spool, request_id, "failed", "exit_1", _wheel_tail(False, "build_failed", B))
    _version(tmp_path, B)
    _later(r, hours=1)
    r.run()
    assert len(r.sent) == 1 and _requests(spool) == []


def test_stop_switch_blocks_install_wheel_and_spends_nothing(tmp_path: Path, spool: Path) -> None:
    _version(tmp_path, A)
    stopped = [True]
    r = _wheel(tmp_path, spool, stop=lambda: stopped[0])
    r.run()
    assert _requests(spool) == []
    stopped[0] = False
    r.run()
    assert len(_requests(spool)) == 1


@pytest.mark.parametrize(
    "reason", ["stop_switch", "deferred_resource_guard", "rate_limit_exceeded", "cooldown"]
)
def test_install_wheel_that_did_not_run_is_asked_again_after_the_cooldown(
    tmp_path: Path, spool: Path, reason: str
) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)
    r.run()
    ((request_id, _),) = _requests(spool)
    _answer(spool, request_id, "rejected", reason, None)
    r.run()
    assert _requests(spool) == []
    assert "何も実行していない" in r.sent[0]
    _later(r, minutes=36)
    r.run()
    assert len(_requests(spool)) == 1


@pytest.mark.parametrize(
    "tree",
    [{"git_dirty": True}, {"git_dirty": None}, {"git_branch": "fix"}, {"code_drift": False}],
)
def test_install_wheel_waits_for_a_clean_main_that_drifts(
    tmp_path: Path, spool: Path, tree: dict
) -> None:
    _version(tmp_path, A, **tree)
    r = _wheel(tmp_path, spool)
    r.run()
    assert _requests(spool) == []
    _version(tmp_path, A)
    r.run()  # the commit was not spent while waiting
    assert len(_requests(spool)) == 1


def test_no_install_wheel_without_drift_or_a_readable_version(tmp_path: Path, spool: Path) -> None:
    r = _wheel(tmp_path, spool)
    assert r.run()["errors"] == ["wheel drift: FileNotFoundError"]
    _version(tmp_path, A)
    r.drift = lambda url: False
    assert r.run()["errors"] == []
    assert _requests(spool) == []


def test_install_wheel_submission_failure_does_not_spend_the_commit(
    tmp_path: Path, spool: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)

    def refuse(*args, **kwargs):
        raise ar.ClientError("spool_unwritable")

    monkeypatch.setattr(ar, "submit_request", refuse)
    assert r.run()["errors"] == ["install-wheel: spool_unwritable"]
    monkeypatch.undo()
    r.run()
    assert len(_requests(spool)) == 1


def test_install_wheel_is_not_requested_when_the_state_cannot_be_saved(
    tmp_path: Path, spool: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _version(tmp_path, A)
    r = _wheel(tmp_path, spool)

    def full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(ar, "_save_state", full)
    with pytest.raises(OSError):
        r.run()
    assert _requests(spool) == []


def test_wheel_drift_queries_the_metric() -> None:
    seen: list[str] = []
    result: list[dict] = [{"metric": {}, "value": [0, "1"]}]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.params["query"])
        return httpx.Response(200, json={"data": {"result": result}})

    transport = httpx.MockTransport(handler)
    assert ar.wheel_drift("http://prom:9099", transport=transport) is True
    result.clear()
    assert ar.wheel_drift("http://prom:9099", transport=transport) is False
    assert seen == ["hardshell_executor_wheel_code_drift == 1"] * 2
