"""Turn owner-approved triggers into ops-queue requests, and results into §3-4 reports.

Runs as ``orca-control`` (the queue's only requester) from ``hardshell-autoremediate.timer``.
It never runs anything itself: it writes requests that ``hardshell-opsd`` validates and
runs as root, then reads their results. The triggers are the ones the owner approved
(SOC design §3-1, SOC-A; the first two on 2026-12-13, the third on 2026-12-27):

- ``AppRestartLoop`` firing in Prometheus for an allow-listed container ->
  ``restart-container <container>`` (§1-1 P3);
- the latest daily report still has findings in stale runner directories
  (``_work/_update``, ``_work/__externals__/node16``, or two or more ``externals.<v>``) ->
  ``runner-prune``;
- ``hardshell_executor_wheel_code_drift == 1`` (the executor venv runs older code than the
  production tree, the condition of ``HardshellExecutorWheelDrift``) -> ``install-wheel``,
  at most one run per production commit.

Guards here are mostly courtesy (one request per cluster per 24 h, retry after a deferral);
the binding ones (Stop Switch, hourly cap, per-verb cooldown, resource guard) are enforced
by the root runner. Only the one-run-per-commit rule of ``install-wheel`` lives here: the
runner's own cooldown for that verb is 30 minutes.

Every finished request yields one report: a :class:`CompletionReport` when it worked, a
failure notice otherwise. Reports go to ``<state>/reports/<id>.md``, stdout (the journal)
and, if a webhook is configured, Discord.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from hardshell.eventcore.stopswitch import stop_engaged
from hardshell.opsq.client import ClientError, ResultNotFoundError, read_result, submit_request
from hardshell.opsq.verbs import (
    DAY_SECONDS,
    INSTALL_WHEEL_COOLDOWN,
    RESTART_CONTAINERS,
    build_request,
)
from hardshell.remediate.actions import RemediationTier
from hardshell.remediate.report import Check, CompletionReport

STATE_SCHEMA = "hardshell.autoremediate/v1"
DEFAULT_STATE_DIR = Path("/var/lib/hardshell-autoremediate")
DEFAULT_REPORT = Path("/var/lib/hardshell-shared/daily-latest.json")
DEFAULT_VERSION = Path("/var/lib/hardshell-shared/version.json")
DEFAULT_PROMETHEUS = "http://127.0.0.1:9099"
WEBHOOK_ENV = "HARDSHELL_AUTOREMEDIATE_DISCORD_WEBHOOK"
REQUESTER = "orca-control"
LOOP_ALERT = "AppRestartLoop"
WHEEL_VERB = "install-wheel"
WHEEL_METRIC = "hardshell_executor_wheel_code_drift"
# Wait a little past the runner's own cooldown, which counts from its start, not our request.
WHEEL_RETRY_SECONDS = INSTALL_WHEEL_COOLDOWN + 300
WHEEL_COMMITS_KEPT = 50
_COMMIT = re.compile(r"[0-9a-f]{40}")
# Outcomes after which the same cluster may be requested again on the next cycle: nothing
# ran (deferred, stopped, rate limited, expired). A run that happened keeps its 24 h.
RETRY_REASONS = frozenset(
    {"deferred_resource_guard", "stop_switch", "rate_limit_exceeded", "expired", "exit_75"}
)
# Locations (as the scanners report them, without a leading slash) in prunable runner dirs.
_RUNNER_ROOT = re.compile(
    r"actions-runner/(_work/_update|_work/__externals__/node(?:16|20)|externals\.\d[\d.]*)(?:/|$)"
)
_REPORT_LINE = re.compile(r"^REPORT (\{.*\})\s*$", re.M)


@dataclass
class RunnerEvidence:
    """Findings per prunable runner root in a daily report."""

    roots: dict[str, dict[str, int]] = field(default_factory=dict)

    def add(self, location: str, severity: str) -> None:
        match = _RUNNER_ROOT.search(location)
        if match is None:
            return
        counts = self.roots.setdefault(match.group(1), {"total": 0, "critical": 0, "high": 0})
        counts["total"] += 1
        if severity in ("critical", "high"):
            counts[severity] += 1

    def due(self) -> bool:
        """Something is certainly stale (node20 alone may still be in use: not a trigger)."""
        externals = [r for r in self.roots if r.startswith("externals.")]
        return (
            "_work/_update" in self.roots
            or "_work/__externals__/node16" in self.roots
            or len(externals) >= 2
        )


def runner_evidence(report: Path) -> RunnerEvidence:
    from hardshell.report_stream import read_report

    def add(sink: RunnerEvidence, item: object) -> None:
        if isinstance(item, dict):
            location = str(item.get("location") or "")
            sink.add(location.lstrip("/"), str(item.get("severity") or "").lower())

    _, evidence = read_report(report, RunnerEvidence, add)
    return evidence


def _query(prometheus: str, query: str, transport: httpx.BaseTransport | None) -> list[dict]:
    with httpx.Client(timeout=10, transport=transport) as client:
        resp = client.get(f"{prometheus.rstrip('/')}/api/v1/query", params={"query": query})
        resp.raise_for_status()
        data = resp.json()
    return data.get("data", {}).get("result", [])


def firing_loops(prometheus: str, *, transport: httpx.BaseTransport | None = None) -> list[dict]:
    """Labels of every firing AppRestartLoop alert (raises if Prometheus cannot be read)."""
    query = f'ALERTS{{alertname="{LOOP_ALERT}",alertstate="firing"}}'
    return [r.get("metric", {}) for r in _query(prometheus, query, transport)]


def wheel_drift(prometheus: str, *, transport: httpx.BaseTransport | None = None) -> bool:
    """The condition of HardshellExecutorWheelDrift holds now (without its 24 h ``for``)."""
    return bool(_query(prometheus, f"{WHEEL_METRIC} == 1", transport))


def _commit(value: Any) -> str | None:
    return value if isinstance(value, str) and _COMMIT.fullmatch(value) else None


def drifted_tree(version: Path) -> tuple[str, str] | None:
    """``(production commit, installed commit or "?")`` from the share report's version.json.

    ``None`` unless the tree is clean, on ``main`` and not known to match the venv. The file
    can be one watch run old; ``install-wheel`` checks the tree itself again.
    """
    data = json.loads(version.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("version.json is not an object")
    commit = _commit(data.get("git_commit"))
    if commit is None or data.get("git_branch") != "main" or data.get("git_dirty") is not False:
        return None
    wheel = data.get("executor_wheel")
    wheel = wheel if isinstance(wheel, dict) else {}
    if wheel.get("code_drift") is False:
        return None  # newer than the metric: already installed
    return commit, _commit(wheel.get("git_commit")) or "?"


# -------------------------------------------------------------------------- state
def _load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    except (OSError, ValueError):
        data = {}  # a broken file only forgets courtesy state; the runner still guards
    if data.get("schema") != STATE_SCHEMA:
        data = {"schema": STATE_SCHEMA}
    data.setdefault("last", {})
    data.setdefault("pending", {})
    data.setdefault("wheel_commits", [])  # production commits install-wheel was asked for
    return data


def _save_state(path: Path, state: dict[str, Any]) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


# ------------------------------------------------------------------------ reports
def parse_helper_report(output_tail: str | None) -> dict[str, Any]:
    """The helper's last ``REPORT {json}`` line, or ``{}``."""
    found = _REPORT_LINE.findall(output_tail or "")
    if not found:
        return {}
    try:
        data = json.loads(found[-1])
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _when(result: dict[str, Any]) -> datetime:
    try:
        return datetime.fromisoformat(str(result.get("started_at")))
    except ValueError:
        return datetime.now(UTC)


def _audit(result: dict[str, Any]) -> str:
    return f"/var/log/hardshell-opsd/{result.get('log_ref') or 'opsd.jsonl'}"


def _pm2_text(value: Any) -> str:
    if not isinstance(value, list):
        return "pm2 応答なし"
    return ", ".join(f"{a.get('name')}={a.get('restarts')}" for a in value if isinstance(a, dict))


def render_report(entry: dict[str, Any], result: dict[str, Any]) -> str | None:
    """Markdown for one finished request; ``None`` when there is nothing to report."""
    helper = parse_helper_report(result.get("output_tail"))
    verb = entry["verb"]
    ok = result.get("outcome") == "ok" and helper.get("ok") is True
    if verb == "runner-prune" and ok and helper.get("stage") == "nothing_to_prune":
        return None  # a no-op is not a remediation
    if not ok:
        return render_failure(entry, result, helper)
    if verb == "restart-container":
        return _restart_report(entry, result, helper).render()
    if verb == WHEEL_VERB:
        return _wheel_report(entry, result, helper).render()
    return _prune_report(entry, result, helper).render()


def _restart_report(
    entry: dict[str, Any], result: dict[str, Any], helper: dict[str, Any]
) -> CompletionReport:
    container = entry["args"][0]
    return CompletionReport(
        title=f"{container} をコンテナ単位で再起動（AppRestartLoop）",
        tier=RemediationTier.AUTO,
        clusters=[f"container:{container}"],
        rationale=entry.get("evidence", "AppRestartLoop firing"),
        command=f"docker restart --time 30 {container}",
        checks=[
            Check(
                name="コンテナ（running / health）",
                before=str(helper.get("before", "?")),
                after=str(helper.get("after_120s", "?")),
            ),
            Check(
                name="pm2 restart_time（60 秒後 → 120 秒後）",
                before=_pm2_text(helper.get("pm2_60s")),
                after=_pm2_text(helper.get("pm2_120s")),
            ),
        ],
        expected_resolved=0,
        confirmed_by="AppRestartLoop の resolve",
        rollback="不要（コンテナの再起動のみで、イメージ・設定・データは変えていない）",
        executed_at=_when(result),
        executor="hardshell-opsd（verb: restart-container）",
        audit=_audit(result),
        remaining=[
            "根本原因（pm2 単体 restart による孤児プロセス、イメージに ps が無い）は §1-1 P4"
            "（カスタムイメージ）で対処する"
        ],
    )


def _prune_report(
    entry: dict[str, Any], result: dict[str, Any], helper: dict[str, Any]
) -> CompletionReport:
    removed = [str(r) for r in helper.get("removed", [])]
    counts = entry.get("counts", {})
    total = sum(counts.get(r, {}).get("total", 0) for r in removed)
    critical = sum(counts.get(r, {}).get("critical", 0) for r in removed)
    high = sum(counts.get(r, {}).get("high", 0) for r in removed)
    current = helper.get("current_externals", "?")
    size_mb = int(helper.get("bytes", 0)) // 1_000_000
    return CompletionReport(
        title="runner の古いディレクトリを削除",
        tier=RemediationTier.AUTO,
        clusters=[f"runner:{r}" for r in removed] or ["runner"],
        rationale=f"現行 externals → {current}（symlink）、runner アイドル",
        command=f"rm -rf {' '.join(removed)}（runner-user として、{len(removed)} ディレクトリ、"
        f"{size_mb} MB）",
        checks=[
            Check(
                name="runner サービス",
                before=str(helper.get("service_before", "?")),
                after=str(helper.get("service_after", "?")),
            ),
            Check(name="externals の解決", before=current, after=str(current)),
        ],
        expected_resolved=total,
        expected_critical=critical,
        expected_high=high,
        rollback="不要（次回の自己更新で再作成される）。必要ならバックアップ "
        f"`{helper.get('backup', '?')}`（{helper.get('backup_keep_days', 7)} 日保持）",
        executed_at=_when(result),
        executor="hardshell-opsd（verb: runner-prune）",
        audit=_audit(result),
    )


def _wheel_report(
    entry: dict[str, Any], result: dict[str, Any], helper: dict[str, Any]
) -> CompletionReport:
    commit = str(helper.get("git_commit", "?"))
    return CompletionReport(
        title="executor の venv を本番ツリーのコードに更新",
        tier=RemediationTier.AUTO,
        clusters=["executor-wheel"],
        rationale=entry.get("evidence", f"{WHEEL_METRIC} == 1"),
        command="opsd-install-wheel",
        checks=[
            Check(
                name="venv の commit",
                before=str(entry.get("installed", "?")),
                after=commit,
            ),
            Check(name="wheel sha256", before="-", after=str(helper.get("wheel_sha256", "?"))),
            Check(name="hardshell-events tick", before="-", after=str(helper.get("events_tick"))),
        ],
        expected_resolved=0,
        confirmed_by=f"次回 watch 後の {WHEEL_METRIC} = 0 ",
        rollback="保存済みの wheel を入れ直す（docs/ops/ops-request-queue.md 4.8）",
        executed_at=_when(result),
        executor=f"hardshell-opsd（verb: {WHEEL_VERB}）",
        audit=_audit(result),
        change_ref=commit,
    )


def _did_not_run(result: dict[str, Any], helper: dict[str, Any]) -> bool:
    return str(result.get("reason")) in RETRY_REASONS or helper.get("stage") == "runner_busy"


def render_failure(entry: dict[str, Any], result: dict[str, Any], helper: dict[str, Any]) -> str:
    target = " ".join([entry["verb"], *entry.get("args", [])])
    stage = helper.get("stage") or "-"
    lines = [
        f"### ❌ 自動修復が完了しなかった: `{target}`（SOC-A / Tier 1）",
        f"- 結果: {result.get('outcome')} / 理由: {result.get('reason')} / helper: {stage}",
        f"- 根拠: {entry.get('evidence', '-')}",
        f"- 監査: {_audit(result)}",
    ]
    reason = str(result.get("reason"))
    if entry["verb"] == WHEEL_VERB:
        if _did_not_run(result, helper) or reason == "cooldown":
            lines.append("- 次: 何も実行していない。ドリフトが残っていれば 30 分余り後に再依頼する")
        else:
            lines.append(
                "- 次: オーナー確認が必要（runbook-alerts.md の HardshellExecutorWheelDrift）。"
                "本番ツリーの commit が変わるまで自動では再実行しない"
            )
    elif _did_not_run(result, helper):
        lines.append("- 次: 何も実行していない。次の周期で再依頼する")
    elif reason == "cooldown":
        lines.append("- 次: 24 時間以内に同じ対象を実行済み。オーナー判断（手動 Tier 2）")
    else:
        lines.append(
            "- 次: オーナー確認が必要（runbook-alerts.md の該当アラート）。再実行は 24 時間後"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------- run
@dataclass
class AutoRemediator:
    state_dir: Path = DEFAULT_STATE_DIR
    spool_dir: Path | None = None
    report: Path = DEFAULT_REPORT
    version: Path = DEFAULT_VERSION
    prometheus: str = DEFAULT_PROMETHEUS
    dry_run: bool = False
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    loops: Callable[[str], list[dict]] = firing_loops
    drift: Callable[[str], bool] = wheel_drift
    stop: Callable[[], bool] = stop_engaged
    notify: Callable[[str], bool] | None = None
    out: Callable[[str], None] = print

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.json"

    def run(self) -> dict[str, Any]:
        state = _load_state(self.state_path)
        summary: dict[str, Any] = {"requested": [], "reported": [], "errors": []}
        self._collect(state, summary)
        self._trigger_loops(state, summary)
        self._trigger_prune(state, summary)
        self._trigger_wheel(state, summary)
        if not self.dry_run:
            _save_state(self.state_path, state)
        return summary

    # -- results -> reports
    def _collect(self, state: dict[str, Any], summary: dict[str, Any]) -> None:
        for request_id, entry in list(state["pending"].items()):
            try:
                result = read_result(request_id, *self._spool())
            except ResultNotFoundError:
                continue
            except ClientError as exc:
                summary["errors"].append(f"{request_id}: {exc}")
                continue
            text = render_report(entry, result)
            helper = parse_helper_report(result.get("output_tail"))
            if entry.get("verb") == WHEEL_VERB:
                self._settle_wheel(state, entry, result, helper)
            elif _did_not_run(result, helper):
                state["last"].pop(entry["cluster"], None)  # nothing ran: try again next cycle
                if entry.get("verb") == "runner-prune":
                    state.pop("prune_report_mtime", None)  # and on the same report
            if text is not None:
                self._emit(request_id, text)
                summary["reported"].append(request_id)
            del state["pending"][request_id]

    @staticmethod
    def _settle_wheel(
        state: dict[str, Any],
        entry: dict[str, Any],
        result: dict[str, Any],
        helper: dict[str, Any],
    ) -> None:
        """Nothing ran: the commit may be asked for again (after WHEEL_RETRY_SECONDS, since
        ``last`` stays). It ran, well or not: the commit it really used is spent as well."""
        commits = state["wheel_commits"]
        if _did_not_run(result, helper) or result.get("reason") == "cooldown":
            if entry.get("commit") in commits:
                commits.remove(entry["commit"])
            return
        built = _commit(helper.get("git_commit"))
        if built is not None and built not in commits:
            commits.append(built)

    def _emit(self, request_id: str, text: str) -> None:
        self.out(text)
        if self.dry_run:
            return
        reports = self.state_dir / "reports"
        reports.mkdir(mode=0o750, exist_ok=True)
        (reports / f"{request_id}.md").write_text(text, encoding="utf-8")
        if self.notify is not None:
            self.notify(text)

    # -- triggers -> requests
    def _due(self, state: dict[str, Any], cluster: str, seconds: int = DAY_SECONDS) -> bool:
        last = state["last"].get(cluster)
        return last is None or self.now().timestamp() - float(last) >= seconds

    def _request(
        self,
        state: dict[str, Any],
        summary: dict[str, Any],
        verb: str,
        args: list[str],
        evidence: str,
        **extra: Any,
    ) -> bool:
        """Submit one request; ``True`` once it is in the queue (or would be, in a dry run)."""
        cluster = ":".join((verb, *args))
        request = build_request(
            verb,
            args,
            requested_by=REQUESTER,
            reason=evidence[:500],
            ref=f"auto-remediate SOC-A ({verb})",
        )
        if self.dry_run:
            summary["requested"].append({"verb": verb, "args": args, "dry_run": True})
            return True
        try:
            request_id, _ = submit_request(request, *self._spool())
        except ClientError as exc:
            summary["errors"].append(f"{verb}: {exc}")
            return False
        state["last"][cluster] = self.now().timestamp()
        state["pending"][request_id] = {
            "verb": verb,
            "args": args,
            "cluster": cluster,
            "evidence": evidence,
            "submitted_at": self.now().isoformat(),
            **extra,
        }
        summary["requested"].append({"id": request_id, "verb": verb, "args": args})
        return True

    def _trigger_loops(self, state: dict[str, Any], summary: dict[str, Any]) -> None:
        try:
            alerts = self.loops(self.prometheus)
        except (httpx.HTTPError, ValueError) as exc:
            summary["errors"].append(f"prometheus: {type(exc).__name__}")
            return
        apps: dict[str, list[str]] = {}
        for labels in alerts:
            container = labels.get("container")
            if container in RESTART_CONTAINERS:
                apps.setdefault(container, []).append(str(labels.get("app", "?")))
        for container, names in sorted(apps.items()):
            if self._due(state, f"restart-container:{container}"):
                evidence = (
                    f"{LOOP_ALERT} firing: pm2 が {', '.join(sorted(names))} を 10 分で 4 回以上"
                    "再起動（コンテナは running のまま）"
                )
                self._request(state, summary, "restart-container", [container], evidence)

    def _trigger_prune(self, state: dict[str, Any], summary: dict[str, Any]) -> None:
        if not self._due(state, "runner-prune"):
            return
        try:
            mtime = self.report.stat().st_mtime
        except OSError:
            return
        if float(state.get("prune_report_mtime", 0)) >= mtime:
            return  # this report was already looked at
        try:
            evidence = runner_evidence(self.report)
        except (OSError, ValueError) as exc:
            summary["errors"].append(f"report: {type(exc).__name__}")
            return
        if evidence.due():
            roots = ", ".join(f"{r}={c['total']}" for r, c in sorted(evidence.roots.items()))
            evidence_text = f"daily report の runner 残骸: {roots}"
            if not self._request(
                state, summary, "runner-prune", [], evidence_text, counts=evidence.roots
            ):
                return  # not queued: look at the same report again next cycle
        # The report is consumed only once it needs nothing or its request is queued. A
        # request that ends up not running (deferred, Stop Switch, hourly cap, runner busy)
        # releases it again in _collect.
        if not self.dry_run:
            state["prune_report_mtime"] = mtime

    def _trigger_wheel(self, state: dict[str, Any], summary: dict[str, Any]) -> None:
        if self.stop():
            return  # nothing is asked for and the commit is not spent
        if not self._due(state, WHEEL_VERB, WHEEL_RETRY_SECONDS):
            return
        waiting = any(e.get("verb") == WHEEL_VERB for e in state["pending"].values())
        if waiting and not self._due(state, WHEEL_VERB):
            return  # one at a time; an answer that never comes blocks for a day only
        try:
            if not self.drift(self.prometheus):
                return
            tree = drifted_tree(self.version)
        except httpx.HTTPError as exc:
            summary["errors"].append(f"prometheus (wheel): {type(exc).__name__}")
            return
        except (OSError, ValueError) as exc:
            summary["errors"].append(f"wheel drift: {type(exc).__name__}")
            return
        if tree is None:
            return
        commit, installed = tree
        commits = state["wheel_commits"]
        if commit in commits:
            return
        commits.append(commit)
        del commits[:-WHEEL_COMMITS_KEPT]
        if not self.dry_run:
            # Spent on disk before the request exists: a state that cannot be written later
            # must not turn into one run every half hour.
            _save_state(self.state_path, state)
        evidence = (
            f"{WHEEL_METRIC} == 1: venv の commit {installed[:12]} が本番ツリー {commit[:12]} "
            "のコードと一致しない"
        )
        if not self._request(
            state, summary, WHEEL_VERB, [], evidence, commit=commit, installed=installed
        ):
            commits.remove(commit)  # not queued: ask again next cycle

    def _spool(self) -> tuple[Path, ...]:
        return () if self.spool_dir is None else (self.spool_dir,)


def discord_notifier(webhook_url: str) -> Callable[[str], bool]:
    import asyncio

    from hardshell.reporters.discord import _send

    def notify(text: str) -> bool:
        return asyncio.run(_send(webhook_url, text))

    return notify
