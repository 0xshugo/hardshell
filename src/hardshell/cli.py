"""CLI entry point using Typer."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import socket
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from typer.core import TyperGroup

from hardshell import PROCESS_STARTED, __version__
from hardshell.config import ScanConfig, load_config
from hardshell.models import (
    HOST_VULNERABILITY_SCANNERS,
    ScanResult,
    ScanSummary,
    count_allowlisted,
    scanner_outcomes,
)

app = typer.Typer(
    name="hardshell",
    help="VPS security hardening tool — scan, enrich with CTI, prioritize, remediate.",
    no_args_is_help=True,
)
guard_app = typer.Typer(
    name="guard",
    help="Local AI agent runaway & cost circuit breaker and emergency kill switch.",
    no_args_is_help=True,
)
app.add_typer(guard_app, name="guard")
events_app = typer.Typer(
    name="events",
    help="SignalEvent v1 export, and the event core (tick, status; docs/ops/event-core.md).",
    no_args_is_help=True,
)
app.add_typer(events_app, name="events")

executor_app = typer.Typer(
    name="executor",
    help="HCAP G2 executor daemon (dry-run by default; see docs/hcap-executor-daemon.md).",
    no_args_is_help=True,
)
app.add_typer(executor_app, name="executor")
broker_app = typer.Typer(
    name="broker",
    help="HCAP broker: relay signed plans from the inbox to the executor (docs/hcap-broker.md).",
    no_args_is_help=True,
)
app.add_typer(broker_app, name="broker")
ops_app = typer.Typer(
    name="ops",
    help="Ask root to run a pre-approved Tier-1 verb (docs/ops/ops-request-queue.md).",
    no_args_is_help=True,
)
app.add_typer(ops_app, name="ops")
opsd_app = typer.Typer(
    name="opsd",
    help="Root runner of the ops request queue (docs/ops/ops-request-queue.md).",
    no_args_is_help=True,
)
app.add_typer(opsd_app, name="opsd")


class _QuietGroup(TyperGroup):
    """Wrong arguments are not repeated on the screen: one of them may be the licence key."""

    def make_context(self, *args, **kwargs):
        return self._quietly(super().make_context, *args, **kwargs)

    def invoke(self, ctx):
        return self._quietly(super().invoke, ctx)

    @staticmethod
    def _quietly(call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except typer.BadParameter.__base__ as error:  # click's UsageError, under any typer
            if type(error).__name__ == "NoArgsIsHelpError":
                raise
        # Outside the handler, so that the original error is not chained to this one.
        typer.echo(
            "guardian: wrong arguments (not repeated here); "
            "see hardshell guardian --help, or --help after the command",
            err=True,
        )
        raise typer.Exit(2)


guardian_app = typer.Typer(
    name="guardian",
    cls=_QuietGroup,
    help="Guardian (paid): register, send a posture summary, trust page (docs/guardian.md).",
    no_args_is_help=True,
)
app.add_typer(guardian_app, name="guardian")
console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"hardshell {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option("--version", "-V", callback=version_callback, is_eager=True),
    ] = None,
) -> None:
    """hardshell — VPS security hardening tool."""


@app.command()
def scan(
    scanner: Annotated[
        str | None,
        typer.Option("--scanner", "-s", help="Comma-separated scanner names"),
    ] = None,
    enrich: Annotated[bool, typer.Option("--enrich", "-e")] = False,
    analyze: Annotated[bool, typer.Option("--analyze", "-a")] = False,
    format: Annotated[str, typer.Option("--format", "-f")] = "terminal",
    output: Annotated[str | None, typer.Option("--output", "-o")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Run security scan on this host."""
    cfg = load_config(config)
    if scanner:
        cfg.scanners = [s.strip() for s in scanner.split(",")]
    cfg.enrich = enrich or cfg.enrich
    cfg.analyze = analyze or cfg.analyze
    cfg.format = format
    cfg.output = output
    asyncio.run(_run_scan(cfg))


@app.command()
def fix(
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Print script only, do not execute"),
    ] = True,
    execute: Annotated[bool, typer.Option("--execute", help="Execute AUTO-tier actions")] = False,
    tier: Annotated[
        str, typer.Option("--tier", help="auto | approve | delegate | all (propose = approve)")
    ] = "all",
    report: Annotated[
        Path | None,
        typer.Option("--report", "-r", help="Scan report JSON to act on"),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Save fix script to file"),
    ] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Generate or execute remediation actions."""
    asyncio.run(
        _run_fix(
            dry_run=not execute,
            tier=tier,
            report_path=report,
            output=output,
            config_path=config,
        )
    )


@app.command()
def notify(
    report: Annotated[Path, typer.Argument(help="Scan report JSON")],
    prev: Annotated[Path | None, typer.Option("--prev", help="Previous report for delta")] = None,
    webhook: Annotated[str | None, typer.Option("--webhook", help="Discord webhook URL")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Send scan results to Discord (delta alerts + proposal notifications)."""
    asyncio.run(_run_notify(report, prev, webhook, config))


@app.command(name="delta")
def delta_command(
    report: Annotated[Path, typer.Argument(help="Current scan report JSON")],
    prev: Annotated[
        Path | None, typer.Option("--prev", help="Previous report of the same mode")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the delta JSON here")
    ] = None,
    max_listed: Annotated[
        int, typer.Option("--max-listed", min=0, help="Most new findings to list")
    ] = 2000,
) -> None:
    """Compare two reports by finding fingerprint (new / resolved / new clusters).

    Writes hardshell-delta/v1 JSON (stdout without --output). bin/metrics.sh pushes its
    counts; a missing or partial previous report sets baseline_ok=false.
    """
    import os
    import tempfile

    from hardshell.delta import summarize_delta

    prev_path = prev if prev and str(prev) else None
    try:
        summary = summarize_delta(report, prev_path, max_listed=max_listed)
    except (OSError, ValueError) as exc:
        console.print(f"[red]cannot read {report}: {exc}[/red]")
        raise typer.Exit(1) from exc
    text = json.dumps(summary, ensure_ascii=False, indent=1) + "\n"
    if output is None:
        typer.echo(text, nl=False)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o640)
        os.replace(tmp, output)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    counts = summary["counts"]
    assert isinstance(counts, dict)
    console.print(
        f"delta: baseline_ok={summary['baseline_ok']} new_critical={counts['new']['critical']} "
        f"new_high={counts['new']['high']} new_clusters_critical="
        f"{counts['new_clusters']['critical']} -> {output}"
    )


@app.command(name="cluster")
def cluster_command(
    report: Annotated[Path, typer.Argument(help="Scan report JSON")],
    clusters: Annotated[
        Path | None,
        typer.Option("--clusters", help="Cluster map (default src/hardshell/clusters.yaml)"),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the cluster JSON here")
    ] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="table | json")] = "table",
    top: Annotated[int | None, typer.Option("--top", min=1, help="Only the N largest")] = None,
) -> None:
    """Summarize a report by remediation cluster (location root), largest first.

    Each cluster carries owner, tier (auto / approve / delegate), fix, verify and rollback
    from the cluster map. Read-only: nothing is executed.
    """
    import os
    import tempfile

    from rich.table import Table

    from hardshell.clusters import load_cluster_map, summarize_clusters

    if fmt not in {"table", "json"}:
        console.print("[red]--format must be table or json[/red]")
        raise typer.Exit(2)
    try:
        cluster_map = load_cluster_map(clusters)
    except (OSError, ValueError) as exc:
        console.print(f"[red]invalid cluster map: {exc}[/red]")
        raise typer.Exit(2) from exc
    try:
        summary = summarize_clusters(report, cluster_map, top=top)
    except (OSError, ValueError) as exc:
        console.print(f"[red]cannot read {report}: {exc}[/red]")
        raise typer.Exit(1) from exc
    text = json.dumps(summary, ensure_ascii=False, indent=1) + "\n"
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(tmp, 0o640)
            os.replace(tmp, output)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    if fmt == "json":
        if output is None:
            typer.echo(text, nl=False)
        return
    rows = summary["clusters"]
    assert isinstance(rows, list)
    table = Table(title=f"{summary['report']}: {summary['findings']} findings")
    for col in ("findings", "C", "H", "tier", "owner", "cluster"):
        table.add_column(col, justify="right" if col in {"findings", "C", "H"} else "left")
    for row in rows:
        sev = row["by_severity"]
        table.add_row(
            str(row["findings"]),
            str(sev["critical"]),
            str(sev["high"]),
            str(row["tier"]),
            str(row["owner"]),
            str(row["cluster"]),
        )
    console.print(table)
    console.print(f"findings by tier: {summary['findings_by_tier']}")


def _guardian_root() -> Path:
    """Prefer HARDSHELL_HOME, then cwd with build/, then package checkout root."""
    import os

    env = os.environ.get("HARDSHELL_HOME")
    if env:
        return Path(env)
    cwd = Path.cwd()
    if (cwd / "build").is_dir() or (cwd / "pyproject.toml").exists():
        return cwd
    return Path(__file__).resolve().parents[2]


@app.command()
def status() -> None:
    """Show scanners, early-warning coverage, and latest remediation posture."""
    from hardshell.scanners import SCANNER_CLASSES

    root = _guardian_root()
    console.print(f"[bold]hardshell[/bold] v{__version__}  ·  Solo VPS Guardian\n")
    console.print("[bold]Scanners:[/bold]")
    for name, cls in SCANNER_CLASSES.items():
        available = cls.is_available()
        icon = "[green]✓[/green]" if available else "[dim]✗[/dim]"
        console.print(f"  {icon} {name}")
    report = root / "build" / "early-warning.json"
    console.print("\n[bold]Early warning:[/bold]")
    try:
        from datetime import UTC, datetime

        saved = json.loads(report.read_text())
        generated = datetime.fromisoformat(saved["generated_at"].replace("Z", "+00:00"))
        age = (datetime.now(UTC) - generated).total_seconds()
        age_label = f"{int(age // 60)}m ago" if age >= 0 else "future"
        status_value = saved.get("status", "unknown")
        cases = saved.get("cases") or []
        actionable = [c for c in cases if c.get("status") == "actionable"]
        potential = [c for c in cases if c.get("status") == "potentially_affected"]
        runtimes = saved.get("observed_runtimes") or []
        by_product: dict[str, int] = {}
        for asset in runtimes:
            product = str(asset.get("product") or "unknown")
            by_product[product] = by_product.get(product, 0) + 1
        gaps = saved.get("coverage_gaps") or []
        gap_reasons: dict[str, int] = {}
        for gap in gaps:
            reason = str(gap.get("reason") or "unknown")
            gap_reasons[reason] = gap_reasons.get(reason, 0) + 1
        console.print(f"  report: {status_value} · {age_label} · {report}")
        if not 0 <= age <= 45 * 60:
            console.print("  [red]stale: scheduled report needs attention[/red]")
        console.print(
            f"  cases: {len(cases)} total · actionable={len(actionable)} · "
            f"potentially_affected={len(potential)} · runtimes={by_product or '{}'}"
        )
        if actionable:
            for case in actionable[:5]:
                console.print(
                    f"  [red]HIGH[/red] `{case.get('advisory_id')}` "
                    f"{case.get('product')} `{case.get('asset_id')}` "
                    f"{case.get('installed')}→{case.get('fixed')}"
                )
            if len(actionable) > 5:
                console.print(f"  … and {len(actionable) - 5} more actionable")
        if potential:
            seen_targets: set[tuple] = set()
            shown = 0
            for case in potential:
                key = (
                    case.get("product"),
                    case.get("asset_id"),
                    case.get("installed"),
                    case.get("fixed"),
                )
                if key in seen_targets:
                    continue
                seen_targets.add(key)
                console.print(
                    f"  [yellow]REVIEW[/yellow] {case.get('product')} `{case.get('asset_id')}` "
                    f"{case.get('installed')}→{case.get('fixed')}"
                )
                shown += 1
                if shown >= 5:
                    break
        console.print(
            "  coverage_gaps: "
            + (
                ", ".join(f"{k}={v}" for k, v in sorted(gap_reasons.items()))
                if gap_reasons
                else "none"
            )
        )
        feed_gaps = saved.get("feed_gaps") or []
        if feed_gaps:
            feed_reasons: dict[str, int] = {}
            for fg in feed_gaps:
                fr = str((fg or {}).get("reason") or "unknown")
                feed_reasons[fr] = feed_reasons.get(fr, 0) + 1
            console.print(
                "  [red]feed_gaps[/red]: "
                + ", ".join(f"{k}={v}" for k, v in sorted(feed_reasons.items()))
            )
        notification = saved.get("notification")
        if isinstance(notification, dict):
            n_status = str(notification.get("status") or "unknown")
            failures = int(notification.get("consecutive_failures") or 0)
            if n_status in {"failed", "skipped_unconfigured"} or failures > 0:
                console.print(
                    f"  [red]discord[/red]: {n_status} (failures={failures}, "
                    f"err={notification.get('last_error')})"
                )
            else:
                console.print(f"  discord: {n_status}")
        for provider, readiness in saved.get("ai_readiness", {}).items():
            console.print(
                f"  ai/{provider}: {readiness.get('status', 'unknown')} "
                f"({readiness.get('reason', 'ok')})"
            )
        if not saved.get("ai_readiness"):
            console.print("  ai: not used on last watch (AI-less or unset)")
    except (OSError, ValueError, KeyError, TypeError):
        console.print("  [yellow]unverified: no valid scheduled report[/yellow]")

    rem_dir = root / "build" / "remediation"
    console.print("\n[bold]Remediation:[/bold]")
    try:
        receipts = sorted(rem_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not receipts:
            console.print("  none yet (approve_then_apply receipts land here)")
        else:
            latest = json.loads(receipts[0].read_text())
            console.print(
                f"  last: {receipts[0].name} · status={latest.get('status')} · "
                f"{latest.get('advisory_id')} `{latest.get('asset_id')}`"
            )
            console.print(f"  control_mode={latest.get('control_mode')} · total={len(receipts)}")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        console.print("  [yellow]unverified remediation directory[/yellow]")


@app.command(name="ops-check")
def ops_check(
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable operational health JSON")
    ] = False,
    no_systemd: Annotated[
        bool, typer.Option("--no-systemd", help="Skip systemd timer/service checks")
    ] = False,
) -> None:
    """Verify Hardshell operational health and Discord alert delivery."""
    from hardshell.ops_health import evaluate_ops_health

    report = evaluate_ops_health(_guardian_root(), check_systemd=not no_systemd)
    if json_output:
        typer.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        console.print(
            f"[bold]hardshell ops-check[/bold] · overall=[bold]{report['overall_status']}[/bold]"
        )
        for name, check in report["checks"].items():
            st = check.get("status", "unknown")
            color = "green" if st == "ok" else ("yellow" if st in {"warn", "skipped"} else "red")
            detail = (
                check.get("reason")
                or check.get("delivery_status")
                or check.get("report_status")
                or ""
            )
            console.print(f"  [{color}]{st}[/{color}] {name}: {detail}")
        if report["follow_up_actions"]:
            console.print("\n[bold]Follow-up actions:[/bold]")
            for action in report["follow_up_actions"]:
                console.print(f"  • {action}")
    if report["follow_up_needed"]:
        raise typer.Exit(2)


@app.command(name="config")
def config_show(
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Show current configuration."""
    cfg = load_config(config)
    console.print_json(json.dumps(cfg.model_dump(), default=str))


@app.command(name="collect-hermes-registry")
def collect_hermes_registry_command(
    hermes_config: Annotated[
        Path | None,
        typer.Option("--hermes-config", help="Hermes config.yaml to read"),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Optional .env file to inventory without values"),
    ] = None,
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Registry JSON output path"),
    ] = Path("build/hardshell-agent-posture.json"),
    profile: Annotated[str, typer.Option("--profile", help="Hermes profile name")] = "default",
) -> None:
    """Write a secret-redacted Hermes agent registry for agent posture scanners."""
    from hardshell.collectors.hermes_registry import write_hermes_registry

    write_hermes_registry(
        output_path=output,
        config_path=hermes_config,
        env_path=env_file,
        profile=profile,
    )
    console.print(f"[green]Hermes registry saved to {output}[/green]")


@app.command(name="posture-export")
def posture_export_command(
    scan_report: Annotated[
        Path | None,
        typer.Option("--scan-report", help="Path to hardshell scan JSON report"),
    ] = None,
    early_warning: Annotated[
        Path | None,
        typer.Option("--early-warning", help="Path to early-warning JSON report"),
    ] = None,
    remediation_dir: Annotated[
        Path | None,
        typer.Option("--remediation-dir", help="Directory containing remediation receipt JSONs"),
    ] = None,
    subject: Annotated[
        str,
        typer.Option("--subject", help="Public-safe subject label (avoid sensitive hostnames)"),
    ] = "self-hosted-vps",
    sign_key: Annotated[
        Path | None,
        typer.Option("--sign-key", help="Optional Ed25519 private key PEM file for signing"),
    ] = None,
    sign_key_id: Annotated[
        str,
        typer.Option("--sign-key-id", help="Key identifier embedded in signature envelope"),
    ] = "",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write posture JSON to file (default: stdout)"),
    ] = None,
) -> None:
    """Export a secret-free, canonical-hashed (and optionally Ed25519-signed) posture summary."""
    import os

    from hardshell.posture_export import build_posture_summary

    env_home = os.environ.get("HARDSHELL_HOME")
    root = Path(env_home) if env_home else Path.cwd()
    ew_path = early_warning if early_warning is not None else root / "build" / "early-warning.json"
    rem_path = remediation_dir if remediation_dir is not None else root / "build" / "remediation"
    if sign_key is not None and not sign_key_id:
        console.print("[red]--sign-key-id is required when --sign-key is specified[/red]")
        raise typer.Exit(2)

    try:
        envelope = build_posture_summary(
            scan_report_path=scan_report,
            early_warning_path=ew_path,
            remediation_dir=rem_path,
            subject_label=subject,
            signing_key_path=sign_key,
            signing_key_id=sign_key_id,
        )
    except ValueError as exc:
        console.print(f"[red]Posture export failed: {exc}[/red]")
        raise typer.Exit(2) from exc

    rendered = json.dumps(envelope, ensure_ascii=False, indent=2)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        temp = output.with_suffix(".tmp")
        temp.write_text(rendered + "\n", encoding="utf-8")
        temp.chmod(0o644)
        temp.replace(output)
        console.print(f"[green]Posture summary saved to {output}[/green]")
    else:
        typer.echo(rendered)


def _default_guard_db(db: Path | None) -> Path:
    if db is not None:
        return db
    import os

    env_home = os.environ.get("HARDSHELL_HOME")
    base = Path(env_home) if env_home else Path.cwd()
    return base / "build" / "state" / "circuit-breaker.sqlite3"


@guard_app.command(name="status")
def guard_status_command(
    agent: Annotated[str | None, typer.Option("--agent", help="Filter to one agent")] = None,
    db: Annotated[Path | None, typer.Option("--db", help="Circuit breaker SQLite path")] = None,
) -> None:
    """Show local AI agent circuit-breaker states and spend totals."""
    from hardshell.circuit_breaker import CircuitBreakerStore

    store = CircuitBreakerStore(_default_guard_db(db))
    typer.echo(json.dumps(store.status(agent), ensure_ascii=False, indent=2))


@guard_app.command(name="check")
def guard_check_command(
    agent: Annotated[str, typer.Argument(help="Agent identifier (e.g. openclaw, n8n, hermes)")],
    cost_usd: Annotated[str, typer.Option("--cost-usd", help="Estimated USD cost of call")] = "0",
    action: Annotated[
        str, typer.Option("--action", help="Action/tool signature hashed locally for loop checks")
    ] = "",
    daily_cap: Annotated[str, typer.Option("--daily-cap", help="Max daily USD spend")] = "5.00",
    monthly_cap: Annotated[
        str, typer.Option("--monthly-cap", help="Max monthly USD spend")
    ] = "50.00",
    rpm: Annotated[int, typer.Option("--rpm", help="Max requests per minute")] = 30,
    db: Annotated[Path | None, typer.Option("--db", help="Circuit breaker SQLite path")] = None,
) -> None:
    """Evaluate local circuit breaker before an AI call (exit 0=allow, exit 4=blocked)."""
    from hardshell.circuit_breaker import (
        AgentGuardPolicy,
        CircuitBreakerStore,
        CircuitOpenError,
        fingerprint_action,
    )

    policy = AgentGuardPolicy(
        max_requests_per_minute=rpm,
        max_daily_usd=daily_cap,
        max_monthly_usd=monthly_cap,
    )
    store = CircuitBreakerStore(_default_guard_db(db), policies={agent: policy})
    fp = fingerprint_action(action) if action else ""
    try:
        res = store.admit(agent, cost_usd=cost_usd, fingerprint=fp)
        typer.echo(json.dumps({"allowed": True, **res}, ensure_ascii=False))
    except CircuitOpenError as exc:
        typer.echo(
            json.dumps(
                {"allowed": False, "agent": exc.agent, "code": exc.code, "detail": exc.detail},
                ensure_ascii=False,
            )
        )
        raise typer.Exit(4) from exc


@guard_app.command(name="kill")
def guard_kill_command(
    agent: Annotated[str, typer.Argument(help="Agent identifier to kill immediately")],
    reason: Annotated[str, typer.Option("--reason", help="Audit reason")] = "manual_kill_switch",
    db: Annotated[Path | None, typer.Option("--db", help="Circuit breaker SQLite path")] = None,
) -> None:
    """Engage emergency local Kill Switch for an AI agent (never auto-resets)."""
    from hardshell.circuit_breaker import CircuitBreakerStore

    store = CircuitBreakerStore(_default_guard_db(db))
    res = store.kill(agent, reason=reason)
    typer.echo(json.dumps(res, ensure_ascii=False))


@guard_app.command(name="reset")
def guard_reset_command(
    agent: Annotated[str, typer.Argument(help="Agent identifier to re-arm")],
    reason: Annotated[str, typer.Option("--reason", help="Audit reason")] = "operator_reset",
    db: Annotated[Path | None, typer.Option("--db", help="Circuit breaker SQLite path")] = None,
) -> None:
    """Explicitly re-arm a tripped or killed AI agent after operator investigation."""
    from hardshell.circuit_breaker import CircuitBreakerStore

    store = CircuitBreakerStore(_default_guard_db(db))
    res = store.reset(agent, reason=reason)
    typer.echo(json.dumps(res, ensure_ascii=False))


@events_app.command(name="export")
def events_export_command(
    report: Annotated[Path, typer.Argument(help="scan / watch / guard-status JSON report file")],
    kind: Annotated[
        str, typer.Option("--kind", help="auto | scan | watch | guard (default: auto)")
    ] = "auto",
    host: Annotated[
        str | None,
        typer.Option("--host", help="Host subject id for watch reports (default: hostname)"),
    ] = None,
) -> None:
    """Print SignalEvent v1 NDJSON converted from an existing report (read-only)."""
    from hardshell.events import ReportRef, detect_report_kind, report_events, to_ndjson

    try:
        raw = report.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        typer.echo(f"cannot read report: {type(exc).__name__}", err=True)
        raise typer.Exit(2) from exc
    resolved = detect_report_kind(data) if kind == "auto" else kind
    if resolved not in {"scan", "watch", "guard"}:
        typer.echo("cannot determine report kind; pass --kind scan|watch|guard", err=True)
        raise typer.Exit(2)
    try:
        events = report_events(
            data,
            resolved,
            ref=ReportRef.for_bytes(str(report), raw),
            host=host or socket.gethostname(),
        )
    except ValueError as exc:
        typer.echo(f"conversion failed: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(to_ndjson(events), nl=False)


@events_app.command(name="schema")
def events_schema_command() -> None:
    """Print the SignalEvent v1 JSON Schema."""
    from hardshell.events import json_schema

    typer.echo(json.dumps(json_schema(), indent=2, ensure_ascii=False))


_EXECUTOR_CONFIG = Path("/etc/hardshell-executor/executor.json")
_EXECUTOR_SOCKET = Path("/run/hardshell-executor/executor.sock")


@executor_app.command(name="serve")
def executor_serve_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned daemon config JSON")
    ] = _EXECUTOR_CONFIG,
    require_socket_activation: Annotated[
        bool,
        typer.Option(
            "--require-socket-activation",
            help="Refuse to start unless systemd passed the listening socket (shipped unit)",
        ),
    ] = False,
) -> None:
    """Run the executor daemon on its unix socket (foreground; systemd supervises it).

    Under systemd the socket comes from hardshell-executor.socket (LISTEN_FDS); without
    it (dev only) the daemon creates the socket itself. Exit 78 on any trust or socket
    problem, including a socket with the wrong owner, group or mode.
    """
    import os

    from hardshell.executor.daemon import (
        AuditUnavailable,
        build_daemon,
        inherited_listen_fds,
        load_config,
    )
    from hardshell.executor.verify import ExecutorDenied

    creds = os.environ.get("CREDENTIALS_DIRECTORY")
    try:
        listen_fds = inherited_listen_fds()
        if require_socket_activation and not listen_fds:
            raise ExecutorDenied(
                "socket activation required but no socket was passed "
                "(is hardshell-executor.socket installed and active?)"
            )
        cfg = load_config(config)
        daemon = build_daemon(cfg, credentials_dir=Path(creds) if creds else None)
    except (ExecutorDenied, AuditUnavailable, ValueError) as exc:
        # Refuse to start rather than serve with a partial trust configuration.
        typer.echo(f"executor refused to start: {exc}", err=True)
        raise typer.Exit(78) from exc
    mode = "APPLY ENABLED" if cfg.apply_enabled else "dry-run only"
    origin = "systemd socket" if listen_fds else "self-created socket"
    typer.echo(f"hardshell executor on {cfg.socket_path} ({origin}, {mode})", err=True)
    try:
        asyncio.run(daemon.serve_forever(listen_fds))
    except (ExecutorDenied, AuditUnavailable) as exc:
        # Socket checks run inside the loop; they must also be a 78, never a plain
        # crash that Restart=on-failure would retry.
        typer.echo(f"executor refused to start: {exc}", err=True)
        raise typer.Exit(78) from exc


@executor_app.command(name="submit")
def executor_submit_command(
    plan: Annotated[Path, typer.Argument(help="SignedExecutorPlan JSON file")],
    apply: Annotated[
        bool, typer.Option("--apply", help="Request apply (denied unless enabled)")
    ] = False,
    socket_path: Annotated[Path, typer.Option("--socket")] = _EXECUTOR_SOCKET,
) -> None:
    """Send one signed plan to the daemon (dry-run unless --apply). Exit 0 only on success."""
    from hardshell.executor.daemon import IPC_SCHEMA, submit

    signed = json.loads(plan.read_text(encoding="utf-8"))
    envelope = {
        "schema_version": IPC_SCHEMA,
        "mode": "apply" if apply else "dry_run",
        "request": signed,
    }
    try:
        response = submit(socket_path, json.dumps(envelope).encode("utf-8"))
    except OSError as exc:
        typer.echo(json.dumps({"decision": "unreachable", "reason": str(exc)}))
        raise typer.Exit(3) from exc
    typer.echo(json.dumps(response, ensure_ascii=False, indent=2))
    if response.get("decision") not in {"dry_run_ok", "accepted"}:
        raise typer.Exit(4)


@executor_app.command(name="audit-verify")
def executor_audit_verify_command(
    path: Annotated[Path, typer.Argument(help="Executor audit JSONL")] = Path(
        "/var/log/hardshell-executor/audit.jsonl"
    ),
) -> None:
    """Verify the executor audit hash chain (exit 5 on the first broken record)."""
    from hardshell.executor.daemon import verify_audit_chain

    try:
        count = verify_audit_chain(path)
    except (ValueError, OSError) as exc:
        typer.echo(f"audit chain INVALID: {exc}", err=True)
        raise typer.Exit(5) from exc
    typer.echo(f"audit chain ok: {count} records")


@executor_app.command(name="reconcile")
def executor_reconcile_command(
    plan_id: Annotated[
        str | None,
        typer.Option("--plan-id", help="Clear the UNKNOWN/expired lease of this plan"),
    ] = None,
    operator: Annotated[
        str | None,
        typer.Option("--operator", help="Operator acknowledgement (root only)"),
    ] = None,
    ack_file: Annotated[
        Path,
        typer.Option("--ack-file", help="Root-owned file listing plan ids root allows clearing"),
    ] = Path("/etc/hardshell-executor/reconcile.ack"),
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned daemon config JSON")
    ] = _EXECUTOR_CONFIG,
    ledger: Annotated[
        Path | None, typer.Option("--ledger", help="Override the config's ledger path")
    ] = None,
    audit_log: Annotated[
        Path | None, typer.Option("--audit-log", help="Override the config's audit log")
    ] = None,
) -> None:
    """List UNKNOWN/expired resource leases, or clear one (fail closed, audited).

    Without --plan-id: list only. With --plan-id: also needs --operator (as root) or a
    root-owned --ack-file naming the plan. Exit 8 when refused.
    """
    from hardshell.executor.daemon import AuditLog, AuditUnavailable, load_config
    from hardshell.executor.reconcile import ReconcileRefused, clear_lease, list_leases
    from hardshell.executor.replay import PersistentReplayStore
    from hardshell.executor.verify import ExecutorDenied

    try:
        if ledger is None or audit_log is None:
            cfg = load_config(config)
            ledger = ledger or cfg.ledger_path
            audit_log = audit_log or cfg.audit_log_path
        store = PersistentReplayStore(ledger)
        audit = AuditLog(audit_log)
        if plan_id is None:
            if operator is not None:
                raise ReconcileRefused("--operator needs --plan-id")
            result: object = {"leases": list_leases(store, audit)}
        else:
            result = clear_lease(store, audit, plan_id, operator=operator, ack_file=ack_file)
    except (ReconcileRefused, ExecutorDenied, AuditUnavailable, ValueError) as exc:
        typer.echo(json.dumps({"result": "refused", "reason": str(exc)}))
        raise typer.Exit(8) from exc
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


@executor_app.command(name="hardening-receipt")
def executor_hardening_receipt_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned daemon config JSON")
    ] = _EXECUTOR_CONFIG,
    receipt: Annotated[Path, typer.Option("--receipt", help="Where to write the JSON receipt")] = (
        Path("/var/lib/hardshell-executor/hardening-receipt.json")
    ),
    unit: Annotated[str, typer.Option("--unit")] = "hardshell-executor.service",
    socket_unit: Annotated[str, typer.Option("--socket-unit")] = "hardshell-executor.socket",
    threshold: Annotated[
        float, typer.Option("--threshold", help="Max systemd-analyze exposure score")
    ] = 2.0,
) -> None:
    """Run read-only post-install hardening checks and write a JSON receipt (exit 6 on fail)."""
    from hardshell.executor.hardening import build_receipt, write_receipt

    result = build_receipt(
        config_path=config, unit=unit, socket_unit=socket_unit, threshold=threshold
    )
    typer.echo(json.dumps(result, indent=2, ensure_ascii=False))
    try:
        write_receipt(result, receipt)
    except OSError as exc:
        typer.echo(f"cannot write receipt {receipt}: {exc}", err=True)
        raise typer.Exit(7) from exc
    typer.echo(f"receipt: {receipt} ({result['result']})", err=True)
    if result["result"] != "pass":
        raise typer.Exit(6)


_BROKER_CONFIG = Path("/etc/hardshell-broker/broker.json")


def _load_broker(config: Path):
    from hardshell.broker.inbox import BrokerRefused, InboxBroker, load_broker_config

    try:
        return InboxBroker(load_broker_config(config))
    except BrokerRefused as exc:
        typer.echo(f"broker refused to start: {exc}", err=True)
        raise typer.Exit(78) from exc


@broker_app.command(name="run-once")
def broker_run_once_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned broker config JSON")
    ] = _BROKER_CONFIG,
) -> None:
    """Drain the inbox once (what the .path/.timer units run).

    Exit 0 when done or halted by a stop file, 3 when the executor socket was
    unreachable (files deferred), 7 when the broker log could not be written,
    78 on a bad config or spool layout.
    """
    summary = _load_broker(config).run_once()
    typer.echo(json.dumps(summary.as_dict(), ensure_ascii=False))
    raise typer.Exit(summary.exit_code)


@broker_app.command(name="watch")
def broker_watch_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned broker config JSON")
    ] = _BROKER_CONFIG,
    interval: Annotated[
        float, typer.Option("--interval", min=1.0, help="Seconds between inbox scans")
    ] = 10.0,
) -> None:
    """Poll the inbox in the foreground (dev/non-systemd; production uses the .path unit)."""
    from hardshell.broker.inbox import watch

    broker = _load_broker(config)
    try:
        last = watch(
            broker,
            interval=interval,
            on_run=lambda s: typer.echo(json.dumps(s.as_dict(), ensure_ascii=False)),
        )
    except KeyboardInterrupt:
        return
    if last is not None and last.log_failed:
        raise typer.Exit(7)


@broker_app.command(name="status")
def broker_status_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned broker config JSON")
    ] = _BROKER_CONFIG,
) -> None:
    """Read-only snapshot: queues, kill switch, outcome counters, last log record."""
    from hardshell.broker.inbox import BrokerRefused, broker_status, load_broker_config

    try:
        cfg = load_broker_config(config)
    except BrokerRefused as exc:
        typer.echo(f"broker config unusable: {exc}", err=True)
        raise typer.Exit(78) from exc
    typer.echo(json.dumps(broker_status(cfg), indent=2, ensure_ascii=False))


@broker_app.command(name="hardening-receipt")
def broker_hardening_receipt_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned broker config JSON")
    ] = _BROKER_CONFIG,
    receipt: Annotated[Path, typer.Option("--receipt", help="Where to write the JSON receipt")] = (
        Path("/var/lib/hardshell-broker/hardening-receipt.json")
    ),
    unit: Annotated[str, typer.Option("--unit")] = "hardshell-broker.service",
    path_unit: Annotated[str, typer.Option("--path-unit")] = "hardshell-broker.path",
    threshold: Annotated[
        float, typer.Option("--threshold", help="Max systemd-analyze exposure score")
    ] = 2.0,
    drop: Annotated[
        bool,
        typer.Option(
            "--drop/--no-drop",
            help="hardshell-drop sftp account is enabled: verify it (default: verify it is absent)",
        ),
    ] = False,
) -> None:
    """Run read-only post-install broker checks and write a JSON receipt (exit 6 on fail)."""
    from hardshell.broker.hardening import build_receipt
    from hardshell.executor.hardening import write_receipt

    result = build_receipt(
        config_path=config, unit=unit, path_unit=path_unit, threshold=threshold, drop=drop
    )
    typer.echo(json.dumps(result, indent=2, ensure_ascii=False))
    try:
        write_receipt(result, receipt)
    except OSError as exc:
        typer.echo(f"cannot write receipt {receipt}: {exc}", err=True)
        raise typer.Exit(7) from exc
    typer.echo(f"receipt: {receipt} ({result['result']})", err=True)
    if result["result"] != "pass":
        raise typer.Exit(6)


_OPS_SPOOL = Path("/var/spool/hardshell-ops")
_OPSD_CONFIG = Path("/etc/hardshell-opsd/opsd.json")
# The spool is search-only (x) for the requesting group, so click must not probe it with
# os.access(R_OK) (typer's Path default readable=True): the client only traverses it, writes
# into requests/ and reads results/<id>.json by direct path.
_SpoolOption = Annotated[
    Path,
    typer.Option(
        "--spool",
        help="Spool directory (search-only for the requester; never listed)",
        exists=False,
        readable=False,
        writable=False,
        resolve_path=False,
    ),
]


_EVENTS_STATE = Path("/var/lib/hardshell-events")


@events_app.command(name="tick")
def events_tick_command(
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Event core state, inbox and reports")
    ] = _EVENTS_STATE,
    alertmanager: Annotated[
        str, typer.Option("--alertmanager", help="Alertmanager API on loopback ('' = off)")
    ] = "http://127.0.0.1:9093",
    report: Annotated[
        Path, typer.Option("--report", help="Daily report (runner residue trigger)")
    ] = Path("/var/lib/hardshell-shared/daily-latest.json"),
    early_warning: Annotated[
        Path,
        typer.Option("--early-warning", help="Shared early-warning report (actionable cases)"),
    ] = Path("/var/lib/hardshell-shared/early-warning.json"),
    jobs_state: Annotated[
        Path, typer.Option("--jobs-state", help="Job timers' state (their notices are retried)")
    ] = Path("/var/lib/hardshell-jobs"),
    spool: _SpoolOption = _OPS_SPOOL,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Decide, but request, save and send nothing")
    ] = False,
) -> None:
    """One event-core cycle: ingest alerts, route, request, collect, follow up (exit 4: STOP)."""
    from datetime import UTC, datetime

    from hardshell.eventcore.core import EventCore, exit_code, heartbeat_metrics
    from hardshell.eventcore.metrics import push_task_metrics
    from hardshell.eventcore.notify import Sink, SinkMisconfigured
    from hardshell.eventcore.stopswitch import stop_engaged

    started = datetime.now(UTC)
    sink_error = False
    try:
        sink = Sink.load(stop=stop_engaged)
    except SinkMisconfigured as exc:
        # Never echo the value: only that it was refused.
        typer.echo(f"notification sink refused ({exc}); notices stay queued", err=True)
        sink, sink_error = None, True
    core = EventCore(
        state_dir=state_dir,
        spool_dir=spool,
        alertmanager=alertmanager or None,
        report=report,
        early_warning=early_warning,
        jobs_state=jobs_state,
        dry_run=dry_run,
        sink=sink,
    )
    try:
        result = core.tick()
    except RuntimeError as exc:
        typer.echo(f"event core refused: {exc}", err=True)
        raise typer.Exit(78) from exc
    result.sink_error = sink_error
    typer.echo(json.dumps(result.as_dict(), ensure_ascii=False))
    if not dry_run:
        body = heartbeat_metrics(state_dir, result, started=started, now=datetime.now(UTC))
        push_task_metrics("event-core", body)
    code = exit_code(result)
    if code:
        raise typer.Exit(code)


@events_app.command(name="show")
def events_show_command(
    event_id: Annotated[str, typer.Argument(help="Event id from a notice or the status")],
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Event core state directory")
    ] = _EVENTS_STATE,
) -> None:
    """One event with labels, history and report (host only; notices carry the id only)."""
    from hardshell.eventcore.core import show

    try:
        event = show(event_id, state_dir)
    except RuntimeError as exc:
        typer.echo(f"cannot read the state: {exc}", err=True)
        raise typer.Exit(2) from exc
    if event is None:
        typer.echo("no such event", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(event, indent=2, ensure_ascii=False))


@events_app.command(name="status")
def events_status_command(
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Event core state directory")
    ] = _EVENTS_STATE,
) -> None:
    """Open events, queued notices and counters (read-only)."""
    from hardshell.eventcore.core import status

    try:
        typer.echo(json.dumps(status(state_dir), indent=2, ensure_ascii=False))
    except RuntimeError as exc:
        typer.echo(f"cannot read the state: {exc}", err=True)
        raise typer.Exit(2) from exc


jobs_app = typer.Typer(
    name="jobs",
    help="Deterministic scheduled jobs run by timers (docs/ops/event-core.md 6).",
    no_args_is_help=True,
)
app.add_typer(jobs_app, name="jobs")


@jobs_app.command(name="list")
def jobs_list_command() -> None:
    """The fixed job table: task, expected interval and command lines."""
    from hardshell.eventcore.jobs import JOBS

    for job in JOBS.values():
        typer.echo(f"{job.name}\tevery {job.interval}s")
        for step in job.steps:
            typer.echo("    " + " ".join(step))


@jobs_app.command(name="run")
def jobs_run_command(
    task: Annotated[str, typer.Argument(help="Task name (hardshell jobs list)")],
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Job status, outbox and the dedicated clone")
    ] = Path("/var/lib/hardshell-jobs"),
) -> None:
    """Run one job now: Stop Switch, clean clone, fixed steps, heartbeat (exit 4: STOP)."""
    import os

    from hardshell.eventcore.jobs import DATA_ENV, DEFAULT_REPO, JOBS, REPO_ENV, JobRunner, push

    if task not in JOBS:
        typer.echo(f"unknown task; one of: {', '.join(JOBS)}", err=True)
        raise typer.Exit(2)
    data = os.environ.get(DATA_ENV)
    # Jobs only queue their notices; the event core sends them (one shared rate limit),
    # so the job units hold no notifier credentials at all.
    runner = JobRunner(
        state_dir=state_dir,
        data_dir=Path(data) if data else None,
        repo=os.environ.get(REPO_ENV) or DEFAULT_REPO,
    )
    result = runner.run_job(task)
    typer.echo(json.dumps(result.__dict__, ensure_ascii=False))
    push(task, runner.metrics(task, result))
    if result.exit_code:
        raise typer.Exit(result.exit_code)


events_check_app = typer.Typer(
    name="check",
    help="Register a follow-up check instead of a hand-written wait (docs/ops/event-core.md 4.3).",
    no_args_is_help=True,
)
events_app.add_typer(events_check_app, name="check")


@events_check_app.command(name="add")
def events_check_add_command(
    kind: Annotated[
        str, typer.Option("--kind", help="alert-cleared | promql-empty | opsq-ok | case-cleared")
    ],
    after: Annotated[str, typer.Option("--after", help="First check after (30m, 6h, 1d)")] = "1h",
    every: Annotated[str, typer.Option("--every", help="Then every (5m..7d)")] = "24h",
    tries: Annotated[int, typer.Option("--tries", help="Failed checks before giving up")] = 3,
    alert: Annotated[str | None, typer.Option("--alert", help="alert-cleared: name")] = None,
    label: Annotated[
        list[str] | None, typer.Option("--label", help="alert-cleared: k=v (repeatable)")
    ] = None,
    expr: Annotated[str | None, typer.Option("--expr", help="promql-empty: PromQL")] = None,
    request: Annotated[str | None, typer.Option("--request", help="opsq-ok: request id")] = None,
    case: Annotated[str | None, typer.Option("--case", help="case-cleared: case_id")] = None,
    ref: Annotated[str, typer.Option("--ref", help="PR / Item (kept on the host only)")] = "",
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Event core state directory")
    ] = _EVENTS_STATE,
) -> None:
    """Write a check registration into the inbox; prints the event id it will have."""
    import os
    from datetime import UTC, datetime

    from hardshell.eventcore import followup as fu
    from hardshell.feedback.files import iso

    payload: dict = {
        "schema": fu.CHECK_SCHEMA,
        "kind": kind,
        "created_at": iso(datetime.now(UTC)),
        "ref": ref,
    }
    try:
        payload["after"] = fu.parse_duration(after)
        payload["every"] = fu.parse_duration(every)
        payload["tries"] = tries
        for key, value in (("alert", alert), ("expr", expr), ("request", request), ("case", case)):
            if value is not None:
                payload[key] = value
        if label:
            pairs = [item.partition("=") for item in label]
            if any(not sep for _, sep, _ in pairs):
                raise fu.CheckInvalid("--label must be k=v")
            payload["labels"] = {k: v for k, _, v in pairs}
        spec = fu.parse_check(payload)
    except fu.CheckInvalid as exc:
        typer.echo(f"invalid check: {exc}", err=True)
        raise typer.Exit(2) from exc
    inbox = state_dir / "inbox"
    inbox.mkdir(mode=0o750, parents=True, exist_ok=True)
    tmp = inbox / f".check-{spec.check_id}.tmp"
    final = inbox / f"check-{spec.check_id}.json"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(spec.as_payload(), sort_keys=True))
    os.replace(tmp, final)
    typer.echo(spec.check_id)


@ops_app.command(name="verbs")
def ops_verbs_command() -> None:
    """List the allow-listed verbs and the only values their arguments may take."""
    from hardshell.opsq.verbs import VERBS

    catalog = {
        name: {
            "summary": spec.summary,
            "args": {arg.name: list(arg.choices) for arg in spec.args},
            "timeout_seconds": spec.timeout_seconds,
        }
        for name, spec in VERBS.items()
    }
    typer.echo(json.dumps(catalog, indent=2, ensure_ascii=False))


@ops_app.command(name="request")
def ops_request_command(
    verb: Annotated[str, typer.Argument(help="Verb from `hardshell ops verbs`")],
    args: Annotated[list[str] | None, typer.Argument(help="Verb arguments (enums only)")] = None,
    reason: Annotated[str, typer.Option("--reason", help="Why (kept in the audit log)")] = "",
    ref: Annotated[str, typer.Option("--ref", help="Orca item / PR this is for")] = "",
    requested_by: Annotated[
        str, typer.Option("--requested-by", help="Self-asserted name (the file owner is audited)")
    ] = "",
    spool: _SpoolOption = _OPS_SPOOL,
    wait: Annotated[
        float, typer.Option("--wait", min=0, help="Seconds to wait for the result (0 = don't)")
    ] = 0.0,
) -> None:
    """Write a request atomically into the root-side queue. Exit 64 if it would be refused."""
    import getpass

    from hardshell.opsq.client import (
        ClientError,
        ResultNotFoundError,
        submit_request,
        wait_for_result,
    )
    from hardshell.opsq.verbs import RequestInvalid, build_request

    try:
        request = build_request(
            verb,
            list(args or []),
            requested_by=requested_by or getpass.getuser(),
            reason=reason,
            ref=ref,
        )
    except RequestInvalid as exc:
        typer.echo(f"request refused locally: {exc.code} (see `hardshell ops verbs`)", err=True)
        raise typer.Exit(64) from exc
    try:
        request_id, path = submit_request(request, spool)
    except ClientError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(73) from exc
    typer.echo(json.dumps({"id": request_id, "path": str(path), "request": request.as_dict()}))
    if wait <= 0:
        return
    try:
        result = wait_for_result(request_id, spool, timeout=wait)
    except ResultNotFoundError as exc:
        typer.echo(
            f"no result yet for {request_id}; poll `hardshell ops result {request_id}`", err=True
        )
        raise typer.Exit(3) from exc
    except ClientError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(73) from exc
    typer.echo(json.dumps(result, indent=2, ensure_ascii=False))
    if result.get("outcome") != "ok":
        raise typer.Exit(1)


@ops_app.command(name="result")
def ops_result_command(
    request_id: Annotated[str, typer.Argument(help="Id printed by `hardshell ops request`")],
    spool: _SpoolOption = _OPS_SPOOL,
    wait: Annotated[float, typer.Option("--wait", min=0, help="Seconds to wait")] = 0.0,
) -> None:
    """Read a result. Exit 0 = ok, 1 = any other outcome, 3 = not available yet."""
    from hardshell.opsq.client import ClientError, ResultNotFoundError, wait_for_result

    try:
        result = wait_for_result(request_id, spool, timeout=wait)
    except ResultNotFoundError as exc:
        typer.echo(f"no result yet for {request_id}", err=True)
        raise typer.Exit(3) from exc
    except ClientError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(73) from exc
    typer.echo(json.dumps(result, indent=2, ensure_ascii=False))
    untrusted = result.get("untrusted")
    if isinstance(untrusted, dict):
        # stderr only: stdout stays the JSON result for callers that parse it.
        mode = untrusted.get("mode")
        mode_text = f"{mode:04o}" if isinstance(mode, int) else "-"
        typer.echo(
            f"untrusted: {untrusted.get('path')} why={untrusted.get('why')} "
            f"owner_uid={untrusted.get('owner_uid')} mode={mode_text}",
            err=True,
        )
    if result.get("outcome") != "ok":
        raise typer.Exit(1)


@ops_app.command(name="auto-remediate")
def ops_auto_remediate_command(
    state_dir: Annotated[
        Path, typer.Option("--state-dir", help="Courtesy state and the rendered reports")
    ] = Path("/var/lib/hardshell-autoremediate"),
    report: Annotated[
        Path, typer.Option("--report", help="Daily report (runner-prune trigger)")
    ] = Path("/var/lib/hardshell-shared/daily-latest.json"),
    version: Annotated[
        Path,
        typer.Option("--version-file", help="Shared version.json (install-wheel trigger)"),
    ] = Path("/var/lib/hardshell-shared/version.json"),
    prometheus: Annotated[
        str,
        typer.Option("--prometheus", help="Prometheus API (AppRestartLoop, wheel drift)"),
    ] = "http://127.0.0.1:9099",
    spool: _SpoolOption = _OPS_SPOOL,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show what would be requested; write nothing")
    ] = False,
) -> None:
    """Request the owner-approved SOC-A verbs when their trigger fires; report results.

    AppRestartLoop firing for an allow-listed container -> restart-container; stale runner
    directories in the daily report -> runner-prune; executor venv behind the clean
    production tree -> install-wheel, once per commit. hardshell-opsd enforces every guard.
    """
    import os

    from hardshell.opsq.autoremediate import WEBHOOK_ENV, AutoRemediator, discord_notifier

    webhook = os.environ.get(WEBHOOK_ENV)
    remediator = AutoRemediator(
        state_dir=state_dir,
        spool_dir=spool,
        report=report,
        version=version,
        prometheus=prometheus,
        dry_run=dry_run,
        notify=discord_notifier(webhook) if webhook else None,
        out=typer.echo,
    )
    summary = remediator.run()
    typer.echo(json.dumps(summary, ensure_ascii=False), err=True)


def _load_opsd(config: Path):
    from hardshell.opsq.runner import OpsDaemon, OpsdRefused, load_opsd_config

    try:
        return OpsDaemon(load_opsd_config(config))
    except OpsdRefused as exc:
        typer.echo(f"opsd refused to start: {exc}", err=True)
        raise typer.Exit(78) from exc


@opsd_app.command(name="run-once")
def opsd_run_once_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned opsd config JSON")
    ] = _OPSD_CONFIG,
) -> None:
    """Drain the request queue once (what hardshell-opsd.service runs).

    Exit 0 when done or halted by a stop file (a failed request is reported in its
    result, not here), 7 when the audit log could not be written, 78 on a bad
    config or spool layout.
    """
    summary = _load_opsd(config).run_once()
    typer.echo(json.dumps(summary.as_dict(), ensure_ascii=False))
    raise typer.Exit(summary.exit_code)


@opsd_app.command(name="status")
def opsd_status_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned opsd config JSON")
    ] = _OPSD_CONFIG,
) -> None:
    """Read-only snapshot: queues, kill switch, rate window, counters, last record."""
    from hardshell.opsq.runner import OpsdRefused, load_opsd_config, opsd_status

    try:
        cfg = load_opsd_config(config)
    except OpsdRefused as exc:
        typer.echo(f"opsd config unusable: {exc}", err=True)
        raise typer.Exit(78) from exc
    typer.echo(json.dumps(opsd_status(cfg), indent=2, ensure_ascii=False))


@opsd_app.command(name="audit-verify")
def opsd_audit_verify_command(
    log: Annotated[Path, typer.Option("--log", help="Audit log to verify")] = Path(
        "/var/log/hardshell-opsd/opsd.jsonl"
    ),
) -> None:
    """Verify the audit log's hash chain (exit 1 at the first break)."""
    from hardshell.executor.daemon import verify_audit_chain

    try:
        count = verify_audit_chain(log)
    except (OSError, ValueError) as exc:
        typer.echo(f"audit chain NOT valid: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"audit chain valid: {count} records")


@opsd_app.command(name="check-script-chain")
def opsd_check_script_chain_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned opsd config JSON")
    ] = _OPSD_CONFIG,
) -> None:
    """Run the runner's trust check on apply-monitoring.sh in the current mount namespace.

    Read-only. ``--verify`` runs it under ``systemd-run`` with the unit's sandbox
    properties. Exit 0 trusted, 1 untrusted, 78 on a bad config.
    """
    from hardshell.opsq.hardening import script_chain_report
    from hardshell.opsq.runner import OpsdRefused

    try:
        report = script_chain_report(config)
    except OpsdRefused as exc:
        typer.echo(f"opsd config unusable: {exc}", err=True)
        raise typer.Exit(78) from exc
    typer.echo(json.dumps(report, ensure_ascii=False))
    raise typer.Exit(0 if report["trusted"] else 1)


@opsd_app.command(name="hardening-receipt")
def opsd_hardening_receipt_command(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Root-owned opsd config JSON")
    ] = _OPSD_CONFIG,
    receipt: Annotated[Path, typer.Option("--receipt", help="Where to write the JSON receipt")] = (
        Path("/var/lib/hardshell-opsd/hardening-receipt.json")
    ),
    unit: Annotated[str, typer.Option("--unit")] = "hardshell-opsd.service",
    path_unit: Annotated[str, typer.Option("--path-unit")] = "hardshell-opsd.path",
    timer_unit: Annotated[str, typer.Option("--timer-unit")] = "hardshell-opsd.timer",
    threshold: Annotated[
        float, typer.Option("--threshold", help="Max systemd-analyze exposure score")
    ] = 2.0,
    enabled: Annotated[
        bool,
        typer.Option(
            "--enabled/--disabled",
            help="The queue was enabled (--enable-queue): verify it live (default: verify inert)",
        ),
    ] = False,
) -> None:
    """Run read-only post-install checks and write a JSON receipt (exit 6 on fail)."""
    from hardshell.executor.hardening import write_receipt
    from hardshell.opsq.hardening import build_receipt

    result = build_receipt(
        config_path=config,
        unit=unit,
        path_unit=path_unit,
        timer_unit=timer_unit,
        threshold=threshold,
        enabled=enabled,
    )
    typer.echo(json.dumps(result, indent=2, ensure_ascii=False))
    try:
        write_receipt(result, receipt)
    except OSError as exc:
        typer.echo(f"cannot write receipt {receipt}: {exc}", err=True)
        raise typer.Exit(7) from exc
    for warning in result.get("warnings") or []:
        typer.echo(warning, err=True)
    typer.echo(f"receipt: {receipt} ({result['result']})", err=True)
    if result["result"] != "pass":
        raise typer.Exit(6)


@app.command(name="watch")
def watch(
    inventory: Annotated[
        Path | None, typer.Option(help="Normalized runtime JSON; omit to probe Docker")
    ] = None,
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("build/early-warning.json"),
    ai: Annotated[
        bool, typer.Option("--ai", help="Opt in to configured local LLM/Haiku calls")
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config with [early_warning] PHP probe rules"),
    ] = None,
) -> None:
    """Fetch official PHP/nginx advisories and prepare approval-bound cases. Never remediate."""
    asyncio.run(_run_watch(inventory, output, ai, config))


def _watch_php_policy(config_path):
    """``[early_warning]`` PHP probe rules; an unreadable config is a blocking gap."""
    try:
        return load_config(config_path).early_warning.php_policy(), None
    except Exception:
        return None, {"reason": "early_warning_config_invalid"}


def _latest_image_scan(reports_dir: Path):
    """trivy-image evidence of the newest ``reports/weekly-YYYY-MM-DD.json`` (or None)."""
    from hardshell.early_warning import load_image_scan_evidence

    try:
        candidates = sorted(reports_dir.glob("weekly-????-??-??.json"))
        if not candidates:
            return None
        latest = candidates[-1]
        if latest.stat().st_size > 256 * 1024 * 1024:
            return None
        return load_image_scan_evidence(latest)
    except (OSError, ValueError):
        return None


def _advisory_first_seen(path: Path, advisories, now):
    """Persisted first-seen stamps of nginx advisories (distro-DB lag guard)."""
    from hardshell.early_warning import update_advisory_first_seen

    try:
        ledger = json.loads(path.read_text())
    except (OSError, ValueError):
        ledger = {}
    ledger = update_advisory_first_seen(ledger, advisories, now)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(ledger, indent=1, sort_keys=True))
        temp.replace(path)
    except OSError:
        pass
    return ledger


async def _run_watch(inventory_path, output, ai, config_path=None):
    import os
    from datetime import UTC, datetime

    from hardshell.early_warning import build_report, collect_inventory
    from hardshell.intel.vendor import fetch_nginx, fetch_php
    from hardshell.php_absence import look_for_php

    state = _guardian_root() / "build" / "state"
    advisories = []
    gaps = []
    source_requests = []
    observed_stamps = []
    php_observed_at = None
    try:
        php_intel = await fetch_php(cache_dir=state / "vendor")
        for item in php_intel.get("advisories", []):
            row = dict(item)
            row["observed_at"] = php_intel.get("observed_at")
            advisories.append(row)
        gaps.extend(php_intel.get("gaps", []))
        source_requests.extend(php_intel.get("source_requests", []))
        php_observed_at = php_intel.get("observed_at")
    except Exception:
        gaps.append({"source": "php.net", "reason": "acquisition_failed"})
    php_gaps = list(gaps)
    if php_observed_at:
        observed_stamps.append(php_observed_at)
    try:
        nginx_intel = await fetch_nginx(cache_dir=state / "vendor")
        for item in nginx_intel.get("advisories", []):
            row = dict(item)
            row["observed_at"] = nginx_intel.get("observed_at")
            advisories.append(row)
        gaps.extend(nginx_intel.get("gaps", []))
        source_requests.extend(nginx_intel.get("source_requests", []))
        if nginx_intel.get("observed_at"):
            observed_stamps.append(nginx_intel["observed_at"])
    except Exception:
        gaps.append({"source": "nginx.org", "reason": "acquisition_failed"})
    from hardshell.intel.kev import fetch_kev_catalog

    try:
        kev = await fetch_kev_catalog(cache_path=state / "kev" / "kev-catalog.json")
    except Exception:
        kev = {"observed_at": None, "cves": {}}
    intel = {
        "observed_at": min(observed_stamps) if observed_stamps else None,
        "advisories": advisories,
        "gaps": gaps,
        "source_requests": source_requests,
    }
    php_absent = False
    try:
        if inventory_path:
            if inventory_path.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("inventory_too_large")
            inventory = json.loads(inventory_path.read_text())
        else:
            php_policy, config_gap = _watch_php_policy(config_path)
            inventory = await asyncio.to_thread(collect_inventory, php_policy=php_policy)
            # The probes see only what runs right now, so the files are searched every time.
            php_absent, file_gaps = await asyncio.to_thread(look_for_php, inventory)
            inventory["gaps"] = [*inventory["gaps"], *file_gaps]
            # News of PHP that is missing matters only when there may be a PHP to warn about.
            php_absent = php_absent and bool(php_gaps)
            if php_absent:
                intel["gaps"] = gaps[len(php_gaps) :]
                nginx_stamps = observed_stamps[1:] if php_observed_at else observed_stamps
                intel["observed_at"] = min(nginx_stamps) if nginx_stamps else None
            if config_gap:
                inventory["gaps"] = [*inventory.get("gaps", []), config_gap]
        now = datetime.now(UTC)
        first_seen = (
            _advisory_first_seen(state / "nginx-advisory-first-seen.json", advisories, now)
            if any(a.get("product") == "nginx" for a in advisories)
            else None
        )
        result = build_report(
            intel,
            inventory,
            now,
            image_scan=_latest_image_scan(_guardian_root() / "reports"),
            advisory_first_seen=first_seen,
            kev=kev,
        )
        if php_absent:
            result["php_confirmed_absent"] = True
    except Exception:
        result = {
            "schema_version": 1,
            "generated_at": datetime.now(UTC).isoformat(),
            "status": "insufficient_evidence",
            "cases": [],
            "execution_enabled": False,
            "feed_gaps": intel.get("gaps", []) + [{"reason": "inventory_failed"}],
        }
    if ai:
        from hardshell.analysis.budget import BudgetDeniedError, BudgetLedger
        from hardshell.analysis.readiness import local_readiness
        from hardshell.analysis.triage import policy_enabled, triage_batch

        try:
            budget = BudgetLedger(state / "ai")
        except BudgetDeniedError:
            budget = None

        haiku_key = os.environ.get("ANTHROPIC_API_KEY")
        if budget is not None:
            result["ai_readiness"] = {
                "llm": await local_readiness(
                    budget,
                    os.environ.get("HARDSHELL_LLM_URL"),
                    os.environ.get("HARDSHELL_LLM_MODEL"),
                )
            }
            # Haiku is off unless the policy enables it: a disabled provider is
            # not checked, contacted or reported as unavailable.
            if policy_enabled(budget.policy, "haiku"):
                result["ai_readiness"]["haiku"] = (
                    budget.readiness("haiku")
                    if haiku_key
                    else {"status": "unavailable", "reason": "provider_key_missing"}
                )
        else:
            result["ai_readiness"] = {
                "llm": {"status": "unavailable", "reason": "budget_store_unavailable"}
            }

        # The deterministic table first; a model only for the cases it cannot decide.
        # Cases go highest priority first (public exposure, then severity); what the daily
        # caps cannot cover is deferred and listed, never dropped. AI output is advice only.
        result["ai_triage"] = await triage_batch(
            result["cases"],
            readiness=result["ai_readiness"],
            feed_gaps=result["feed_gaps"],
            budget=budget,
            llm_url=os.environ.get("HARDSHELL_LLM_URL"),
            llm_model=os.environ.get("HARDSHELL_LLM_MODEL"),
            haiku_key=haiku_key,
            watch_started=PROCESS_STARTED,
        )
    if ai and budget is not None:
        try:
            result["ai_budget_usage"] = budget.totals()
            for provider, current in list(result["ai_readiness"].items()):
                capacity = budget.readiness(provider)
                if current.get("status") == "ready" and capacity["status"] != "ready":
                    result["ai_readiness"][provider] = capacity
                else:
                    current["budget"] = capacity
        except (BudgetDeniedError, OSError):
            result["ai_budget_usage"] = {"error": "budget_store_unavailable"}
    try:
        import socket

        from hardshell.reporters.discord import deliver_early_warning

        delivery = await deliver_early_warning(
            result,
            socket.gethostname(),
            state_path=state / "early-warning-alerts.json",
        )
        result["notification"] = {k: v for k, v in delivery.items() if k != "ok"}
        if result.get("status") == "actionable" and not delivery.get("ok"):
            console.print("[yellow]Discord HIGH notify failed or webhook unset[/yellow]")
        # Separate daily tier for affected, public-facing cases that are not actionable. Its
        # outcome is kept apart from ``notification`` so it never feeds the HIGH alert health.
        from hardshell.reporters.discord import deliver_early_warning_notify_tier

        try:
            tier = await deliver_early_warning_notify_tier(
                result,
                socket.gethostname(),
                state_path=state / "early-warning-notify-tier.json",
            )
            result["notify_tier"] = {k: v for k, v in tier.items() if k != "ok"}
        except Exception:
            result["notify_tier"] = {
                "channel": "discord",
                "tier": "notify",
                "status": "failed",
                "checked_at": datetime.now(UTC).isoformat(),
                "last_error": "local_notify_error",
            }
    except Exception:
        result["notification"] = {
            "channel": "discord",
            "status": "failed",
            "checked_at": datetime.now(UTC).isoformat(),
            "last_error": "local_notify_error",
        }
        console.print("[yellow]Discord HIGH notify skipped due to local error[/yellow]")
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix(".tmp")
    temp.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    temp.chmod(0o600)
    temp.replace(output)
    console.print(
        f"Early warning: {len(result['cases'])} cases; {result['status']}; saved to {output}"
    )
    exit_status, notes = watch_exit_status(result, ai=ai)
    pushgateway_url = os.environ.get("HARDSHELL_PUSHGATEWAY_URL", "").strip()
    if pushgateway_url:
        from hardshell.watch_metrics import push_watch_metrics

        if not await push_watch_metrics(result, pushgateway_url, exit_status=exit_status):
            console.print("[yellow]Pushgateway metrics push skipped/failed[/yellow]")
        from hardshell.scan_restore import restore_scan_metrics

        # A Pushgateway restart drops the scan series until the next scan; put them back.
        for note in await restore_scan_metrics(pushgateway_url, _guardian_root() / "reports"):
            console.print(note)
    for note in notes:
        console.print(note)
    if exit_status:
        raise typer.Exit(exit_status)


def watch_exit_status(result: dict, *, ai: bool) -> tuple[int, list[str]]:
    """Exit status of a finished watch run, and the console lines that explain it.

    3 means AI was unavailable or a call failed. AI is advice only, so the report is still
    complete and valid: the share step publishes it on 0, 2 and 3 (see
    operations/share/hardshell-share-report.sh). 3 wins over 2 so the AI outage is visible;
    feed and coverage gaps stay visible in their own metrics and in the report.
    """
    from hardshell.early_warning import blocking_coverage_gaps

    notes = []
    if ai:
        for provider, readiness in result.get("ai_readiness", {}).items():
            if readiness.get("status") != "ready":
                notes.append(f"AI unavailable ({provider}): {readiness.get('reason')}")
        if any(
            "failed" in [c.get("ai_review", {}).get(p) for p in ("llm", "haiku")]
            for c in result["cases"]
        ):
            notes.append("AI call failed; cases retained for review")
        if notes:
            return 3, notes
    if result["feed_gaps"] or blocking_coverage_gaps(result.get("coverage_gaps")):
        return 2, notes
    return 0, notes


# ── Guardian (paid) ─────────────────────────────────────────────────────────


def _run_guardian(action):
    """Run one Guardian action. Failures print fixed text only, never a traceback: its frames
    would hold the licence key and the scan contents."""
    from hardshell.guardian import EXIT_RETRY, GuardianError

    try:
        return action()
    except GuardianError as error:
        message, code = str(error), error.exit_code
    except Exception as error:
        message, code = f"unexpected failure ({type(error).__name__})", EXIT_RETRY
    typer.echo(f"guardian: {message}", err=True)
    raise typer.Exit(code)


@guardian_app.command("activate")
def guardian_activate(
    node_id: Annotated[str, typer.Option("--node-id", help="A name you choose for this machine")],
    key_file: Annotated[
        str, typer.Option("--key-file", help="File with the licence key (mode 0600), or - (stdin)")
    ],
    replace: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Replace another registration stored here although its trust page may be public",
        ),
    ] = False,
) -> None:
    """Register this machine with a licence key read from a file or standard input."""
    from hardshell import guardian

    typer.echo("\n".join(_run_guardian(lambda: guardian.activate(node_id, key_file, replace))))


@guardian_app.command("send")
def guardian_send(
    scan: Annotated[Path, typer.Option("--scan", help="JSON report of hardshell scan")],
    early_warning: Annotated[
        Path, typer.Option("--early-warning", help="JSON report of hardshell watch")
    ],
    slug: Annotated[
        str | None, typer.Option("--slug", help="Public name; publishes the trust page")
    ] = None,
    remediation_dir: Annotated[
        Path | None,
        typer.Option(
            "--remediation-dir",
            help="Folder with remediation receipts (default: build/remediation); only their "
            "number and digests are sent",
        ),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Print everything that would be sent, send nothing")
    ] = False,
) -> None:
    """Send the posture summary once (exit 1: retry later, 2: action needed, 3: bad report)."""
    from hardshell import guardian

    root = Path(os.environ.get("HARDSHELL_HOME") or Path.cwd())
    receipts = remediation_dir or root / "build" / "remediation"
    inputs = (scan, early_warning, receipts, slug, remediation_dir is not None)
    if dry_run:
        shown, notes = _run_guardian(lambda: guardian.dry_run(*inputs))
        typer.echo(json.dumps(shown, indent=2, ensure_ascii=False))
    else:
        lines, notes = _run_guardian(lambda: guardian.send(*inputs))
        typer.echo("\n".join(lines))
    for note in notes:
        typer.echo(f"guardian: note: {note}", err=True)


@guardian_app.command("status")
def guardian_status() -> None:
    """Show the last successful send, the expiry and the trust page URL."""
    from hardshell import guardian

    typer.echo("\n".join(_run_guardian(guardian.status)))


def _run_guardian_page(action, *, public: bool) -> None:
    """Print what the server answered, then what a stranger sees at the page's address."""
    from hardshell import guardian

    lines, slug = _run_guardian(action)
    typer.echo("\n".join(lines))
    if slug is not None:
        typer.echo("Checking the public address (up to 80 seconds) ...")
        typer.echo(_run_guardian(lambda: guardian.check_page(slug, public)))
    elif not public:
        typer.echo(
            "No address was checked: the public name is not known here. "
            "If you published a page, open its address. A page that was published with another "
            "licence key is not changed by this."
        )


@guardian_app.command("unpublish")
def guardian_unpublish() -> None:
    """Take the trust page down; the machine stays registered and sending goes on."""
    from hardshell import guardian

    _run_guardian_page(guardian.unpublish, public=False)


@guardian_app.command("publish")
def guardian_publish(
    slug: Annotated[
        str | None, typer.Option("--slug", help="Another public name (default: the one you had)")
    ] = None,
) -> None:
    """Show the trust page again after unpublish: anyone can open it."""
    from hardshell import guardian

    _run_guardian_page(lambda: guardian.publish(slug), public=True)


@guardian_app.command("deactivate")
def guardian_deactivate(
    local_only: Annotated[
        bool,
        typer.Option(
            "--local-only",
            help="Only delete the files here, without the server: the trust page STAYS PUBLIC",
        ),
    ] = False,
    page_may_be_public: Annotated[
        bool,
        typer.Option(
            "--page-may-be-public",
            help="With --local-only: delete the key although the trust page is or may be public",
        ),
    ] = False,
    node_id: Annotated[
        str | None,
        typer.Option("--node-id", help="A machine whose files are gone (with --key-file)"),
    ] = None,
    key_file: Annotated[
        str | None,
        typer.Option("--key-file", help="File with the licence key (mode 0600), or - (stdin)"),
    ] = None,
) -> None:
    """Take the trust page down, remove the registration on the server, then delete the key here."""
    from hardshell import guardian

    if page_may_be_public and not local_only:
        typer.echo("guardian: --page-may-be-public goes only with --local-only", err=True)
        raise typer.Exit(guardian.EXIT_ACTION)
    if not local_only:
        _run_guardian_page(lambda: guardian.deactivate(node_id, key_file), public=False)
        return
    if node_id is not None or key_file is not None:
        typer.echo("guardian: --local-only does not go with --node-id or --key-file", err=True)
        raise typer.Exit(guardian.EXIT_ACTION)
    typer.echo("\n".join(_run_guardian(lambda: guardian.deactivate_local(page_may_be_public))))


# ── Internal async implementations ──────────────────────────────────────────


async def _run_scan(cfg: ScanConfig) -> None:
    from hardshell.scanners import SCANNER_CLASSES, get_scanner, list_available_scanners
    from hardshell.scanners.base import ScanIncompleteError

    available = list_available_scanners()
    scanners_to_run = []
    scanner_status = {}
    scanner_evidence = {}
    for name in cfg.scanners:
        if name == "all":
            scanners_to_run = [get_scanner(n) for n in available]
            # Not installed is not "nothing found": say which ones were left out.
            for missing in (n for n in SCANNER_CLASSES if n not in available):
                scanner_status[missing] = "unavailable"
                console.print(f"[yellow]Scanner '{missing}' not available, skipping[/yellow]")
            break
        if name in available:
            scanners_to_run.append(get_scanner(name))
        else:
            scanner_status[name] = "unavailable"
            console.print(f"[yellow]Scanner '{name}' not available, skipping[/yellow]")

    if not scanners_to_run:
        result = ScanResult(
            hostname=socket.gethostname(), status="partial", scanner_status=scanner_status
        )
        _output_report(result, cfg)
        console.print("[red]No scanners available to run.[/red]")
        raise typer.Exit(2)

    console.print(
        f"[bold]hardshell[/bold] v{__version__} — "
        f"running {len(scanners_to_run)} scanner(s): "
        f"{', '.join(s.name for s in scanners_to_run)}"
    )

    all_findings = []
    for s in scanners_to_run:
        console.print(f"\n[cyan]▶ Running {s.name} scanner...[/cyan]")
        try:
            findings = await s.scan(cfg)
        except Exception as exc:
            scanner_status[s.name] = "failed"
            if isinstance(getattr(s, "evidence", None), dict):
                scanner_evidence[s.name] = s.evidence
            console.print("  [red]Scan failed; evidence is incomplete[/red]")
            if isinstance(exc, ScanIncompleteError):
                console.print(f"  Kept {len(exc.findings)} finding(s) from what was covered")
                all_findings.extend(exc.findings)
            continue
        scanner_status[s.name] = "ok"
        if isinstance(getattr(s, "evidence", None), dict):
            scanner_evidence[s.name] = s.evidence
        console.print(f"  Found {len(findings)} finding(s)")
        all_findings.extend(findings)

    all_findings, allowlisted = _apply_allowlist(all_findings, cfg)

    kev_checked = False
    if cfg.enrich:
        console.print("\n[cyan]▶ Enriching with CTI data...[/cyan]")
        from hardshell.intel.epss import enrich_epss
        from hardshell.intel.kev import enrich_kev

        matched = await enrich_kev([*all_findings, *allowlisted])
        completed, _ = scanner_outcomes(scanner_status, scanner_evidence)
        kev_checked = matched and bool(completed & HOST_VULNERABILITY_SCANNERS)
        await enrich_epss(all_findings)

    from hardshell.analysis.scorer import score_findings

    score_findings(all_findings)

    result = ScanResult(
        hostname=socket.gethostname(),
        os_info=f"{platform.system()} {platform.release()}",
        scanners_used=[s.name for s in scanners_to_run],
        findings=all_findings,
        summary=ScanSummary.from_findings(all_findings),
        status="complete" if all(v == "ok" for v in scanner_status.values()) else "partial",
        scanner_status=scanner_status,
        scanner_evidence=scanner_evidence,
        kev_checked=kev_checked,
        allowlisted=count_allowlisted(allowlisted),
    )

    if cfg.analyze:
        console.print("\n[cyan]▶ Running LLM analysis...[/cyan]")
        from hardshell.analysis.llm import analyze

        result.llm_analysis = await analyze(result)

    _output_report(result, cfg)
    if result.status != "complete":
        raise typer.Exit(2)


async def _run_fix(
    dry_run: bool,
    tier: str,
    report_path: Path | None,
    output: str | None,
    config_path: Path | None,
) -> None:
    from hardshell.remediate.actions import RemediationTier
    from hardshell.remediate.runner import execute_auto, render_fix_script

    cfg = load_config(config_path)

    # Load findings from report
    findings = []
    if report_path and report_path.exists():
        data = json.loads(report_path.read_text())
        result = ScanResult.model_validate(data)
        findings = result.findings
    else:
        console.print("[yellow]No report specified. Run 'hardshell scan' first.[/yellow]")
        raise typer.Exit(1)

    if dry_run:
        tiers = None if tier == "all" else [RemediationTier(tier)]
        script = render_fix_script(findings, tiers=tiers)
        if output:
            Path(output).write_text(script)
            console.print(f"[green]Fix script saved to {output}[/green]")
        else:
            console.print(script)
        return

    # Execute AUTO tier
    if not cfg.remediate.auto_enabled:
        console.print("[yellow]auto_enabled=false in config. Skipping execution.[/yellow]")
        return

    console.print("[cyan]▶ Executing AUTO-tier remediations...[/cyan]")
    result_exec = await execute_auto(findings)

    for action, _ in result_exec.succeeded:
        console.print(f"  [green]✓[/green] {action.title}")
    for action, err in result_exec.failed:
        console.print(f"  [red]✗[/red] {action.title}: {err[:80]}")

    if result_exec.all_ok:
        console.print("\n[green]All auto-remediations succeeded.[/green]")
    else:
        console.print("\n[red]Some remediations failed — check logs.[/red]")
        raise typer.Exit(1)


async def _run_notify(
    report_path: Path,
    prev_path: Path | None,
    webhook_url: str | None,
    config_path: Path | None,
) -> None:
    from hardshell.delta import compare_results
    from hardshell.remediate.actions import RemediationTier
    from hardshell.remediate.generator import plan_actions
    from hardshell.reporters.discord import notify_delta, notify_proposals

    if not report_path.exists():
        console.print(f"[red]Report not found: {report_path}[/red]")
        raise typer.Exit(1)

    data = json.loads(report_path.read_text())
    result = ScanResult.model_validate(data)

    # Delta notification
    delta = compare_results(prev_path, result)
    await notify_delta(delta, result.hostname, webhook_url)
    if delta.has_new_critical_high:
        console.print(
            f"[green]Delta notification sent ({len(delta.new_findings)} new findings)[/green]"
        )
    else:
        console.print("[dim]No new CRITICAL/HIGH findings — notification skipped[/dim]")

    # APPROVE-tier proposals
    proposals = plan_actions(result.findings, tiers=[RemediationTier.APPROVE])
    if proposals:
        from hardshell.reporters.discord import notify_proposals

        await notify_proposals(proposals, result.hostname, webhook_url)
        console.print(f"[cyan]Proposals sent ({len(proposals)} actions)[/cyan]")


def _output_report(result: ScanResult, cfg: ScanConfig) -> None:
    if cfg.format == "json":
        from hardshell.reporters.json_report import render_json

        text = render_json(result)
    elif cfg.format == "markdown":
        from hardshell.reporters.markdown import render_markdown

        text = render_markdown(result)
    else:
        from hardshell.reporters.terminal import render_terminal

        render_terminal(result, console)
        return

    if cfg.output:
        output_path = Path(cfg.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        console.print(f"\n[green]Report saved to {output_path}[/green]")
    else:
        console.print(text)


def _apply_allowlist(findings, cfg):
    """``(kept, suppressed)``. The report counts the suppressed ones without naming them."""
    kept, suppressed = [], []
    for f in findings:
        match = False
        for entry in cfg.allowlist:
            if entry.finding_id != f.id:
                continue
            if not entry.affected or any(a == f.affected for a in entry.affected):
                match = True
                break
        if match:
            suppressed.append(f)
        else:
            kept.append(f)
    if suppressed:
        console.print(f"  [yellow]↳ Allowlist suppressed {len(suppressed)} finding(s)[/yellow]")
    return kept, suppressed
