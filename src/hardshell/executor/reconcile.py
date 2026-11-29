"""Operator reconciliation of UNKNOWN and expired resource leases (#26).

Fail closed: listing is read-only, but clearing a lease needs an explicit plan id
and one of two root-controlled acknowledgements:

- ``--operator NAME`` while running as root (euid 0), or
- a root-owned acknowledgement file (default ``/etc/hardshell-executor/reconcile.ack``)
  that is a regular file, not a symlink, not group/other-writable, and lists the
  plan id on a line of its own. This lets the ledger owner (``hardshell-exec``)
  clear exactly the plan root has staged, without a root shell.

Only an UNKNOWN or expired lease can be cleared; a live lease is refused because
its holder may still commit. Every action, including a refusal and a plain listing,
is written to the executor audit log before (intent) and after (result) the change.
If the intent cannot be audited, nothing is cleared.

The operator is expected to have checked the provider (Coolify) before clearing:
clearing records the operator's judgement, it does not verify anything itself.
The daemon's global ``UNKNOWN.latch`` file is separate and still removed by hand.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from uuid import UUID

from hardshell.executor.daemon import AuditLog, AuditUnavailable
from hardshell.executor.replay import LEASE_UNKNOWN, LeaseRecord, PersistentReplayStore
from hardshell.executor.verify import ExecutorDenied

DEFAULT_ACK_FILE = Path("/etc/hardshell-executor/reconcile.ack")
_OPERATOR = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


class ReconcileRefused(PermissionError):  # noqa: N818 - mirrors ExecutorDenied naming
    """The clear was not authorized or not safe; nothing changed."""


def reconcilable(store: PersistentReplayStore) -> list[LeaseRecord]:
    """UNKNOWN and expired leases: the ones only an operator can clear."""
    now = store.clock()
    return [lease for lease in store.leases() if lease.state == LEASE_UNKNOWN or lease.expired(now)]


def list_leases(store: PersistentReplayStore, audit: AuditLog) -> list[dict[str, Any]]:
    now = store.clock()
    leases = reconcilable(store)
    try:
        audit.append(
            "reconcile.list",
            count=len(leases),
            plan_ids=[lease.plan_id for lease in leases],
        )
    except AuditUnavailable as exc:
        raise ReconcileRefused("audit_unavailable") from exc
    return [lease.to_json(now) for lease in leases]


def ack_file_allows(path: Path, plan_id: str, *, trusted_uids: Iterable[int] = (0,)) -> bool:
    """True iff a trusted-owner, non-writable-by-others regular file names the plan."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in set(trusted_uids)
            or info.st_mode & 0o022
            or info.st_size > 65_536
        ):
            return False
        with os.fdopen(fd, "rb", closefd=False) as handle:
            text = handle.read(65_537).decode("utf-8", errors="replace")
    except OSError:
        return False
    finally:
        os.close(fd)
    return plan_id in {line.strip() for line in text.splitlines()}


def _authorize(
    plan_id: str,
    operator: str | None,
    ack_file: Path | None,
    euid: int,
    trusted_uids: Iterable[int],
) -> tuple[str, str | None]:
    if operator is not None:
        if not _OPERATOR.fullmatch(operator):
            raise ReconcileRefused("invalid_operator_name")
        if euid != 0:
            raise ReconcileRefused("operator_ack_requires_root")
        return "operator", operator
    if ack_file is not None and ack_file_allows(ack_file, plan_id, trusted_uids=trusted_uids):
        return "ack_file", None
    raise ReconcileRefused("acknowledgement_required")


def clear_lease(
    store: PersistentReplayStore,
    audit: AuditLog,
    plan_id: str,
    *,
    operator: str | None = None,
    ack_file: Path | None = DEFAULT_ACK_FILE,
    euid: int | None = None,
    trusted_uids: Iterable[int] = (0,),
) -> dict[str, Any]:
    """Clear one UNKNOWN or expired lease. Raises ReconcileRefused; never partial."""
    euid = os.geteuid() if euid is None else euid
    trusted = tuple(trusted_uids)

    def refuse(reason: str) -> ReconcileRefused:
        try:
            audit.append("reconcile.denied", plan_id=plan_id, operator=operator, reason=reason)
        except AuditUnavailable:
            reason = f"{reason};audit_degraded"
        return ReconcileRefused(reason)

    try:
        canonical = str(UUID(plan_id))
    except (ValueError, TypeError):
        raise refuse("invalid_plan_id") from None
    if canonical != plan_id:
        raise refuse("invalid_plan_id")
    try:
        via, who = _authorize(plan_id, operator, ack_file, euid, trusted)
    except ReconcileRefused as exc:
        raise refuse(str(exc)) from None
    try:
        audit.append("reconcile.intent", plan_id=plan_id, via=via, operator=who, euid=euid)
    except AuditUnavailable as exc:
        raise ReconcileRefused("audit_unavailable") from exc
    try:
        record = store.reconcile_clear(plan_id)
    except ExecutorDenied as exc:
        raise refuse(str(exc)) from None
    result = record.to_json(store.clock())
    status = "cleared"
    try:
        audit.append(
            "reconcile.cleared",
            plan_id=plan_id,
            via=via,
            operator=who,
            lease=result,
        )
    except AuditUnavailable:
        status = "cleared;audit_degraded"
    _fix_sidecar_ownership(store.path, euid)
    return {"status": status, "via": via, "lease": result}


def _fix_sidecar_ownership(db_path: Path, euid: int) -> None:
    """Root running reconcile must not leave root-owned WAL/SHM files behind,
    or the daemon (hardshell-exec) could no longer open its own ledger."""
    if euid != 0:
        return
    try:
        info = os.stat(db_path)
    except OSError:
        return
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        try:
            if sidecar.is_symlink():
                continue
            os.chown(sidecar, info.st_uid, info.st_gid, follow_symlinks=False)
        except OSError:
            continue
