"""Durable, atomic replay barrier and resource leases (#26).

A claim is consumed BEFORE side effects. The same transaction takes a fenced,
per-resource lease, so two different valid plans for the same provider resource
can never both reach a write handler, whichever executor process they arrive at.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from hardshell.executor.contract import AuthorizedPlan
from hardshell.executor.verify import ExecutorDenied

RESOURCE_LOCKED = "resource_locked"
FENCE_STALE = "fencing_token_stale"
LEASE_HELD = "held"
LEASE_UNKNOWN = "unknown"


class ResourceLocked(ExecutorDenied):
    """Another plan holds (or left behind) the lease for this resource."""

    def __init__(self) -> None:
        super().__init__(RESOURCE_LOCKED)


class FenceRejected(ExecutorDenied):
    """The caller's fencing token is no longer current: it must not commit."""

    def __init__(self) -> None:
        super().__init__(FENCE_STALE)


@dataclass(frozen=True)
class LeaseGrant:
    """What a lease holder carries: the fencing token travels with the adapter call."""

    adapter_id: str
    resource_kind: str
    resource_id: str
    plan_id: str
    fence: int
    holder_pid: int
    acquired_at: float
    expires_at: float


@dataclass(frozen=True)
class LeaseRecord:
    adapter_id: str
    resource_kind: str
    resource_id: str
    plan_id: str
    fence: int
    holder_pid: int
    acquired_at: float
    expires_at: float
    state: str
    reason: str | None

    def expired(self, now: float) -> bool:
        return self.expires_at <= now

    def to_json(self, now: float) -> dict[str, object]:
        return {**asdict(self), "expired": self.expired(now)}


_LEASE_COLUMNS = (
    "adapter_id, resource_kind, resource_id, plan_id, fence, holder_pid,"
    " acquired_at, expires_at, state, reason"
)


def _resource_key(plan: AuthorizedPlan) -> tuple[str, str, str]:
    return (plan.adapter_id, str(plan.resource_kind), plan.resource_id)


class PersistentReplayStore:
    """SQLite on local durable storage, shared by executor processes on a node.

    Storage owner must provision a private 0700 parent directory. A restart does
    not clear claims or leases; an unknown operation must be reconciled, never
    auto-retried, and an expired lease is never silently reused.
    """

    def __init__(self, path: Path, *, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path)
        # Wall clock on purpose: lease expiry must survive a restart.
        self.clock = clock
        parent = self.path.parent
        if not parent.is_dir() or parent.is_symlink():
            raise ExecutorDenied("replay store parent must already exist")
        parent_info = parent.stat()
        if parent_info.st_mode & 0o077:
            raise ExecutorDenied("replay directory is accessible by other users")
        if self.path.is_symlink():
            raise ExecutorDenied("replay store symlinks are prohibited")
        if not self.path.exists():
            try:
                fd = os.open(
                    self.path,
                    os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                os.close(fd)
            except FileExistsError:
                pass
        if not stat.S_ISREG(self.path.stat().st_mode) or self.path.stat().st_mode & 0o077:
            raise ExecutorDenied("replay database must be a private regular file")
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS claims ("
                " tenant TEXT NOT NULL, executor TEXT NOT NULL, nonce TEXT NOT NULL,"
                " plan_id TEXT NOT NULL, claimed_at TEXT NOT NULL,"
                " status TEXT NOT NULL DEFAULT 'claimed',"
                " provider_ids_json TEXT NOT NULL DEFAULT '[]',"
                " PRIMARY KEY (tenant, executor, nonce),"
                " UNIQUE (tenant, executor, plan_id))"
            )
            # One row per locked provider resource. A released lease is deleted; an
            # UNKNOWN or expired one stays until `hardshell executor reconcile`.
            db.execute(
                "CREATE TABLE IF NOT EXISTS leases ("
                " adapter_id TEXT NOT NULL, resource_kind TEXT NOT NULL,"
                " resource_id TEXT NOT NULL, plan_id TEXT NOT NULL UNIQUE,"
                " fence INTEGER NOT NULL, holder_pid INTEGER NOT NULL,"
                " acquired_at REAL NOT NULL, expires_at REAL NOT NULL,"
                " state TEXT NOT NULL DEFAULT 'held', reason TEXT,"
                " PRIMARY KEY (adapter_id, resource_kind, resource_id))"
            )
            # Fencing tokens come from a single counter that never goes backwards,
            # even when lease rows are deleted.
            db.execute(
                "CREATE TABLE IF NOT EXISTS lease_fence ("
                " id INTEGER PRIMARY KEY CHECK (id = 1), last INTEGER NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO lease_fence(id, last) VALUES (1, 0)")

    def _write(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    # ------------------------------------------------------------------ claims
    def claim(
        self, plan: AuthorizedPlan, *, lease_ttl_seconds: float | None = None
    ) -> LeaseGrant | None:
        """Consume the plan and, with a TTL, take the resource lease atomically.

        Returns the LeaseGrant (or None without a TTL). Raises ExecutorDenied with
        "duplicate plan or nonce" or "resource_locked"; on either, nothing changed.
        """
        if lease_ttl_seconds is not None and lease_ttl_seconds <= 0:
            raise ValueError("lease TTL must be positive")
        grant: LeaseGrant | None = None
        try:
            with self._write() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "INSERT INTO claims(tenant, executor, nonce, plan_id, claimed_at) "
                        "VALUES(?,?,?,?,datetime('now'))",
                        (plan.tenant_id, plan.executor_id, str(plan.nonce), str(plan.plan_id)),
                    )
                    if lease_ttl_seconds is not None:
                        grant = self._acquire(db, plan, lease_ttl_seconds)
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.IntegrityError as exc:
            raise ExecutorDenied("duplicate plan or nonce") from exc
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc
        return grant

    def _acquire(self, db: sqlite3.Connection, plan: AuthorizedPlan, ttl: float) -> LeaseGrant:
        key = _resource_key(plan)
        row = db.execute(
            "SELECT 1 FROM leases WHERE adapter_id=? AND resource_kind=? AND resource_id=?",
            key,
        ).fetchone()
        if row is not None:
            # Held, UNKNOWN or expired: all deny. No blind TTL reuse.
            raise ResourceLocked()
        db.execute("UPDATE lease_fence SET last = last + 1 WHERE id = 1")
        (fence,) = db.execute("SELECT last FROM lease_fence WHERE id = 1").fetchone()
        now = self.clock()
        grant = LeaseGrant(
            adapter_id=key[0],
            resource_kind=key[1],
            resource_id=key[2],
            plan_id=str(plan.plan_id),
            fence=int(fence),
            holder_pid=os.getpid(),
            acquired_at=now,
            expires_at=now + ttl,
        )
        db.execute(
            f"INSERT INTO leases({_LEASE_COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?,NULL)",
            (
                grant.adapter_id,
                grant.resource_kind,
                grant.resource_id,
                grant.plan_id,
                grant.fence,
                grant.holder_pid,
                grant.acquired_at,
                grant.expires_at,
                LEASE_HELD,
            ),
        )
        return grant

    def is_consumed(self, plan: AuthorizedPlan) -> bool:
        """Read-only replay check for dry runs; an unreadable ledger counts as consumed."""
        try:
            with sqlite3.connect(self.path, timeout=5) as db:
                row = db.execute(
                    "SELECT 1 FROM claims WHERE tenant=? AND executor=? AND (nonce=? OR plan_id=?)",
                    (plan.tenant_id, plan.executor_id, str(plan.nonce), str(plan.plan_id)),
                ).fetchone()
        except sqlite3.Error:
            return True
        return row is not None

    def claims_since(self, seconds: int) -> int:
        """Durable count of claims in a trailing window; survives daemon restarts."""
        if seconds <= 0:
            raise ValueError("window must be positive")
        try:
            with sqlite3.connect(self.path, timeout=5) as db:
                (count,) = db.execute(
                    "SELECT COUNT(*) FROM claims WHERE claimed_at > datetime('now', ?)",
                    (f"-{int(seconds)} seconds",),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc
        return int(count)

    def record_outcome(
        self,
        plan: AuthorizedPlan,
        status: str,
        provider_ids: list[str],
        *,
        lease: LeaseGrant | None = None,
    ) -> None:
        """Persist the bounded result; CLAIMED remains UNKNOWN after process crash.

        With a lease this is the fenced commit: it is a compare-and-set on the
        fencing token, so a holder whose lease expired or was reconciled away
        raises FenceRejected and the claim stays CLAIMED (= UNKNOWN).
        An UNKNOWN status also latches the lease in the same transaction.
        """
        if status not in {"accepted", "unknown"}:
            raise ValueError("an executor must not claim verified success")
        try:
            with self._write() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    if lease is not None:
                        self._check_fence(db, lease)
                        if status == "unknown":
                            self._latch_row(db, lease, "handler_outcome_unknown")
                    cursor = db.execute(
                        "UPDATE claims SET status=?, provider_ids_json=? "
                        "WHERE tenant=? AND executor=? AND plan_id=? AND status='claimed'",
                        (
                            status,
                            json.dumps(provider_ids),
                            plan.tenant_id,
                            plan.executor_id,
                            str(plan.plan_id),
                        ),
                    )
                    if cursor.rowcount != 1:
                        raise ExecutorDenied("execution receipt cannot be recorded")
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise ExecutorDenied("receipt ledger unavailable") from exc

    # ------------------------------------------------------------------ leases
    def _check_fence(self, db: sqlite3.Connection, lease: LeaseGrant) -> None:
        row = db.execute(
            "SELECT fence, plan_id, state, expires_at FROM leases "
            "WHERE adapter_id=? AND resource_kind=? AND resource_id=?",
            (lease.adapter_id, lease.resource_kind, lease.resource_id),
        ).fetchone()
        if (
            row is None
            or int(row[0]) != lease.fence
            or row[1] != lease.plan_id
            or row[2] != LEASE_HELD
            or float(row[3]) <= self.clock()
        ):
            raise FenceRejected()

    def _latch_row(self, db: sqlite3.Connection, lease: LeaseGrant, reason: str) -> bool:
        cursor = db.execute(
            "UPDATE leases SET state=?, reason=? "
            "WHERE adapter_id=? AND resource_kind=? AND resource_id=? AND fence=?",
            (
                LEASE_UNKNOWN,
                reason,
                lease.adapter_id,
                lease.resource_kind,
                lease.resource_id,
                lease.fence,
            ),
        )
        return cursor.rowcount == 1

    def assert_fence(self, lease: LeaseGrant) -> None:
        """Raise FenceRejected unless the lease is still current (read-only)."""
        try:
            with sqlite3.connect(self.path, timeout=5) as db:
                self._check_fence(db, lease)
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc

    def release(self, lease: LeaseGrant) -> bool:
        """Compare-and-delete after a matching readback. False means not released:
        the lease expired, was latched or reconciled, and stays for the operator."""
        try:
            with self._write() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    cursor = db.execute(
                        "DELETE FROM leases WHERE adapter_id=? AND resource_kind=? "
                        "AND resource_id=? AND fence=? AND plan_id=? AND state=? "
                        "AND expires_at > ?",
                        (
                            lease.adapter_id,
                            lease.resource_kind,
                            lease.resource_id,
                            lease.fence,
                            lease.plan_id,
                            LEASE_HELD,
                            self.clock(),
                        ),
                    )
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error:
            return False
        return cursor.rowcount == 1

    def latch_unknown(self, plan: AuthorizedPlan, lease: LeaseGrant, reason: str) -> bool:
        """Mark the lease and the plan UNKNOWN; the lease stays until reconciled.

        Allowed for an expired lease too (it is only ever more conservative), but
        only while our fencing token is still the one on the row.
        """
        try:
            with self._write() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    latched = self._latch_row(db, lease, reason)
                    db.execute(
                        "UPDATE claims SET status='unknown' WHERE tenant=? AND executor=? "
                        "AND plan_id=? AND status IN ('claimed', 'accepted')",
                        (plan.tenant_id, plan.executor_id, str(plan.plan_id)),
                    )
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error:
            return False
        return latched

    def lease_for(self, plan: AuthorizedPlan) -> LeaseRecord | None:
        """Current lease on the plan's resource; an unreadable ledger is a denial."""
        try:
            with sqlite3.connect(self.path, timeout=5) as db:
                row = db.execute(
                    f"SELECT {_LEASE_COLUMNS} FROM leases "
                    "WHERE adapter_id=? AND resource_kind=? AND resource_id=?",
                    _resource_key(plan),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc
        return LeaseRecord(*row) if row else None

    def leases(self) -> list[LeaseRecord]:
        try:
            with sqlite3.connect(self.path, timeout=5) as db:
                rows = db.execute(f"SELECT {_LEASE_COLUMNS} FROM leases ORDER BY fence").fetchall()
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc
        return [LeaseRecord(*row) for row in rows]

    def reconcile_clear(self, plan_id: str) -> LeaseRecord:
        """Delete one UNKNOWN or expired lease and mark its claim reconciled.

        Refuses a live (held, unexpired) lease: its holder may still commit.
        Authorization is the caller's job (`hardshell executor reconcile`).
        """
        try:
            with self._write() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    row = db.execute(
                        f"SELECT {_LEASE_COLUMNS} FROM leases WHERE plan_id=?", (plan_id,)
                    ).fetchone()
                    if row is None:
                        raise ExecutorDenied("no lease for plan")
                    record = LeaseRecord(*row)
                    if record.state == LEASE_HELD and not record.expired(self.clock()):
                        raise ExecutorDenied("lease is live; wait for expiry")
                    db.execute(
                        "DELETE FROM leases WHERE plan_id=? AND fence=?",
                        (plan_id, record.fence),
                    )
                    db.execute(
                        "UPDATE claims SET status='reconciled' WHERE plan_id=? "
                        "AND status IN ('claimed', 'accepted', 'unknown')",
                        (plan_id,),
                    )
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise ExecutorDenied("replay ledger unavailable") from exc
        return record
