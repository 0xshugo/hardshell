"""Inputs of the event core: a loopback pull of Alertmanager, and the inbox spool.

Why pull (docs/ops/event-core.md section 3): Alertmanager runs in a bridge-network container,
so a receiver on the host's 127.0.0.1 is unreachable from it; reaching one would need a
listener on the bridge gateway that every container on that network could talk to. Reading
``GET /api/v2/alerts`` over loopback opens no socket and changes no Alertmanager setting.

Both inputs are normalised to the alert shape of the Alertmanager webhook (version 4):
``{"status": "firing"|"resolved", "labels": {...}, "startsAt": ISO, "fingerprint": hex}``.
Everything is validated; a malformed entry is dropped and counted, never guessed at.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

DEFAULT_ALERTMANAGER = "http://127.0.0.1:9093"
MAX_INBOX_BYTES = 65_536
MAX_INBOX_FILES = 50
MAX_ALERTS = 500
MAX_LABELS = 32
MAX_LABEL_LEN = 256
_LABEL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{1,32}$")
_TIME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9]{2}:[0-9]{2})$")
_INBOX_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\.json$")


class IngestError(RuntimeError):
    """The source could not be read (nothing is inferred from it this cycle)."""


def _labels(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict) or len(value) > MAX_LABELS:
        return None
    out: dict[str, str] = {}
    for key, val in value.items():
        if not isinstance(key, str) or not _LABEL_NAME.match(key):
            return None
        if not isinstance(val, str) or len(val) > MAX_LABEL_LEN:
            return None
        out[key] = val
    return out if out.get("alertname") else None


def normalise_alert(raw: Any, *, default_status: str = "firing") -> dict[str, Any] | None:
    """One alert in webhook-v4 shape, or ``None`` when it does not validate."""
    if not isinstance(raw, dict):
        return None
    labels = _labels(raw.get("labels"))
    if labels is None:
        return None
    status = raw.get("status", default_status)
    if isinstance(status, dict):  # API v2: {"state": "active"|"suppressed"|"unprocessed"}
        status = "firing"
    if status not in ("firing", "resolved"):
        return None
    starts = raw.get("startsAt")
    if not isinstance(starts, str) or not _TIME.match(starts):
        return None
    fingerprint = raw.get("fingerprint", "")
    if not isinstance(fingerprint, str) or (fingerprint and not _FINGERPRINT.match(fingerprint)):
        return None
    return {"status": status, "labels": labels, "startsAt": starts, "fingerprint": fingerprint}


def fetch_alertmanager(
    url: str = DEFAULT_ALERTMANAGER, *, transport: httpx.BaseTransport | None = None
) -> list[dict[str, Any]]:
    """Every active (not silenced, not inhibited) alert Alertmanager holds now."""
    params = {"active": "true", "silenced": "false", "inhibited": "false"}
    try:
        with httpx.Client(timeout=10, transport=transport, follow_redirects=False) as client:
            resp = client.get(f"{url.rstrip('/')}/api/v2/alerts", params=params)
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise IngestError(type(exc).__name__) from exc
    if not isinstance(data, list):
        raise IngestError("not_a_list")
    if len(data) > MAX_ALERTS:
        # A cut list would resolve the alerts left out: treat it as unreadable instead.
        raise IngestError("too_many_alerts")
    alerts = []
    for raw in data:
        alert = normalise_alert(raw)
        if alert is not None:
            alerts.append(alert)
    return alerts


@dataclass
class InboxBatch:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    rejected: int = 0
    consumed: list[Path] = field(default_factory=list)


def _read_small(path: Path) -> bytes | None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return None
        if info.st_uid != os.geteuid() or info.st_size > MAX_INBOX_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(MAX_INBOX_BYTES + 1)
    finally:
        os.close(fd)


def read_inbox(inbox: Path) -> InboxBatch:
    """Webhook-v4 payloads and check registrations dropped into ``inbox``.

    Only regular files owned by this user, not linked, at most 64 KiB, named
    ``<name>.json`` (dot-names are in-progress writes and skipped). Every file read is
    consumed (removed by the caller after the state is saved), valid or not.
    """
    batch = InboxBatch()
    try:
        names = sorted(p.name for p in inbox.iterdir())
    except FileNotFoundError:
        return batch
    for name in names:
        if len(batch.consumed) >= MAX_INBOX_FILES:
            break
        if not _INBOX_NAME.match(name):
            continue
        path = inbox / name
        data = _read_small(path)
        batch.consumed.append(path)
        try:
            payload = json.loads(data.decode("utf-8")) if data is not None else None
        except (UnicodeDecodeError, ValueError):
            payload = None
        if not isinstance(payload, dict):
            batch.rejected += 1
            continue
        if payload.get("schema") == "hardshell.events-check/v1":
            batch.checks.append(payload)
            continue
        if str(payload.get("version")) != "4" or not isinstance(payload.get("alerts"), list):
            batch.rejected += 1
            continue
        for raw in payload["alerts"][:MAX_ALERTS]:
            alert = normalise_alert(raw)
            if alert is None:
                batch.rejected += 1
            else:
                batch.alerts.append(alert)
    return batch
