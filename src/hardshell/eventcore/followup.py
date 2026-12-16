"""Follow-ups: registered checks that replace hand-written "check again later" waits.

A check is registered with ``hardshell events check add`` (a file in the inbox), becomes an
event of route ``check``, and is evaluated by the same one-minute timer as everything else
(docs/ops/event-core.md 4.3). It is read-only: every kind only reads a local source.

``evaluate`` returns ``"pass"``, ``"fail"`` or ``"unknown"`` (the source could not be read).
An unknown result is never turned into a pass or a fail.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from hardshell.feedback.files import parse_time, read_json
from hardshell.opsq.autoremediate import parse_helper_report
from hardshell.opsq.client import ClientError, ResultNotFoundError, read_result
from hardshell.opsq.verbs import valid_request_id

CHECK_SCHEMA = "hardshell.events-check/v1"
KINDS = ("alert-cleared", "promql-empty", "opsq-ok", "case-cleared")
DEFAULT_PROMETHEUS = "http://127.0.0.1:9099"
DEFAULT_EARLY_WARNING = Path("/var/lib/hardshell-shared/early-warning.json")
CLEARED_CASE_STATUSES = frozenset({"not_affected", "fixed", "resolved"})
MIN_AFTER, MAX_AFTER = 60, 30 * 86_400
MIN_EVERY, MAX_EVERY = 300, 7 * 86_400
MAX_TRIES = 10
UNKNOWN_RETRY = 600
_ALERT = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_LABEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_CASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._/@+-]{0,159}$")
_TIME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_DURATION = re.compile(r"^([0-9]{1,6})([smhd])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86_400}


class CheckInvalid(ValueError):  # noqa: N818 - a verdict, like RequestInvalid
    """A check registration that does not validate (dropped and counted)."""


def parse_duration(text: str) -> int:
    match = _DURATION.match(text.strip())
    if not match:
        raise CheckInvalid(f"bad duration {text!r} (use e.g. 30m, 6h, 2d)")
    return int(match.group(1)) * _UNITS[match.group(2)]


@dataclass(frozen=True)
class CheckSpec:
    kind: str
    after: int
    every: int
    tries: int
    created_at: str
    alert: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    expr: str | None = None
    request: str | None = None
    case: str | None = None
    ref: str = ""

    @property
    def check_id(self) -> str:
        return hashlib.sha256(
            json.dumps(self.as_payload(), sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]

    def as_payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": CHECK_SCHEMA,
            "kind": self.kind,
            "after": self.after,
            "every": self.every,
            "tries": self.tries,
            "created_at": self.created_at,
            "ref": self.ref,
        }
        for key in ("alert", "expr", "request", "case"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        if self.labels:
            out["labels"] = dict(sorted(self.labels.items()))
        return out

    def describe(self) -> str:
        """Host-side description (reports only; never sent anywhere)."""
        target = {
            "alert-cleared": f"{self.alert} {self.labels or ''}".strip(),
            "promql-empty": self.expr,
            "opsq-ok": self.request,
            "case-cleared": self.case,
        }[self.kind]
        return f"{self.kind}: {target}"


def _int(payload: dict[str, Any], key: str, low: int, high: int) -> int:
    value = payload.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise CheckInvalid(f"{key} out of range")
    return value


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise CheckInvalid("text too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise CheckInvalid("control character")
    return value


def parse_check(payload: Any) -> CheckSpec:
    """Validate a registration strictly: known keys only, each of its kind."""
    if not isinstance(payload, dict) or payload.get("schema") != CHECK_SCHEMA:
        raise CheckInvalid("not a check")
    allowed = {"schema", "kind", "after", "every", "tries", "created_at", "ref",
               "alert", "labels", "expr", "request", "case"}  # fmt: skip
    if set(payload) - allowed:
        raise CheckInvalid("unknown key")
    kind = payload.get("kind")
    if kind not in KINDS:
        raise CheckInvalid("unknown kind")
    created = payload.get("created_at")
    if not isinstance(created, str) or not _TIME.match(created):
        raise CheckInvalid("created_at")
    try:  # the pattern lets 2026-99-99 through; the calendar does not
        parse_time(created)
    except ValueError as exc:
        raise CheckInvalid("created_at") from exc
    spec: dict[str, Any] = {
        "kind": kind,
        "after": _int(payload, "after", MIN_AFTER, MAX_AFTER),
        "every": _int(payload, "every", MIN_EVERY, MAX_EVERY),
        "tries": _int(payload, "tries", 1, MAX_TRIES),
        "created_at": created,
        "ref": _text(payload.get("ref", ""), 200),
    }
    need = {"alert-cleared": "alert", "promql-empty": "expr", "opsq-ok": "request",
            "case-cleared": "case"}[kind]  # fmt: skip
    for key in ("alert", "expr", "request", "case", "labels"):
        if key in payload and key != need and not (key == "labels" and need == "alert"):
            raise CheckInvalid(f"{key} does not belong to {kind}")
    if need == "alert":
        alert = payload.get("alert")
        if not isinstance(alert, str) or not _ALERT.match(alert):
            raise CheckInvalid("alert")
        labels = payload.get("labels", {})
        if not isinstance(labels, dict) or len(labels) > 8:
            raise CheckInvalid("labels")
        for key, value in labels.items():
            if not isinstance(key, str) or not _LABEL.match(key):
                raise CheckInvalid("label name")
            _text(value, 128)
        spec.update(alert=alert, labels=dict(labels))
    elif need == "expr":
        expr = _text(payload.get("expr"), 512)
        if not expr.strip():
            raise CheckInvalid("expr")
        spec["expr"] = expr
    elif need == "request":
        request = payload.get("request")
        if not isinstance(request, str) or not valid_request_id(request):
            raise CheckInvalid("request")
        spec["request"] = request
    else:
        case = payload.get("case")
        if not isinstance(case, str) or not _CASE.match(case):
            raise CheckInvalid("case")
        spec["case"] = case
    return CheckSpec(**spec)


# --------------------------------------------------------------------------- evaluation
@dataclass
class Sources:
    """What a check may read this tick (``firing`` is None when the pull failed)."""

    firing: list[dict[str, Any]] | None
    spool: Path
    early_warning: Path = DEFAULT_EARLY_WARNING
    prometheus: str = DEFAULT_PROMETHEUS
    query: Callable[[str, str], list[Any]] | None = None


def prometheus_query(url: str, expr: str, transport: httpx.BaseTransport | None = None) -> list:
    with httpx.Client(timeout=10, transport=transport, follow_redirects=False) as client:
        resp = client.get(f"{url.rstrip('/')}/api/v1/query", params={"query": expr})
        resp.raise_for_status()
        data = resp.json()
    if data.get("status") != "success":
        raise ValueError("query failed")
    result = data.get("data", {}).get("result", [])
    if not isinstance(result, list):
        raise ValueError("bad result")
    return result


def evaluate(spec: CheckSpec, sources: Sources) -> str:
    if spec.kind == "alert-cleared":
        if sources.firing is None:
            return "unknown"
        for alert in sources.firing:
            labels = alert["labels"]
            if labels.get("alertname") != spec.alert:
                continue
            if all(labels.get(k) == v for k, v in spec.labels.items()):
                return "fail"
        return "pass"
    if spec.kind == "promql-empty":
        query = sources.query or prometheus_query
        try:
            result = query(sources.prometheus, spec.expr or "")
        except (httpx.HTTPError, ValueError, AttributeError):
            return "unknown"
        return "pass" if not result else "fail"
    if spec.kind == "opsq-ok":
        try:
            res = read_result(spec.request or "", sources.spool)
        except (ResultNotFoundError, ClientError):
            return "unknown"
        helper = parse_helper_report(res.get("output_tail"))
        ok = res.get("outcome") == "ok" and helper.get("ok", True) is True
        return "pass" if ok else "fail"
    # case-cleared
    try:
        report = read_json(sources.early_warning)
    except (OSError, ValueError):
        return "unknown"
    cases = report.get("cases") if isinstance(report, dict) else None
    if not isinstance(cases, list):
        return "unknown"
    for case in cases:
        if isinstance(case, dict) and case.get("case_id") == spec.case:
            return "pass" if case.get("status") in CLEARED_CASE_STATUSES else "fail"
    return "pass"
