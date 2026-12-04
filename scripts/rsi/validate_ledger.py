#!/usr/bin/env python3
"""Format validator for docs/rsi/ledger.jsonl (spec: docs/rsi/security-check-vps.md section 2).

Read-only, stdlib only. Checks every line on its own (JSON object, exact field set, types,
id and date format, allowed values) and each id's history (event order, dates, fixed fields).
It does not check git history; append-only is enforced by review of the PR diff.

Usage: validate_ledger.py [PATH]    (default: docs/rsi/ledger.jsonl)
Exit status: 0 valid, 1 invalid, 2 file cannot be read.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Any

EVENTS = ("proposed", "approved", "rejected", "adopted", "rolled_back", "abandoned")
RISK_CLASSES = ("low", "medium", "high")
CLASSES = ("rules", "reporting", "scan")
FIELDS = (
    "id",
    "date",
    "event",
    "change",
    "targets_score",
    "baseline",
    "evidence",
    "guard_scores",
    "risk_class",
    "reduces_detection",
    "status",
    "approver",
    "rollback",
    "links",
)
LINK_FIELDS = ("pr", "commit", "linear", "orca_item")

# Allowed next event per id. None is "no earlier line for this id".
TRANSITIONS: dict[str | None, tuple[str, ...]] = {
    None: ("proposed",),
    "proposed": ("approved", "rejected", "abandoned"),
    "approved": ("adopted", "rejected", "abandoned"),
    "adopted": ("rolled_back",),
    "rolled_back": ("approved", "abandoned"),
    "rejected": (),
    "abandoned": (),
}

_ID_RE = re.compile(r"^rsi-(\d{4})(\d{2})(\d{2})-(\d{3})$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CLASS_RE = re.compile(r"\bclass: (" + "|".join(CLASSES) + r")\b")
_PR_RE = re.compile(r"^#\d+(,#\d+)*$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}(,[0-9a-f]{40})*$")
_ORCA_RE = re.compile(r"^\d+$")

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "docs" / "rsi" / "ledger.jsonl"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _is_str_list(value: Any, *, allow_empty: bool = False) -> bool:
    if not isinstance(value, list) or (not value and not allow_empty):
        return False
    return all(isinstance(item, str) and item.strip() for item in value)


def _valid_date(value: Any) -> date | None:
    if not isinstance(value, str) or not _DATE_RE.match(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _check_links(links: Any, event: Any) -> list[str]:
    if not isinstance(links, dict):
        return ["links must be an object"]
    errors = []
    if set(links) != set(LINK_FIELDS):
        errors.append(f"links must have exactly the keys {', '.join(LINK_FIELDS)}")
        return errors
    for key in LINK_FIELDS:
        if not isinstance(links[key], str):
            errors.append(f"links.{key} must be a string")
    if errors:
        return errors
    patterns = {"pr": _PR_RE, "commit": _COMMIT_RE, "orca_item": _ORCA_RE}
    for key, pattern in patterns.items():
        if links[key] and not pattern.match(links[key]):
            errors.append(f"links.{key} has an invalid format: {links[key]!r}")
    if event == "adopted":
        for key in ("pr", "commit"):
            if not links[key]:
                errors.append(f"an adopted entry needs links.{key}")
    return errors


def check_entry(obj: Any) -> list[str]:
    """Return the problems of one parsed ledger line (empty when valid)."""
    if not isinstance(obj, dict):
        return ["line is not a JSON object"]
    errors = []
    missing = [f for f in FIELDS if f not in obj]
    extra = [k for k in obj if k not in FIELDS]
    if missing:
        errors.append(f"missing fields: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown fields: {', '.join(sorted(extra))}")
    if missing:
        return errors

    entry_id = obj["id"]
    match = _ID_RE.match(entry_id) if isinstance(entry_id, str) else None
    if not match:
        errors.append(f"id does not match rsi-YYYYMMDD-NNN: {entry_id!r}")
    elif _valid_date(f"{match[1]}-{match[2]}-{match[3]}") is None:
        errors.append(f"id carries an invalid date: {entry_id!r}")

    if _valid_date(obj["date"]) is None:
        errors.append(f"date must be a valid YYYY-MM-DD: {obj['date']!r}")

    event = obj["event"]
    if event not in EVENTS:
        errors.append(f"event must be one of {', '.join(EVENTS)}: {event!r}")
    if obj["status"] not in EVENTS:
        errors.append(f"status must be one of {', '.join(EVENTS)}: {obj['status']!r}")
    elif obj["status"] != event:
        errors.append(f"status {obj['status']!r} must equal the line's event {event!r}")

    if not isinstance(obj["change"], str) or not _CLASS_RE.search(obj["change"]):
        errors.append(f"change must be a sentence naming its class ({', '.join(CLASSES)})")
    for key in ("targets_score", "guard_scores"):
        if not _is_str_list(obj[key]):
            errors.append(f"{key} must be a non-empty list of non-empty strings")
    if not _is_str_list(obj["evidence"]):
        errors.append("evidence must be a non-empty list of non-empty strings")

    baseline = obj["baseline"]
    if not (isinstance(baseline, str) and baseline.strip()) and not (
        isinstance(baseline, dict) and baseline
    ):
        errors.append("baseline must be a non-empty string or object ('unknown' is allowed)")

    if obj["risk_class"] not in RISK_CLASSES:
        errors.append(f"risk_class must be one of {', '.join(RISK_CLASSES)}")
    if type(obj["reduces_detection"]) is not bool:
        errors.append("reduces_detection must be a JSON boolean")

    approver = obj["approver"]
    if not isinstance(approver, str):
        errors.append("approver must be a string")
    elif event == "proposed" and approver:
        errors.append("approver must be empty on a proposed line")
    elif event in ("approved", "adopted") and not approver.strip():
        errors.append(f"approver must be set on an {event} line")

    if not isinstance(obj["rollback"], str) or not obj["rollback"].strip():
        errors.append("rollback must be a non-empty string")
    errors.extend(_check_links(obj["links"], event))
    return errors


def check_history(entries: Iterable[tuple[int, dict[str, Any]]]) -> list[str]:
    """Check the per-id event order, dates and fixed fields over valid-looking entries."""
    errors = []
    last: dict[str, dict[str, Any]] = {}
    for lineno, obj in entries:
        entry_id = obj["id"]
        previous = last.get(entry_id)
        previous_event = previous["event"] if previous else None
        if obj["event"] not in TRANSITIONS.get(previous_event, ()):
            errors.append(
                f"line {lineno}: {entry_id} cannot go from {previous_event} to {obj['event']}"
            )
        if previous is not None:
            if obj["date"] < previous["date"]:
                errors.append(f"line {lineno}: {entry_id} date goes back in time")
            for key in ("change", "reduces_detection"):
                if obj[key] != previous[key]:
                    errors.append(f"line {lineno}: {entry_id} changed {key} between events")
        last[entry_id] = obj
    return errors


def validate_text(text: str) -> list[str]:
    """Validate the whole file content. Returns error strings, empty when valid."""
    if not text:
        return ["ledger is empty"]
    errors = []
    if not text.endswith("\n"):
        errors.append("file must end with a newline")
    entries: list[tuple[int, dict[str, Any]]] = []
    for lineno, line in enumerate(text.split("\n")[: -1 if text.endswith("\n") else None], 1):
        if not line.strip():
            errors.append(f"line {lineno}: blank line (one JSON object per line)")
            continue
        try:
            obj = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
        except ValueError as exc:
            errors.append(f"line {lineno}: not valid JSON ({exc})")
            continue
        problems = check_entry(obj)
        errors.extend(f"line {lineno}: {p}" for p in problems)
        if not problems and _valid_date(obj["date"]):
            entries.append((lineno, obj))
    errors.extend(check_history(entries))
    return errors


def validate_file(path: Path) -> list[str]:
    return validate_text(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1 or (args and args[0] in ("-h", "--help")):
        print(__doc__)
        return 2
    path = Path(args[0]) if args else DEFAULT_PATH
    try:
        errors = validate_file(path)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(error)
    if errors:
        print(f"{path}: {len(errors)} problem(s)", file=sys.stderr)
        return 1
    print(f"{path}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
