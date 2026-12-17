"""Evidence pack generator: hardshell.evidence-pack/v0, six measures, unknown stays unknown.

The six measures a buyer's agent (or a customer) wants to check mechanically, from local
records only:

  verified_defense_outcomes  remediation receipts completed with an independent read-back
  mttd_hours                 advisory publication -> first record of the case
  mttr_hours                 first record of the case -> verified remediation receipt
  false_positive_rate        labelled "not real" / labelled real or not real
  cost_per_case_usd          AI spend reserved this month / cases with an AI review
  owner_burden_per_week      owner manual steps + decision requests per recorded week

A measure without a source is ``{"value": "unknown", "gap": <code>}``. It is never zero and
never shown as good. MTTD and MTTR are whole hours (median and max) and stay unknown below
three cases, so a single incident's timing cannot be read off the pack. The pack is rebuilt
by ``redact`` before it is written; it carries no host, asset, case or advisory
identifiers, only counts, rates, durations and money.

Signing is not done here. Solo Guardian signs ``canonical_bytes(pack)`` (Ed25519) and
publishes the pack on the Trust Page; ``--canonical-out`` writes exactly those bytes. The
generator does nothing while the shared ops stop file (the filer's ``STOP_FILE``, always
checked) or an extra one given with ``--stop-file`` / ``HARDSHELL_OPS_STOP_FILE`` exists.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hardshell import __version__
from hardshell.feedback import feedback_queue as fq
from hardshell.feedback import filer, files
from hardshell.feedback import redact as r

SCHEMA = "hardshell.evidence-pack/v0"
MEASURES = (
    "verified_defense_outcomes",
    "mttd_hours",
    "mttr_hours",
    "false_positive_rate",
    "cost_per_case_usd",
    "owner_burden_per_week",
)
GAPS = (
    "no_receipt_source",
    "no_receipt_in_period",
    "no_case_history",
    "no_advisory_publication_time",
    "sample_below_3",
    "no_verified_receipt_linked_to_a_case",
    "no_label_source",
    "no_label_in_period",
    "no_budget_source",
    "budget_month_differs",
    "no_case_with_ai_review",
    "no_selfeval_source",
    "fewer_than_7_days_recorded",
)
LABELS = ("real", "not_real", "real_unreachable", "unknown")
MIN_DAYS_FOR_WEEKLY = 7
MIN_SAMPLE = 3
MONTHS = tuple(f"{y}-{m:02d}" for y in range(2026, 2036) for m in range(1, 13))


def _measure(spec: dict[str, r.Validator]) -> r.Validator:
    return r.unknown_or(r.obj(spec), GAPS)


DURATION = {"value": r.count, "max": r.count, "sample": r.count}  # whole hours
PACK_SPEC = r.obj(
    {
        "schema": r.enum(SCHEMA),
        "generated_at": r.iso_time,
        "period": r.obj({"month": r.enum(*MONTHS), "start": r.iso_date, "end": r.iso_date}),
        "generator": r.obj({"name": r.enum("hardshell"), "version": r.semver}),
        "measures": r.obj(
            {
                "verified_defense_outcomes": _measure(
                    {"value": r.rate, "verified": r.count, "total": r.count}
                ),
                "mttd_hours": _measure(DURATION),
                "mttr_hours": _measure(DURATION),
                "false_positive_rate": _measure(
                    {"value": r.rate, "not_real": r.count, "labelled": r.count}
                ),
                "cost_per_case_usd": _measure(
                    {"value": r.usd, "usd_reserved": r.usd, "cases": r.count}
                ),
                "owner_burden_per_week": _measure(
                    {"value": r.days, "exceptions": r.count, "days_recorded": r.count}
                ),
            }
        ),
        "coverage": r.obj({"known": r.count, "total": r.count, "share": r.rate}),
        "signing": r.obj({"status": r.enum("unsigned")}),
    }
)


def unknown(gap: str) -> dict[str, str]:
    assert gap in GAPS
    return {"value": "unknown", "gap": gap}


@dataclass
class Period:
    month: str
    start: datetime
    end: datetime  # exclusive

    @classmethod
    def of(cls, month: str, now: datetime) -> Period:
        year, mon = (int(p) for p in month.split("-"))
        start = datetime(year, mon, 1, tzinfo=files.JST)
        nxt = datetime(year + (mon == 12), mon % 12 + 1, 1, tzinfo=files.JST)
        return cls(month, start.astimezone(UTC), min(nxt.astimezone(UTC), now))

    def holds(self, moment: datetime) -> bool:
        return self.start <= moment < self.end

    def holds_day(self, day: str) -> bool:
        return isinstance(day, str) and day[:7] == self.month


# --- measures ----------------------------------------------------------------------------------


def _receipt_ok(receipt: Any) -> bool:
    return isinstance(receipt, dict) and receipt.get("schema_version") == 1


def verified_outcomes(receipts: list[Any] | None, period: Period) -> dict[str, Any]:
    if receipts is None:
        return unknown("no_receipt_source")
    total = verified = 0
    for receipt in receipts:
        if not _receipt_ok(receipt) or receipt.get("status") not in ("completed", "failed"):
            continue
        try:
            at = files.parse_time(receipt.get("verified_at") or receipt.get("approved_at"))
        except ValueError:
            continue
        if not period.holds(at):
            continue
        total += 1
        verified += receipt.get("status") == "completed" and bool(receipt.get("verified_at"))
    if not total:
        return unknown("no_receipt_in_period")
    return {"value": round(verified / total, 4), "verified": verified, "total": total}


def case_first_seen(scores: list[tuple[datetime, dict]]) -> dict[str, datetime]:
    first: dict[str, datetime] = {}
    for moment, record in scores:
        statuses = (((record.get("scores") or {}).get("cases") or {}).get("case_status")) or {}
        if not isinstance(statuses, dict):
            continue
        for case_id in statuses:
            if case_id not in first or moment < first[case_id]:
                first[case_id] = moment
    return first


def _hours(seconds: float) -> int:
    return int(seconds / 3600 + 0.5)


def _duration(values: list[float]) -> dict[str, Any]:
    """Median and max in whole hours; unknown below MIN_SAMPLE cases."""
    if len(values) < MIN_SAMPLE:
        return unknown("sample_below_3")
    return {
        "value": _hours(statistics.median(values)),
        "max": _hours(max(values)),
        "sample": len(values),
    }


def mttd(cases: list[Any], first: dict[str, datetime], period: Period) -> dict[str, Any]:
    if not first:
        return unknown("no_case_history")
    values = []
    for case in cases:
        if not isinstance(case, dict) or case.get("case_id") not in first:
            continue
        seen = first[case["case_id"]]
        if not period.holds(seen):
            continue
        try:
            published = files.parse_time(case.get("advisory_published_at"))
        except ValueError:
            continue
        values.append(max(0.0, (seen - published).total_seconds()))
    if not values:
        return unknown("no_advisory_publication_time")
    return _duration(values)


def mttr(
    cases: list[Any], receipts: list[Any] | None, first: dict[str, datetime], period: Period
) -> dict[str, Any]:
    if receipts is None:
        return unknown("no_receipt_source")
    if not first:
        return unknown("no_case_history")
    by_pair: dict[tuple[str, str], str] = {}
    for case in cases:
        if isinstance(case, dict) and case.get("case_id") in first:
            by_pair[(str(case.get("advisory_id")), str(case.get("asset_id")))] = case["case_id"]
    values = []
    for receipt in receipts:
        if not _receipt_ok(receipt) or receipt.get("status") != "completed":
            continue
        case_id = by_pair.get((str(receipt.get("advisory_id")), str(receipt.get("asset_id"))))
        if case_id is None:
            continue
        try:
            verified = files.parse_time(receipt.get("verified_at"))
        except ValueError:
            continue
        if period.holds(verified):
            values.append(max(0.0, (verified - first[case_id]).total_seconds()))
    if not values:
        return unknown("no_verified_receipt_linked_to_a_case")
    return _duration(values)


def false_positive_rate(labels: list[Any] | None, period: Period) -> dict[str, Any]:
    if labels is None:
        return unknown("no_label_source")
    real = not_real = 0
    for row in labels:
        if not isinstance(row, dict) or not period.holds_day(row.get("date")):
            continue
        label = row.get("label")
        # "real but unreachable" and "unknown" leave both numerator and denominator (12-14).
        real += label == "real"
        not_real += label == "not_real"
    if not real + not_real:
        return unknown("no_label_in_period")
    return {
        "value": round(not_real / (real + not_real), 4),
        "not_real": not_real,
        "labelled": real + not_real,
    }


def cost_per_case(early_warning: dict | None, period: Period) -> dict[str, Any]:
    if not early_warning or not isinstance(early_warning.get("ai_budget_usage"), list):
        return unknown("no_budget_source")
    try:
        generated = files.parse_time(early_warning["generated_at"])
    except (KeyError, ValueError):
        return unknown("no_budget_source")
    # The budget ledger keeps monthly counters by UTC month (analysis/budget.py). They are
    # used only when that UTC month is also the pack's JST month at generation time, so the
    # first nine hours of a JST month (still the previous UTC month) report unknown.
    if files.jst_date(generated)[:7] != period.month or generated.strftime("%Y-%m") != period.month:
        return unknown("budget_month_differs")
    nano = 0
    for usage in early_warning["ai_budget_usage"]:
        monthly = usage.get("monthly") if isinstance(usage, dict) else None
        value = monthly.get("nano_usd_reserved") if isinstance(monthly, dict) else None
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            nano += value
    judged = sum(1 for case in early_warning.get("cases") or [] if _judged(case))
    if not judged:
        return unknown("no_case_with_ai_review")
    usd = nano / 1e9
    return {"value": round(usd / judged, 6), "usd_reserved": round(usd, 6), "cases": judged}


NOT_REVIEWED = frozenset({"deferred", "skipped", "failed", "unavailable", "error"})


def _judged(case: Any) -> bool:
    """A case that an AI provider actually answered.

    Deferred cases have no provider entry; a provider entry that is itself deferred, skipped
    or failed (budget exhausted, provider unavailable) is not a review either.
    """
    review = case.get("ai_review") if isinstance(case, dict) else None
    if not isinstance(review, dict):
        return False
    for provider in r.AI_PROVIDERS:
        answer = review.get(provider)
        if not isinstance(answer, dict) or answer.get("status") in NOT_REVIEWED:
            continue
        if "choice" in answer or "steps" in answer or "usage" in answer:
            return True
    return False


def owner_burden(selfeval: list[Any] | None, period: Period) -> dict[str, Any]:
    if selfeval is None:
        return unknown("no_selfeval_source")
    days = exceptions = 0
    for row in selfeval:
        if not isinstance(row, dict) or not period.holds_day(row.get("date")):
            continue
        days += 1
        for key in ("manual", "asks"):
            value = row.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                exceptions += value
    if days < MIN_DAYS_FOR_WEEKLY:
        return unknown("fewer_than_7_days_recorded")
    return {
        "value": round(exceptions / (days / 7), 2),
        "exceptions": exceptions,
        "days_recorded": days,
    }


# --- pack --------------------------------------------------------------------------------------


CASE_INDEX_KEYS = ("advisory_id", "asset_id", "advisory_published_at")


def update_case_index(index: dict[str, Any] | None, cases: list[Any]) -> dict[str, Any]:
    """Local ``case_id -> {advisory_id, asset_id, advisory_published_at}`` map, kept across runs.

    A remediated case drops out of the next early-warning report, so the join between a
    receipt and the case's first appearance needs the case as it was. The index stays on the
    host (0600 next to the packs) and is never part of a pack.
    """
    out = {k: v for k, v in (index or {}).items() if isinstance(k, str) and isinstance(v, dict)}
    for case in cases:
        if isinstance(case, dict) and isinstance(case.get("case_id"), str):
            out[case["case_id"]] = {k: case.get(k) for k in CASE_INDEX_KEYS if k in case}
    return out


def build_pack(
    *,
    month: str,
    now: datetime,
    receipts: list[Any] | None,
    scores: list[tuple[datetime, dict]],
    early_warning: dict | None,
    labels: list[Any] | None,
    selfeval: list[Any] | None,
    case_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    period = Period.of(month, now)
    first = case_first_seen(scores)
    index = update_case_index(case_index, (early_warning or {}).get("cases") or [])
    cases = [{"case_id": case_id, **fields} for case_id, fields in index.items()]
    measures = {
        "verified_defense_outcomes": verified_outcomes(receipts, period),
        "mttd_hours": mttd(cases, first, period),
        "mttr_hours": mttr(cases, receipts, first, period),
        "false_positive_rate": false_positive_rate(labels, period),
        "cost_per_case_usd": cost_per_case(early_warning, period),
        "owner_burden_per_week": owner_burden(selfeval, period),
    }
    known = sum(1 for m in measures.values() if m.get("value") != "unknown")
    pack = {
        "schema": SCHEMA,
        "generated_at": files.iso(now),
        "period": {
            "month": month,
            "start": files.jst_date(period.start),
            "end": files.jst_date(period.end - timedelta(seconds=1)),
        },
        "generator": {"name": "hardshell", "version": __version__},
        "measures": measures,
        "coverage": {
            "known": known,
            "total": len(MEASURES),
            "share": round(known / len(MEASURES), 4),
        },
        "signing": {"status": "unsigned"},
    }
    return r.redact(pack, PACK_SPEC)


def canonical_bytes(pack: dict[str, Any]) -> bytes:
    """The exact bytes an external signer (Solo Guardian) signs: sorted keys, no spaces."""
    return json.dumps(r.redact(pack, PACK_SPEC), sort_keys=True, separators=(",", ":")).encode()


# --- inputs ------------------------------------------------------------------------------------


def load_receipts(directory: Path | None) -> list[Any] | None:
    if directory is None or not directory.is_dir():
        return None
    out = []
    for path in sorted(directory.glob("*.json")):
        try:
            out.append(files.read_json(path))
        except (OSError, ValueError):
            continue
    return out


def load_scores(directory: Path | None) -> list[tuple[datetime, dict]]:
    if directory is None or not directory.is_dir():
        return []
    out = []
    for path in sorted(directory.iterdir()):
        if not fq.SCORE_NAME.fullmatch(path.name):
            continue
        try:
            record = files.read_json(path)
            out.append((files.parse_time(record["generated_at"]), record))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out


def _optional_json(path: Path | None) -> Any:
    if path is None or not path.exists():
        return None
    return files.read_json(path)


def _optional_jsonl(path: Path | None) -> list[Any] | None:
    if path is None or not path.exists():
        return None
    return files.read_jsonl(path)


def main(
    argv: list[str] | None = None, *, now: datetime | None = None, stop_file: Path | None = None
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--month", help="YYYY-MM (JST); default: the current month to date")
    parser.add_argument("--receipts", type=Path, help="directory of remediation receipts")
    parser.add_argument("--scores", type=Path, help="directory of rsi-score records")
    parser.add_argument(
        "--early-warning", type=Path, default=Path("/var/lib/hardshell-shared/early-warning.json")
    )
    parser.add_argument("--labels", type=Path, help="JSONL of {date, label}")
    parser.add_argument("--selfeval", type=Path)
    parser.add_argument("--out", type=Path, help="write DIR/evidence-pack-YYYY-MM.json")
    parser.add_argument("--canonical-out", type=Path, help="write the bytes to sign")
    parser.add_argument(
        "--stop-file",
        type=Path,
        help=f"an extra stop file, checked in addition to {filer.STOP_FILE}",
    )
    parser.add_argument(
        "--case-index",
        type=Path,
        help="local case map kept across runs (never exported); default: next to the packs "
        "(--out), else ~/feedback/case-index.json",
    )
    args = parser.parse_args(argv)
    now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    month = args.month or files.jst_date(now)[:7]
    if month not in MONTHS or Period.of(month, now).start >= now:
        print("evidence-pack: --month must be YYYY-MM, not in the future", file=sys.stderr)
        return 2
    halted = filer.stop_engaged(stop_file or args.stop_file)
    if halted:
        print("evidence-pack: halted by stop switch; nothing done", file=sys.stderr)
        return 4
    try:
        outs = [files.check_out_path(p) for p in (args.out, args.canonical_out) if p]
        # Next to the packs: that directory is the one the caller made writable. The home's
        # ~/feedback is read-only under the job unit (ProtectSystem=strict), which made
        # every scheduled run exit 2.
        default_index = (args.out or files.DEFAULT_HOME) / "case-index.json"
        index_path = files.check_out_path(args.case_index or default_index)
        early_warning = _optional_json(args.early_warning)
        index = update_case_index(
            _optional_json(index_path), (early_warning or {}).get("cases") or []
        )
        pack = build_pack(
            month=month,
            now=now,
            receipts=load_receipts(args.receipts),
            scores=load_scores(args.scores),
            early_warning=early_warning,
            labels=_optional_jsonl(args.labels),
            selfeval=_optional_jsonl(args.selfeval),
            case_index=index,
        )
        files.write_atomic(index_path, json.dumps(index, sort_keys=True) + "\n")
    except r.RedactionError as exc:
        reason = files.scrub_paths(exc)
        print(f"evidence-pack: pack failed redaction, nothing written: {reason}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print(f"evidence-pack: {files.scrub_paths(exc)}", file=sys.stderr)
        return 2
    text = json.dumps(pack, indent=2, sort_keys=True) + "\n"
    print(text, end="")
    if args.out:
        files.write_atomic(outs[0] / f"evidence-pack-{month}.json", text)
    if args.canonical_out:
        files.write_atomic(outs[-1], canonical_bytes(pack).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
