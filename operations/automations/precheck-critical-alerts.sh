#!/usr/bin/env bash
# Precheck for the Orca automation hardshell-alert-triage (runs as orca-control, no root).
#
# Every 30 minutes: GET Prometheus /api/v1/alerts and decide whether the Sonnet triage run starts.
#
# Minimum age: an alert counts only once now - activeAt >= $MIN_AGE_SECONDS (default 900 = 15 min;
# activeAt is when the rule first matched, so it includes the rule's `for:` wait). A flap that
# resolves earlier never starts a run, and is not recorded in seen.json, so it is "new" again
# the first run after it has aged.
#
# Exit 0 -> run the agent, after writing a fresh $STATE_DIR/pending.json:
#   - at least one aged alert with state=firing and labels.severity=critical that is not in
#     seen.json, or whose activeAt differs from the stored one (it resolved and fired again), or
#   - a critical alert that was in seen.json has resolved (pending.json "resolved": [...]), so the
#     agent can close the Orca item it opened for it (reason=resolved), or
#   - Prometheus was unreachable for $UNREACHABLE_THRESHOLD consecutive runs
#     (pending.json is then {"prometheus_unreachable": true, ...}; fires once per outage).
# Exit 1 -> skip: nothing new (or Prometheus unreachable fewer times than the threshold).
#
# State ($STATE_DIR, default ${XDG_STATE_HOME:-$HOME/.local/state}/hardshell-alert-triage):
#   seen.json         {key: {"alertname", "activeAt"}} for aged critical alerts currently firing.
#                     key = JSON of the alert's sorted labels (alertname is one of them).
#                     Alerts no longer firing are dropped, so a later re-fire triggers again.
#   pending.json      what the agent must triage on this run.
#   unreachable.count consecutive runs in which Prometheus could not be read.
# Reset: delete the directory (rm -r "$STATE_DIR"); the next run re-reports every firing critical.
#
# The last stdout line is "precheck: decision=<run|skip> reason=<...> ...".
set -uo pipefail

PROM_URL="${HARDSHELL_PROMETHEUS_URL:-http://127.0.0.1:9099}"
STATE_DIR="${HARDSHELL_ALERT_TRIAGE_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/hardshell-alert-triage}"
UNREACHABLE_THRESHOLD="${HARDSHELL_ALERT_TRIAGE_UNREACHABLE_RUNS:-3}"
MIN_AGE_SECONDS="${HARDSHELL_ALERT_TRIAGE_MIN_AGE_SECONDS:-900}"

if ! mkdir -p -m 700 "$STATE_DIR"; then
  echo "precheck: decision=skip reason=state_dir_unwritable state=$STATE_DIR"
  exit 1
fi

body="$STATE_DIR/.alerts-response.json"
rm -f "$body"
curl -fsS --connect-timeout 3 --max-time 10 -o "$body" "$PROM_URL/api/v1/alerts" 2>/dev/null
curl_rc=$?

# curl is bounded by --max-time; python3 only touches local files, so the run stays well under a minute.
python3 -I - "$STATE_DIR" "$curl_rc" "$UNREACHABLE_THRESHOLD" "$PROM_URL" "$body" "$MIN_AGE_SECONDS" <<'PY'
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime

state_dir, curl_rc, threshold, url, body_path, min_age = sys.argv[1:7]
curl_rc, threshold = int(curl_rc), int(threshold)
try:
    min_age = max(0, int(min_age))
except ValueError:
    min_age = 900
seen_path = os.path.join(state_dir, "seen.json")
pending_path = os.path.join(state_dir, "pending.json")
count_path = os.path.join(state_dir, "unreachable.count")
now = datetime.now(UTC).isoformat(timespec="seconds")


def write_json(path: str, data: object) -> None:
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def decide(decision: str, reason: str, **extra: object) -> None:
    fields = " ".join(f"{k}={v}" for k, v in extra.items())
    print(f"precheck: decision={decision} reason={reason} {fields} state={state_dir}")
    # 10 = skip, 0 = run; anything else is a precheck crash.
    raise SystemExit(0 if decision == "run" else 10)


def read_count() -> int:
    try:
        with open(count_path, encoding="utf-8") as fh:
            return int(fh.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def age_seconds(active_at: object) -> float | None:
    """Seconds since activeAt, or None when it cannot be parsed (then the alert is not held back)."""
    if not isinstance(active_at, str):
        return None
    # Prometheus prints nanoseconds; fromisoformat takes at most 6 fractional digits.
    text = re.sub(r"(\.\d{6})\d+", r"\1", active_at.strip().replace("Z", "+00:00"))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return (datetime.now(UTC) - parsed).total_seconds()


alerts = None
error = f"curl_rc_{curl_rc}" if curl_rc != 0 else None
if error is None:
    try:
        with open(body_path, encoding="utf-8") as fh:
            doc = json.load(fh)
        if doc.get("status") != "success" or not isinstance(doc["data"]["alerts"], list):
            raise ValueError("unexpected response")
        alerts = doc["data"]["alerts"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        error = "bad_response"

if alerts is None:
    count = read_count() + 1
    with open(count_path, "w", encoding="utf-8") as fh:
        fh.write(f"{count}\n")
    if count == threshold:
        write_json(
            pending_path,
            {
                "prometheus_unreachable": True,
                "generated_at": now,
                "consecutive_failures": count,
                "error": error,
                "url": url,
                "alerts": [],
            },
        )
        decide("run", "prometheus_unreachable", error=error, consecutive=count)
    decide("skip", "prometheus_unreachable", error=error, consecutive=count, threshold=threshold)

if os.path.exists(count_path):
    os.remove(count_path)

try:
    with open(seen_path, encoding="utf-8") as fh:
        seen = json.load(fh)
    if not isinstance(seen, dict):
        seen = {}
except (OSError, ValueError):
    seen = {}

firing = {}
young = 0
for alert in alerts:
    if not isinstance(alert, dict) or alert.get("state") != "firing":
        continue
    labels = alert.get("labels") or {}
    if labels.get("severity") != "critical":
        continue
    age = age_seconds(alert.get("activeAt"))
    if age is not None and age < min_age:
        young += 1
        continue
    key = json.dumps(sorted(labels.items()), ensure_ascii=False, separators=(",", ":"))
    firing[key] = alert

new, refired = [], []
for key, alert in sorted(firing.items()):
    prev = seen.get(key)
    if prev is None:
        new.append((key, alert))
    elif prev.get("activeAt") != alert.get("activeAt"):
        refired.append((key, alert))

# seen = exactly the critical alerts firing now; resolved ones are dropped.
next_seen = {
    key: {"alertname": a.get("labels", {}).get("alertname"), "activeAt": a.get("activeAt")}
    for key, a in firing.items()
}

# Aged alerts that were in seen.json and are gone: the agent closes the item it opened for them.
def labels_of(key: str) -> dict:
    try:
        return dict(json.loads(key))
    except (ValueError, TypeError):
        return {}


resolved = [
    {
        "key": key,
        "alertname": prev.get("alertname"),
        "labels": labels_of(key),
        "activeAt": prev.get("activeAt"),
    }
    for key, prev in sorted(seen.items())
    if key not in firing and isinstance(prev, dict)
]

if not new and not refired and not resolved:
    write_json(seen_path, next_seen)
    reason = "waiting_min_age" if young else "nothing_new"
    decide("skip", reason, firing_critical=len(firing), waiting=young, min_age=min_age)

pending = {
    "prometheus_unreachable": False,
    "generated_at": now,
    "url": url,
    "resolved": resolved,
    "alerts": [
        {
            "key": key,
            "alertname": alert.get("labels", {}).get("alertname"),
            "labels": alert.get("labels", {}),
            "annotations": alert.get("annotations", {}),
            "activeAt": alert.get("activeAt"),
            "value": alert.get("value"),
            "refired": key in dict(refired),
        }
        for key, alert in new + refired
    ],
}
write_json(pending_path, pending)
write_json(seen_path, next_seen)
if not new and not refired:
    names = ",".join(sorted({r["alertname"] or "?" for r in resolved}))
    decide("run", "resolved", resolved=len(resolved), alerts=names)
names = ",".join(sorted({a["alertname"] or "?" for a in pending["alerts"]}))
decide("run", "new_critical", new=len(new), refired=len(refired), resolved=len(resolved), alerts=names)
PY
rc=$?
rm -f "$body"
if [[ "$rc" -eq 10 ]]; then
  exit 1
fi
if [[ "$rc" -ne 0 ]]; then
  # A crash must not start the agent every 30 minutes without a pending.json to read.
  echo "precheck: decision=skip reason=precheck_error rc=$rc state=$STATE_DIR"
  exit 1
fi
exit 0
