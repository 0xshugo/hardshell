#!/usr/bin/env bash
# opsd-restart-container: `docker restart` ONE allow-listed container, then verify it.
#
# Run by hardshell-opsd as root for the verb `restart-container <name>` (SOC design §1-1 P3,
# owner-approved 2026-12-13). Installed root:root 0755 as
# /usr/local/libexec/hardshell/opsd-restart-container by operations/install-hardshell-opsd.sh.
# Why the container and never pm2 inside it: docs/ops/runbook-alerts.md (§0).
#
# Steps: allowlist check -> snapshot (running, health) -> docker restart --time 30 ->
# after 60 s and again after 120 s: running, health healthy (or no healthcheck), and pm2's
# restart counters unchanged between the two samples (no new crash loop).
# `pm2 jlist` prints every app's environment (secrets): its output only ever goes into jq,
# which keeps name and restart_time. Nothing else is printed.
#
# Output: progress lines, then one final line `REPORT {json}` read by the completion report.
# Exit: 0 verified, 1 verify failed (container restarted but unhealthy or still looping),
# 2 not allowed / not found, 3 docker restart failed.
#
# Test seams (never set in the unit): OPSD_DOCKER, OPSD_JQ, OPSD_SLEEP.
# jq filters are single-quoted on purpose ($vars are jq variables, not shell).
# shellcheck disable=SC2016
set -uo pipefail

DOCKER="${OPSD_DOCKER:-/usr/bin/docker}"
JQ="${OPSD_JQ:-/usr/bin/jq}"
SLEEP="${OPSD_SLEEP:-sleep}"
# Must equal hardshell.opsq.verbs.RESTART_CONTAINERS (tests compare the two).
ALLOWED=("postiz-nklfpjy8ssp6du6itxinr4jd")
PM2_PROBE='command -v pm2 >/dev/null 2>&1 && exec pm2 jlist'
JQ_FILTER='[.[] | select(type == "object") | {name: (.name // "" | tostring), restarts: (.pm2_env.restart_time // 0)}]'

say() { printf '%s\n' "$*"; }
report() {
  # report <ok:true|false> <stage> <json fields...>
  local ok="$1" stage="$2" extra="$3"
  printf 'REPORT %s\n' "$("$JQ" -cn --arg c "$NAME" --arg s "$stage" --argjson ok "$ok" \
    --argjson x "$extra" '{verb: "restart-container", container: $c, ok: $ok, stage: $s} + $x')"
}

NAME="${1:-}"
allowed=0
for c in "${ALLOWED[@]}"; do [[ "$NAME" == "$c" ]] && allowed=1; done
if (( $# != 1 || allowed == 0 )); then
  say "refused: container not in the allowlist"
  NAME="${NAME//[^A-Za-z0-9_.-]/_}"
  report false refused '{}'
  exit 2
fi

state() {
  # Prints: <running> <health> (health "none" when the image has no healthcheck).
  timeout 15 "$DOCKER" inspect --format \
    '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    -- "$NAME" 2>/dev/null | head -c 64
}

pm2_restarts() {
  # Compact JSON [{name, restarts}] or "null" if pm2 did not answer.
  local out
  out="$(timeout 20 "$DOCKER" exec -- "$NAME" sh -c "$PM2_PROBE" 2>/dev/null \
           | head -c 8388608 | "$JQ" -c "$JQ_FILTER" 2>/dev/null)" || out=""
  [[ "$out" == \[* ]] && printf '%s' "$out" || printf 'null'
}

before="$(state)"
if [[ -z "$before" ]]; then
  say "refused: container $NAME not found"
  report false not_found '{}'
  exit 2
fi
pm2_before="$(pm2_restarts)"
say "before: $before"

started="$(date -u +%FT%TZ)"
if ! timeout 120 "$DOCKER" restart --time 30 -- "$NAME" >/dev/null 2>&1; then
  say "docker restart failed"
  report false restart_failed "$("$JQ" -cn --arg b "$before" '{before: $b}')"
  exit 3
fi
say "restarted at $started"

"$SLEEP" 60
mid="$(state)"
pm2_mid="$(pm2_restarts)"
"$SLEEP" 60
after="$(state)"
pm2_after="$(pm2_restarts)"
say "after 60s: $mid; after 120s: $after"

running="${after%% *}"
health="${after##* }"
health_ok=false
[[ "$running" == "true" && ( "$health" == "healthy" || "$health" == "none" ) ]] && health_ok=true
# Stable: pm2 answered both times and no app's restart counter moved between 60 s and 120 s.
pm2_stable=false
if [[ "$pm2_mid" != "null" && "$pm2_after" != "null" ]]; then
  if "$JQ" -en --argjson a "$pm2_mid" --argjson b "$pm2_after" \
      '($a | map({(.name): .restarts}) | add // {}) == ($b | map({(.name): .restarts}) | add // {})' \
      >/dev/null 2>&1; then
    pm2_stable=true
  fi
fi

fields="$("$JQ" -cn --arg b "$before" --arg m "$mid" --arg a "$after" --arg t "$started" \
  --argjson p0 "$pm2_before" --argjson p1 "$pm2_mid" --argjson p2 "$pm2_after" \
  --argjson h "$health_ok" --argjson s "$pm2_stable" \
  '{restarted_at: $t, before: $b, after_60s: $m, after_120s: $a,
    pm2_before: $p0, pm2_60s: $p1, pm2_120s: $p2, health_ok: $h, pm2_stable: $s}')"
if [[ "$health_ok" == true && "$pm2_stable" == true ]]; then
  say "verified: healthy and pm2 restart counters stable"
  report true verified "$fields"
  exit 0
fi
say "verify failed: health_ok=$health_ok pm2_stable=$pm2_stable"
report false verify_failed "$fields"
exit 1
