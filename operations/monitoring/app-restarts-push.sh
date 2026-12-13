#!/usr/bin/env bash
# app-restarts-push: push the restart counters of in-container process managers (pm2) to the
# Prometheus Pushgateway, so a restart loop inside a container is visible (AppRestartLoop).
#
# Docker only sees the container's PID 1. When pm2 restarts a crashing app inside the
# container, the container stays "running" and "healthy", RestartCount stays 0 and no other
# alert fires (2026-12 postiz incident). pm2 keeps the count itself (`restart_time`).
#
# Kept apart from host-health-push.sh on purpose: that collector never execs into a
# container. This one runs exactly one fixed, read-only command per allowlisted container,
#   docker exec <name> sh -c 'command -v pm2 >/dev/null 2>&1 && exec pm2 jlist'
# under `timeout`. `pm2 jlist` prints every app's environment (secrets), so its output is
# never stored, logged or pushed: it goes straight into jq, which keeps only name, pm_id and
# restart_time. jq's stderr is discarded so a parse error cannot echo the input either.
# Runs every 60s from hardshell-app-restarts.timer as orca-control (docker group).
#
# Usage:
#   app-restarts-push.sh            collect and PUT to $APP_RESTARTS_PUSHGATEWAY_URL
#   app-restarts-push.sh --print    collect and print the exposition text to stdout only
#
# Environment overrides (used by tests):
#   APP_RESTARTS_PUSHGATEWAY_URL  default http://127.0.0.1:9091
#   APP_RESTARTS_JOB              default hardshell_app_restarts
#   APP_RESTARTS_CONTAINERS       default "postiz-nklfpjy8ssp6du6itxinr4jd" (space-separated)
#   APP_RESTARTS_DOCKER           default docker
#   APP_RESTARTS_JQ               default jq
#   APP_RESTARTS_CURL             default curl
#   APP_RESTARTS_TIMEOUT          default 15 (seconds per docker call)
#   APP_RESTARTS_MAX_APPS         default 50 (apps per container beyond this are not reported)
#
# Exit status is always 0. Problems are logged to stderr (journal) with a reason, never with
# the pm2 output.

set -uo pipefail

PUSHGATEWAY_URL="${APP_RESTARTS_PUSHGATEWAY_URL:-http://127.0.0.1:9091}"
JOB="${APP_RESTARTS_JOB:-hardshell_app_restarts}"
CONTAINERS="${APP_RESTARTS_CONTAINERS:-postiz-nklfpjy8ssp6du6itxinr4jd}"
DOCKER="${APP_RESTARTS_DOCKER:-docker}"
JQ="${APP_RESTARTS_JQ:-jq}"
CURL="${APP_RESTARTS_CURL:-curl}"
DOCKER_TIMEOUT="${APP_RESTARTS_TIMEOUT:-15}"
MAX_APPS="${APP_RESTARTS_MAX_APPS:-50}"

# The only command run inside a container. Fixed text: no part of it comes from the
# environment or from the container.
PM2_PROBE='command -v pm2 >/dev/null 2>&1 && exec pm2 jlist'
# Keep only the three fields; drop everything else (env, args, paths) inside jq.
JQ_FILTER='.[] | select(type == "object") | [(.name // "" | tostring), (.pm_id // "" | tostring), (.pm2_env.restart_time // "" | tostring)] | @tsv'

MODE="push"
case "${1:-}" in
  --print) MODE="print" ;;
  "") ;;
  -h|--help)
    sed -n '2,33p' "$0"
    exit 0
    ;;
  *)
    echo "app-restarts: unknown argument: $1 (use --print or no argument)" >&2
    exit 0
    ;;
esac

log() { echo "app-restarts: $*" >&2; }
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

is_uint "$DOCKER_TIMEOUT" && (( DOCKER_TIMEOUT > 0 )) || DOCKER_TIMEOUT=15
is_uint "$MAX_APPS" && (( MAX_APPS > 0 )) || MAX_APPS=50

OUT=""
emit() { OUT+="$1"$'\n'; }
meta() {
  emit "# HELP $1 $3"
  emit "# TYPE $1 $2"
}

declare -a RESTART_LINES=() PROBE_LINES=()

# probe <container>: appends to RESTART_LINES / PROBE_LINES. Returns nothing useful.
probe() {
  local name="$1" running rows line app pm_id restarts count=0
  local -A seen=()
  running="$(timeout "$DOCKER_TIMEOUT" "$DOCKER" inspect --format '{{.State.Running}}' -- "$name" 2>/dev/null | head -c 16)"
  if [[ "$running" != "true" ]]; then
    # Absent or stopped: ContainerDown covers it. No probe_ok series, so AppRestartProbeFailing
    # does not double-page for a container that is simply not there.
    log "$name is not running; skipping"
    return
  fi
  # pm2 output goes only into jq; `head -c` caps what jq reads (8 MiB).
  if ! rows="$(timeout "$DOCKER_TIMEOUT" "$DOCKER" exec -- "$name" sh -c "$PM2_PROBE" 2>/dev/null \
                 | head -c 8388608 | "$JQ" -r "$JQ_FILTER" 2>/dev/null)"; then
    log "$name: pm2 jlist failed (no pm2, daemon not running, timeout or unparsable output)"
    PROBE_LINES+=("hardshell_app_restarts_probe_ok{container=\"$name\",manager=\"pm2\"} 0")
    return
  fi
  while IFS=$'\t' read -r app pm_id restarts; do
    [[ "$app" =~ ^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,63}$ ]] || continue
    if ! is_uint "$pm_id" || ! is_uint "$restarts"; then continue; fi
    # Two apps may share a name (cluster mode); pm_id keeps the series apart.
    [[ -z "${seen[$pm_id]:-}" ]] || continue
    seen[$pm_id]=1
    if (( count >= MAX_APPS )); then
      log "$name: more than $MAX_APPS apps; reporting the first $MAX_APPS"
      break
    fi
    RESTART_LINES+=("hardshell_app_restarts_total{container=\"$name\",manager=\"pm2\",app=\"$app\",pm_id=\"$pm_id\"} $restarts")
    count=$(( count + 1 ))
  done <<< "$rows"
  if (( count == 0 )); then
    log "$name: pm2 jlist returned no usable apps"
    PROBE_LINES+=("hardshell_app_restarts_probe_ok{container=\"$name\",manager=\"pm2\"} 0")
    return
  fi
  PROBE_LINES+=("hardshell_app_restarts_probe_ok{container=\"$name\",manager=\"pm2\"} 1")
}

declare -A done_names=()
for container in $CONTAINERS; do
  if [[ ! "$container" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]]; then
    log "ignoring invalid container name: $container"
    continue
  fi
  [[ -z "${done_names[$container]:-}" ]] || continue
  done_names[$container]=1
  probe "$container"
done

if (( ${#RESTART_LINES[@]} > 0 )); then
  meta hardshell_app_restarts_total counter "Restarts of an app by the in-container process manager (pm2 restart_time; resets when pm2 itself restarts)"
  for line in "${RESTART_LINES[@]}"; do emit "$line"; done
fi
if (( ${#PROBE_LINES[@]} > 0 )); then
  meta hardshell_app_restarts_probe_ok gauge "1 if the process manager in a running allowlisted container answered, else 0"
  for line in "${PROBE_LINES[@]}"; do emit "$line"; done
fi

if [[ "$MODE" == "print" ]]; then
  printf '%s' "$OUT"
  exit 0
fi

if [[ ! "$PUSHGATEWAY_URL" =~ ^https?://[^/]+ ]]; then
  log "invalid APP_RESTARTS_PUSHGATEWAY_URL; not pushing"
  exit 0
fi

# PUT replaces the whole group, so apps that disappear do not linger. An empty body still
# refreshes push_time_seconds (AppRestartProbeStale).
endpoint="${PUSHGATEWAY_URL%/}/metrics/job/${JOB}"
if ! printf '%s' "$OUT" | "$CURL" -fsS -m 10 -X PUT \
    -H 'Content-Type: text/plain; version=0.0.4; charset=utf-8' \
    --data-binary @- "$endpoint" >/dev/null; then
  log "push to $endpoint failed; AppRestartProbeStale will fire if this persists"
fi
exit 0
