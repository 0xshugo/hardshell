#!/usr/bin/env bash
# host-health-push: push host and orca-server.service health to Prometheus Pushgateway.
#
# Fills the blind spots of the current monitoring stack (no node_exporter, and cadvisor
# runs with docker_only=true so systemd services are invisible). Runs every 60s from
# hardshell-host-health.timer as an unprivileged user. Reads only world-readable files
# (/sys/fs/cgroup, /proc/meminfo, /proc/loadavg, /proc/vmstat), `df`, one
# `systemctl is-active <units...>`, `systemctl show` and, for
# listener drift, `ss -ltnHp` (names only for sockets the user may read) and, for
# container health, the read-only Docker CLI calls `docker ps -q[a]` and `docker inspect
# --format` (the user is in the docker group; no exec/run/stop, bounded by timeout and
# output caps). It also reads the paused-units file (planned unit stops). It never writes
# anything except the HTTP PUT to the Pushgateway.
#
# Usage:
#   host-health-push.sh            collect and PUT to $HOST_HEALTH_PUSHGATEWAY_URL
#   host-health-push.sh --print    collect and print the exposition text to stdout only
#
# Environment overrides (used by tests with fixture directories):
#   HOST_HEALTH_PUSHGATEWAY_URL  default http://127.0.0.1:9091
#   HOST_HEALTH_JOB              default host_health
#   HOST_HEALTH_CGROUP_DIR       default /sys/fs/cgroup/system.slice/orca-server.service
#   HOST_HEALTH_ROOTFS           default /
#   HOST_HEALTH_PROC_DIR         default /proc
#   HOST_HEALTH_UNITS            default "hardshell-watch.timer secfeed-monitor.timer
#                                         orca-server.service docker.service"
#   HOST_HEALTH_SYSTEMCTL        default systemctl
#   HOST_HEALTH_CURL             default curl
#   HOST_HEALTH_DOCKER           default docker ("" or "none" disables container health)
#   HOST_HEALTH_MAX_CONTAINERS   default 200 (containers beyond this are not reported)
#   HOST_HEALTH_SS               default ss ("" or "none" disables listener drift metrics)
#   HOST_HEALTH_MAX_LISTENERS    default 200 (listeners beyond this are not reported)
#   HOST_HEALTH_LAST             default last ("" or "none" disables the clean-shutdown signal)
#   HOST_HEALTH_WTMP             default /var/log/wtmp (world-readable; read with `last -x -f`)
#   HOST_HEALTH_PAUSED_UNITS     default /etc/hardshell/paused-units (root-owned, mode 0644; may be
#                                absent; ignored with a log line if not root-owned or group/world-writable)
#   HOST_HEALTH_PAUSED_UNITS_SKIP_OWNER_CHECK  set to 1 ONLY in tests to skip the owner/mode check
#
#   HOST_HEALTH_STEP_TIMEOUT     default 10 (seconds; cap for one external call: df, systemctl,
#                                docker, ss)
#   HOST_HEALTH_BUDGET           default 22 (seconds; whole collection. Calls that would start
#                                after it ends are skipped, so a run stays under the unit's
#                                TimeoutStartSec=30 together with the 5 s push)
#
#   HOST_HEALTH_STAGE_BUDGET     default 12 (seconds; budget of one concurrent stage. A stage that
#                                runs out of it is flagged in host_health_step_timed_out{step} and
#                                the run still pushes everything the other stages collected)
#   HOST_HEALTH_MAX_PARALLEL     default 4 (stages that wait on external programs - df, systemctl,
#                                docker, ss - run concurrently, at most this many at once)
#
# Besides the health series it pushes how the run itself went, so a stall can be read afterwards:
# host_health_last_start_timestamp_seconds, host_health_run_duration_seconds (collection only)
# host_health_step_duration_seconds{step} and, for each concurrent stage,
# host_health_step_timed_out{step} (1 = the stage hit its budget; its series may be missing).
# A timed-out docker_snapshot / listeners stage is "slow", not "unreadable": it leaves
# host_health_docker_readable / host_health_listeners_readable out of that push instead of
# pushing 0. host_health_listener_data_missing is 1 whenever a push has no listener data.
#
# The unit runs under CPUQuota, so the script avoids forks where a builtin does: no poll loops
# (stages report done on a FIFO read with `read -t`), no $(...) per value or per socket.
#
# Exit status is always 0. Problems are logged to stderr (journal) with a reason.

set -uo pipefail

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

PUSHGATEWAY_URL="${HOST_HEALTH_PUSHGATEWAY_URL:-http://127.0.0.1:9091}"
JOB="${HOST_HEALTH_JOB:-host_health}"
CGROUP_DIR="${HOST_HEALTH_CGROUP_DIR:-/sys/fs/cgroup/system.slice/orca-server.service}"
ROOTFS="${HOST_HEALTH_ROOTFS:-/}"
PROC_DIR="${HOST_HEALTH_PROC_DIR:-/proc}"
UNITS="${HOST_HEALTH_UNITS:-hardshell-watch.timer secfeed-monitor.timer orca-server.service docker.service}"
SYSTEMCTL="${HOST_HEALTH_SYSTEMCTL:-systemctl}"
CURL="${HOST_HEALTH_CURL:-curl}"
DOCKER="${HOST_HEALTH_DOCKER-docker}"
MAX_CONTAINERS="${HOST_HEALTH_MAX_CONTAINERS:-200}"
SS="${HOST_HEALTH_SS-ss}"
MAX_LISTENERS="${HOST_HEALTH_MAX_LISTENERS:-200}"
LAST="${HOST_HEALTH_LAST-last}"
WTMP="${HOST_HEALTH_WTMP:-/var/log/wtmp}"
PAUSED_UNITS_FILE="${HOST_HEALTH_PAUSED_UNITS:-/etc/hardshell/paused-units}"
STEP_TIMEOUT="${HOST_HEALTH_STEP_TIMEOUT:-10}"
BUDGET="${HOST_HEALTH_BUDGET:-22}"
STAGE_BUDGET="${HOST_HEALTH_STAGE_BUDGET:-12}"
MAX_PARALLEL="${HOST_HEALTH_MAX_PARALLEL:-4}"
is_uint "$STEP_TIMEOUT" && (( STEP_TIMEOUT > 0 )) || STEP_TIMEOUT=10
is_uint "$BUDGET" && (( BUDGET > 0 )) || BUDGET=22
is_uint "$STAGE_BUDGET" && (( STAGE_BUDGET > 0 )) || STAGE_BUDGET=12
is_uint "$MAX_PARALLEL" && (( MAX_PARALLEL > 0 )) || MAX_PARALLEL=4

MODE="push"
case "${1:-}" in
  --print) MODE="print" ;;
  "") ;;
  -h|--help)
    sed -n '2,62p' "$0"
    exit 0
    ;;
  *)
    echo "host-health: unknown argument: $1 (use --print or no argument)" >&2
    exit 0
    ;;
esac

log() { echo "host-health: $*" >&2; }

# Wall clock in microseconds -> $NOW_US (no fork with bash >= 5).
now_us() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then NOW_US="${EPOCHREALTIME/[.,]/}"; else NOW_US="$(date +%s%6N)"; fi
}
now_us
START_US="$NOW_US"
DEADLINE_US=$(( START_US + BUDGET * 1000000 ))

# bounded <cmd> [args]: run an external command under `timeout` (TERM, then KILL 1 s later),
# capped at STEP_TIMEOUT and at what is left of the run budget. Without this a hung df /
# systemctl / docker keeps the unit "activating" and the timer cannot start the next run.
# Returns 124 (without running anything) once the budget is used up. Inside a concurrent stage
# DEADLINE_US is the stage's own deadline, and a timeout touches $STAGE_FLAG so the stage is
# reported as host_health_step_timed_out{step} 1.
STAGE_FLAG=""
bounded() {
  local t rc
  now_us
  t=$(( (DEADLINE_US - NOW_US + 999999) / 1000000 ))
  (( t <= STEP_TIMEOUT )) || t="$STEP_TIMEOUT"
  if (( DEADLINE_US <= NOW_US || t < 1 )); then
    rc=124
  else
    timeout -k 1 "$t" "$@"
    rc=$?
  fi
  if (( rc == 124 || rc == 137 )) && [[ -n "$STAGE_FLAG" ]]; then : > "$STAGE_FLAG"; fi
  return "$rc"
}

# step <name> <function>: run a collector in this shell and record how long it took.
STEP_METRICS=""
step() {
  local name="$1" t0 rc
  now_us; t0="$NOW_US"
  "$2"
  rc=$?
  now_us
  STEP_METRICS+="host_health_step_duration_seconds{step=\"$name\"} $(fmt_us $(( NOW_US - t0 )))"$'\n'
  return "$rc"
}
fmt_us() { printf '%d.%06d' $(( $1 / 1000000 )) $(( $1 % 1000000 )); }

# --- concurrent stages ----------------------------------------------------------------------
# df, systemctl, docker and ss each wait on something outside this process, and under load each
# can take seconds. They run as background stages (at most MAX_PARALLEL at once), each with its
# own budget (STAGE_BUDGET, never beyond the run deadline), writing its exposition text to a file
# in WORK_DIR. A stage that runs out of budget is flagged and the others still count, so the run
# pushes a partial result instead of being killed by the unit's TimeoutStartSec.
WORK_DIR="$(mktemp -d 2>/dev/null)" || WORK_DIR=""
if [[ -z "$WORK_DIR" || ! -d "$WORK_DIR" ]]; then
  log "cannot create a temporary directory; not collecting"
  exit 0
fi
trap 'rm -rf -- "$WORK_DIR"' EXIT
declare -A STAGE_START_US=()
STAGE_PIDS=()
STAGES_SPAWNED=0
STAGES_DONE=0
TIMEOUT_METRICS=""

# Nothing here polls. The unit runs under CPUQuota, and the old loop that forked `sleep` and
# `$(jobs)` every 50 ms burnt most of that quota itself (the 2026-12-23 docker_snapshot /
# listeners timeouts): the slower the run, the more it polled. Each stage instead writes its
# name to a FIFO when it is done, and this shell blocks in `read -t` on it (no CPU, and the
# timeout is the deadline). `wait -n` / `wait <pids>` are not used: in bash 5.2 `wait <pids>`
# after a `wait -n` sometimes returned before the stages had finished.
SYNC_FD=""
if mkfifo -m 0600 "$WORK_DIR/sync" 2>/dev/null && exec {SYNC_FD}<>"$WORK_DIR/sync"; then
  :
else
  SYNC_FD=""
  log "cannot create a FIFO in $WORK_DIR; stages run one at a time"
  MAX_PARALLEL=1
fi

# stage_done_wait: block until one more stage reports done, or the run deadline + 2 s passes.
# Returns 1 on timeout.
stage_done_wait() {
  local line left_us
  now_us
  left_us=$(( DEADLINE_US + 2000000 - NOW_US ))
  (( left_us > 0 )) || return 1
  read -r -t "$(fmt_us "$left_us")" -u "$SYNC_FD" line || return 1
  STAGES_DONE=$(( STAGES_DONE + 1 ))
}

spawn_stage() {
  # spawn_stage <name> <function>
  local name="$1" fn="$2"
  if [[ -z "$SYNC_FD" ]]; then
    # No FIFO: run the stage in this shell's child and wait for it (still bounded by `bounded`).
    now_us
    STAGE_START_US[$name]="$NOW_US"
    run_stage "$name" "$fn" &
    STAGE_PIDS+=("$!")
    wait "$!" 2>/dev/null
    return
  fi
  while (( STAGES_SPAWNED - STAGES_DONE >= MAX_PARALLEL )); do
    stage_done_wait || break
  done
  now_us
  STAGE_START_US[$name]="$NOW_US"
  run_stage "$name" "$fn" &
  STAGE_PIDS+=("$!")
  STAGES_SPAWNED=$(( STAGES_SPAWNED + 1 ))
}

run_stage() {
  # run_stage <name> <function>, in a background subshell.
  local name="$1" fn="$2" t0 stage_deadline rc
  now_us; t0="$NOW_US"
  stage_deadline=$(( t0 + STAGE_BUDGET * 1000000 ))
  (( stage_deadline >= DEADLINE_US )) || DEADLINE_US="$stage_deadline"
  STAGE_FLAG="$WORK_DIR/$name.timeout"
  OUT=""
  if [[ -n "$SYNC_FD" ]]; then "$fn" {SYNC_FD}>&-; else "$fn"; fi
  rc=$?
  now_us
  printf '%s' "$OUT" > "$WORK_DIR/$name.out"
  (( NOW_US < DEADLINE_US )) || : > "$STAGE_FLAG"
  printf '%s %s\n' "$rc" "$(( NOW_US - t0 ))" > "$WORK_DIR/$name.rc"
  [[ -z "$SYNC_FD" ]] || printf '%s\n' "$name" >&"$SYNC_FD"
}

wait_stages() {
  # Wait for all stages; anything still running 2 s after the run deadline is killed.
  local pid
  if [[ -n "$SYNC_FD" ]]; then
    while (( STAGES_DONE < STAGES_SPAWNED )); do
      stage_done_wait || break
    done
    if (( STAGES_DONE < STAGES_SPAWNED )); then
      for pid in "${STAGE_PIDS[@]}"; do
        pkill -KILL -P "$pid" 2>/dev/null
        kill -KILL "$pid" 2>/dev/null
      done
    fi
  fi
  wait "${STAGE_PIDS[@]}" 2>/dev/null
}

# adopt_stage <name>: merge a finished stage's series and timings; returns its exit status
# (1 when it never finished) and sets ADOPT_TIMED_OUT to 1 when the stage hit its budget.
ADOPT_TIMED_OUT=0
adopt_stage() {
  local name="$1" rc=1 dur timed_out=0 text
  if [[ -r "$WORK_DIR/$name.rc" ]]; then
    read -r rc dur < "$WORK_DIR/$name.rc"
    is_uint "$rc" || rc=1
    is_uint "$dur" || dur=0
  else
    now_us
    dur=$(( NOW_US - ${STAGE_START_US[$name]:-$START_US} ))
    timed_out=1
    log "stage $name did not finish; its series are missing from this push"
  fi
  [[ ! -e "$WORK_DIR/$name.timeout" ]] || timed_out=1
  if [[ -r "$WORK_DIR/$name.out" ]]; then
    text="$(<"$WORK_DIR/$name.out")"
    [[ -z "$text" ]] || OUT+="$text"$'\n'
  fi
  (( timed_out == 0 )) || log "stage $name hit its budget; pushing what the other stages collected"
  STEP_METRICS+="host_health_step_duration_seconds{step=\"$name\"} $(fmt_us "$dur")"$'\n'
  TIMEOUT_METRICS+="host_health_step_timed_out{step=\"$name\"} $timed_out"$'\n'
  ADOPT_TIMED_OUT="$timed_out"
  return "$rc"
}

OUT=""
emit() { OUT+="$1"$'\n'; }
meta() {
  # meta <name> <type> <help>
  emit "# HELP $1 $3"
  emit "# TYPE $1 $2"
}

# read_line <var> <file>: first line of a file into <var> ("" and status 1 if unreadable).
read_line() {
  local -n _dest="$1"
  local f="$2" line=""
  _dest=""
  [[ -r "$f" ]] || return 1
  { IFS= read -r line < "$f"; } 2>/dev/null || [[ -n "$line" ]] || return 1
  _dest="$line"
}

# Cgroup limits are either an integer or the literal "max".
limit_value() {
  if [[ "$1" == "max" ]]; then printf '+Inf'; else printf '%s' "$1"; fi
}

# read_keyed <file> <prefix>: load every "<key> <n>" line of a flat-keyed file (memory.events,
# memory.stat, pids.events, /proc/vmstat) into KEYED["<prefix><key>"]. Builtins only: one awk
# per value used to be a fork each. Returns 1 if the file is unreadable.
declare -A KEYED=()
read_keyed() {
  local f="$1" prefix="$2" k v rest
  [[ -r "$f" ]] || return 1
  while read -r k v rest; do
    [[ -n "$k" ]] && is_uint "${v:-}" && KEYED["$prefix$k"]="$v"
  done < "$f" 2>/dev/null
  return 0
}

# --- orca-server.service cgroup -----------------------------------------------------------
collect_cgroup() {
  local pids_cur pids_max pids_ev mem_cur mem_max mem_high mem_anon mem_ev_max mem_ev_high mem_ev_oom
  local key help
  if [[ ! -d "$CGROUP_DIR" ]]; then
    log "cgroup dir missing: $CGROUP_DIR (orca-server.service not running?); skipping orca_server_* metrics"
    return 1
  fi
  read_line pids_cur "$CGROUP_DIR/pids.current"
  read_line pids_max "$CGROUP_DIR/pids.max"
  read_line mem_cur "$CGROUP_DIR/memory.current"
  read_line mem_max "$CGROUP_DIR/memory.max"
  read_line mem_high "$CGROUP_DIR/memory.high"
  if ! is_uint "$pids_cur" || ! is_uint "$mem_cur" || [[ -z "$pids_max" || -z "$mem_max" ]]; then
    log "cgroup files unreadable under $CGROUP_DIR; skipping orca_server_* metrics"
    return 1
  fi
  # Missing or unreadable keyed files only drop their own series (quietly).
  read_keyed "$CGROUP_DIR/pids.events" pids.events.
  read_keyed "$CGROUP_DIR/memory.stat" memory.stat.
  read_keyed "$CGROUP_DIR/memory.events" memory.events.
  pids_ev="${KEYED[pids.events.max]:-}"
  mem_anon="${KEYED[memory.stat.anon]:-}"
  mem_ev_max="${KEYED[memory.events.max]:-}"
  mem_ev_high="${KEYED[memory.events.high]:-}"
  mem_ev_oom="${KEYED[memory.events.oom_kill]:-}"

  meta orca_server_pids_current gauge "Tasks (threads+processes) in orca-server.service cgroup"
  emit "orca_server_pids_current $pids_cur"
  meta orca_server_pids_max gauge "TasksMax of orca-server.service (+Inf when unlimited)"
  emit "orca_server_pids_max $(limit_value "$pids_max")"
  if is_uint "$pids_ev"; then
    meta orca_server_pids_events_max_total counter "Times orca-server.service hit TasksMax (pids.events max)"
    emit "orca_server_pids_events_max_total $pids_ev"
  fi
  meta orca_server_memory_current_bytes gauge "memory.current of orca-server.service (includes page cache)"
  emit "orca_server_memory_current_bytes $mem_cur"
  if is_uint "$mem_anon"; then
    meta orca_server_memory_anon_bytes gauge "Anonymous (non-reclaimable) memory of orca-server.service"
    emit "orca_server_memory_anon_bytes $mem_anon"
  fi
  meta orca_server_memory_max_bytes gauge "MemoryMax of orca-server.service (+Inf when unlimited)"
  emit "orca_server_memory_max_bytes $(limit_value "$mem_max")"
  if [[ -n "$mem_high" ]]; then
    meta orca_server_memory_high_bytes gauge "MemoryHigh of orca-server.service (+Inf when unlimited)"
    emit "orca_server_memory_high_bytes $(limit_value "$mem_high")"
  fi
  if is_uint "$mem_ev_max"; then
    meta orca_server_memory_events_max_total counter "Times orca-server.service reached MemoryMax (memory.events max)"
    emit "orca_server_memory_events_max_total $mem_ev_max"
  fi
  if is_uint "$mem_ev_high"; then
    meta orca_server_memory_events_high_total counter "Times orca-server.service was throttled at MemoryHigh (memory.events high)"
    emit "orca_server_memory_events_high_total $mem_ev_high"
  fi
  if is_uint "$mem_ev_oom"; then
    meta orca_server_memory_events_oom_kill_total counter "OOM kills inside orca-server.service (memory.events oom_kill)"
    emit "orca_server_memory_events_oom_kill_total $mem_ev_oom"
  fi
  # Breakdown for diagnosing OrcaServerMemoryThrottled / NearHigh from history: what filled
  # memory.current (anon is above; file = page cache incl. tmpfs, shmem = tmpfs / shared memory,
  # kernel = slab, stacks, page tables, sock = network buffers).
  for key in file shmem kernel sock; do
    is_uint "${KEYED[memory.stat.$key]:-}" || continue
    case "$key" in
      file) help="Page cache (file-backed, mostly reclaimable) of orca-server.service (memory.stat file)" ;;
      shmem) help="tmpfs and shared memory of orca-server.service (memory.stat shmem; not reclaimable without swap)" ;;
      kernel) help="Kernel memory (slab, stacks, page tables) of orca-server.service (memory.stat kernel)" ;;
      sock) help="Network buffers of orca-server.service (memory.stat sock)" ;;
    esac
    meta "orca_server_memory_${key}_bytes" gauge "$help"
    emit "orca_server_memory_${key}_bytes ${KEYED[memory.stat.$key]}"
  done
  for key in low oom; do
    is_uint "${KEYED[memory.events.$key]:-}" || continue
    case "$key" in
      low) help="Times orca-server.service was reclaimed below memory.low (memory.events low)" ;;
      oom) help="Times orca-server.service hit MemoryMax and the OOM killer ran (memory.events oom)" ;;
    esac
    meta "orca_server_memory_events_${key}_total" counter "$help"
    emit "orca_server_memory_events_${key}_total ${KEYED[memory.events.$key]}"
  done
  return 0
}

# --- host ---------------------------------------------------------------------------------
collect_rootfs() {
  local line used avail ratio
  # POSIX df: Filesystem 1024-blocks Used Available Capacity Mounted-on
  line="$(bounded df -P "$ROOTFS" 2>/dev/null | awk 'NR == 2 { print $3, $4 }')"
  read -r used avail <<< "$line"
  if ! is_uint "${used:-}" || ! is_uint "${avail:-}" || (( used + avail == 0 )); then
    log "df failed for $ROOTFS; skipping host_rootfs_used_ratio"
    return 1
  fi
  # Same definition as df's Use%: used / (used + available); reserved blocks excluded.
  ratio="$(awk -v u="$used" -v a="$avail" 'BEGIN { printf "%.6f", u / (u + a) }')"
  meta host_rootfs_used_ratio gauge "Used ratio of the root filesystem (df Use%)"
  emit "host_rootfs_used_ratio $ratio"
}

collect_memory() {
  local ratio
  ratio="$(awk '
    $1 == "MemTotal:" { t = $2 }
    $1 == "MemAvailable:" { a = $2 }
    END { if (t > 0 && a != "") printf "%.6f", a / t; else exit 1 }
  ' "$PROC_DIR/meminfo" 2>/dev/null)" || ratio=""
  if [[ -z "$ratio" ]]; then
    log "cannot read MemTotal/MemAvailable from $PROC_DIR/meminfo; skipping host_memory_available_ratio"
    return 1
  fi
  meta host_memory_available_ratio gauge "MemAvailable / MemTotal of the host"
  emit "host_memory_available_ratio $ratio"
}

# Host-wide OOM kills (/proc/vmstat oom_kill, since boot). The kernel's global OOM killer and
# every cgroup's MemoryMax kills count here; orca_server_memory_events_oom_kill_total only sees
# orca-server.service. Nothing else scrapes /proc/vmstat (there is no node_exporter).
collect_vmstat() {
  read_keyed "$PROC_DIR/vmstat" vmstat. || { log "cannot read $PROC_DIR/vmstat; skipping host_health_oom_kills_total"; return 1; }
  if ! is_uint "${KEYED[vmstat.oom_kill]:-}"; then
    log "no oom_kill in $PROC_DIR/vmstat (kernel < 4.13?); skipping host_health_oom_kills_total"
    return 1
  fi
  meta host_health_oom_kills_total counter "Processes killed by the kernel OOM killer since boot (/proc/vmstat oom_kill)"
  emit "host_health_oom_kills_total ${KEYED[vmstat.oom_kill]}"
}

# Boot time and whether the previous shutdown was clean (HostRebooted / HostUnexpectedReboot).
# host_boot_time_seconds is /proc/stat btime. host_previous_shutdown_clean reads wtmp (world-
# readable, no root) with `last -x reboot shutdown`, newest first: the first line is this boot;
# the next one is "shutdown" when systemd logged a clean shutdown before it (1) or another
# "reboot" when nothing was logged in between, i.e. power loss / panic / reset (0). It is left
# out (never guessed) when wtmp has no earlier record, `last` fails, or the first line is not
# a boot. Limits: a crash that systemd logs as a shutdown, a hard `reboot -f`, and a wtmp that
# was rotated or truncated all read as "clean" or "unknown", never as a false unclean.
collect_boot() {
  local btime="" k v kind first="" second=""
  while read -r k v; do
    if [[ "$k" == btime ]]; then btime="$v"; break; fi
  done < "$PROC_DIR/stat" 2>/dev/null
  if is_uint "$btime" && (( btime > 0 )); then
    meta host_boot_time_seconds gauge "Unix time the host booted (/proc/stat btime)"
    emit "host_boot_time_seconds $btime"
  else
    log "cannot read btime from $PROC_DIR/stat; skipping host_boot_time_seconds"
  fi
  if [[ -z "$LAST" || "$LAST" == none ]]; then return 0; fi
  [[ -r "$WTMP" ]] || { log "cannot read $WTMP; skipping host_previous_shutdown_clean"; return 1; }
  while read -r kind _; do
    [[ "$kind" == reboot || "$kind" == shutdown ]] || continue
    if [[ -z "$first" ]]; then first="$kind"; else second="$kind"; break; fi
  done < <(bounded "$LAST" -x -n 2 -f "$WTMP" reboot shutdown 2>/dev/null)
  if [[ "$first" != reboot ]]; then
    log "wtmp has no boot record at the top; skipping host_previous_shutdown_clean"
    return 1
  fi
  case "$second" in
    shutdown) v=1 ;;
    reboot) v=0 ;;
    *) log "no earlier shutdown/boot record in wtmp; skipping host_previous_shutdown_clean"; return 1 ;;
  esac
  meta host_previous_shutdown_clean gauge "1 if wtmp logged a shutdown before this boot, 0 if the previous boot has no shutdown record (unclean); absent if unknown"
  emit "host_previous_shutdown_clean $v"
}

collect_load() {
  local load1 rest
  { read -r load1 rest < "$PROC_DIR/loadavg"; } 2>/dev/null || load1=""
  if [[ ! "$load1" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    log "cannot read $PROC_DIR/loadavg; skipping host_load1"
    return 1
  fi
  meta host_load1 gauge "1-minute load average of the host"
  emit "host_load1 $load1"
}

collect_units() {
  local unit state value header=0 i=0
  local -a units=() states=()
  for unit in $UNITS; do
    if [[ ! "$unit" =~ ^[A-Za-z0-9@._:-]+$ ]]; then
      log "ignoring invalid unit name: $unit"
      continue
    fi
    units+=("$unit")
  done
  (( ${#units[@]} > 0 )) || return 0
  # One call for every unit: `is-active a b c` prints one state per unit, in order.
  mapfile -t states < <(bounded "$SYSTEMCTL" is-active -- "${units[@]}" 2>/dev/null)
  if (( ${#states[@]} != ${#units[@]} )); then
    # Empty/short output means systemctl itself could not answer (no D-Bus, timeout, etc).
    # Skip instead of reporting a false "down"; HostHealthPushStale still covers us.
    log "systemctl is-active returned ${#states[@]} states for ${#units[@]} units; skipping systemd_unit_active"
    return 1
  fi
  for (( i = 0; i < ${#units[@]}; i++ )); do
    unit="${units[$i]}"
    state="${states[$i]}"
    case "$state" in
      active|reloading|refreshing) value=1 ;;
      inactive|failed|activating|deactivating|maintenance) value=0 ;;
      *)
        log "systemctl is-active $unit returned '${state}'; skipping"
        continue
        ;;
    esac
    if (( header == 0 )); then
      meta systemd_unit_active gauge "1 if systemctl is-active reports active, else 0"
      header=1
    fi
    emit "systemd_unit_active{unit=\"$unit\"} $value"
  done
}

# --- pull-based auto-sync: did the last run of the oneshot abort? ------------------------
# On 2026-12-13 a dirty production tree made every run abort for a day with no alert, so
# merged PRs stopped being deployed. `systemctl show` keeps the last run's outcome, including
# successful no-op runs (which hardshell-ops does not log). Exit 78 (kill switch) is in the
# unit's SuccessExitStatus, so a deliberate stop counts as success.
collect_auto_sync() {
  local out key value load="" active="" result="" status=""
  out="$(bounded "$SYSTEMCTL" show hardshell-auto-sync.service \
    --property=LoadState,ActiveState,Result,ExecMainStatus 2>/dev/null)" || return 0
  while IFS='=' read -r key value; do
    case "$key" in
      LoadState) load="$value" ;;
      ActiveState) active="$value" ;;
      Result) result="$value" ;;
      ExecMainStatus) status="$value" ;;
    esac
  done <<<"$out"
  # A run in progress reports Result=success before it has done anything: skip the sample.
  [[ "$load" == loaded && "$active" != activating && -n "$result" ]] || return 0
  is_uint "$status" || return 0
  meta host_auto_sync_failed gauge "1 if the last finished hardshell-auto-sync run aborted or failed"
  if [[ "$result" == success ]]; then
    emit "host_auto_sync_failed 0"
  else
    emit "host_auto_sync_failed 1"
  fi
  meta host_auto_sync_exit_status gauge "Exit status of the last finished hardshell-auto-sync run"
  emit "host_auto_sync_exit_status $status"
}

# --- planned unit stops --------------------------------------------------------------------
# $PAUSED_UNITS_FILE (root-owned, one unit name per line, "#" starts a comment, may be absent)
# lists units that were stopped on purpose. Each valid line becomes systemd_unit_paused{unit} 1,
# and SystemdUnitInactive does not fire for it. Invalid lines are ignored with a log line.
collect_paused_units() {
  local line unit header=0 owner_mode uid mode
  local -A seen=()
  [[ -r "$PAUSED_UNITS_FILE" ]] || return 0
  # The file silences SystemdUnitInactive, so only root may write it: require uid 0 and no
  # group/world write bits. HOST_HEALTH_PAUSED_UNITS_SKIP_OWNER_CHECK=1 is for tests only.
  if [[ "${HOST_HEALTH_PAUSED_UNITS_SKIP_OWNER_CHECK:-}" != "1" ]]; then
    owner_mode="$(stat -c '%u %a' -- "$PAUSED_UNITS_FILE" 2>/dev/null)" || owner_mode=""
    uid="${owner_mode%% *}"
    mode="${owner_mode##* }"
    if [[ ! "$uid" =~ ^[0-9]+$ || ! "$mode" =~ ^[0-7]+$ ]] || (( uid != 0 )) || (( (8#$mode & 8#022) != 0 )); then
      log "ignoring $PAUSED_UNITS_FILE: not root-owned or writable by others"
      return 0
    fi
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    unit="${line%%#*}"
    unit="${unit#"${unit%%[![:space:]]*}"}"
    unit="${unit%"${unit##*[![:space:]]}"}"
    [[ -n "$unit" ]] || continue
    if [[ ! "$unit" =~ ^[A-Za-z0-9@._:-]+$ ]]; then
      log "ignoring invalid unit name in $PAUSED_UNITS_FILE: $unit"
      continue
    fi
    [[ -z "${seen[$unit]:-}" ]] || continue
    seen[$unit]=1
    if (( header == 0 )); then
      meta systemd_unit_paused gauge "1 for a unit listed in the paused-units file (stopped on purpose)"
      header=1
    fi
    emit "systemd_unit_paused{unit=\"$unit\"} 1"
  done < "$PAUSED_UNITS_FILE"
}

# --- docker: one snapshot, two views -----------------------------------------------------
# One `docker ps -aq` and one `docker inspect` (read-only, under `timeout`, id list and output
# capped) feed both host_container_health and host_container_expected. Each line of the
# snapshot: <name> <running> <health> <restart-policy> <compose-project> <coolify-managed>.
# The snapshot runs as a concurrent stage; the two parsers below run afterwards in this shell.
collect_docker_snapshot() {
  local ids line raw rc
  local -a id_list=()
  if [[ -z "$DOCKER" || "$DOCKER" == "none" ]]; then
    log "container health disabled (HOST_HEALTH_DOCKER empty); skipping host_container_health"
    return 1
  fi
  if ! is_uint "$MAX_CONTAINERS" || (( MAX_CONTAINERS == 0 )); then
    log "invalid HOST_HEALTH_MAX_CONTAINERS=$MAX_CONTAINERS; using 200"
    MAX_CONTAINERS=200
  fi
  if ! ids="$(bounded "$DOCKER" ps -aq --no-trunc 2>/dev/null | head -c 65536)"; then
    log "docker ps failed (daemon down or no access to the socket); skipping host_container_health and host_container_expected"
    return 1
  fi
  while IFS= read -r line; do
    [[ "$line" =~ ^[0-9a-f]{12,64}$ ]] || continue
    id_list+=("$line")
    (( ${#id_list[@]} < MAX_CONTAINERS )) || break
  done <<< "$ids"
  if (( ${#id_list[@]} >= MAX_CONTAINERS )); then
    log "more than $MAX_CONTAINERS containers; reporting the first $MAX_CONTAINERS"
  fi
  : > "$WORK_DIR/docker.snap"
  (( ${#id_list[@]} > 0 )) || return 0
  # inspect exits 1 when a container vanished since ps but still prints the others, so only a
  # timeout / exhausted budget (124, 137) means the list is incomplete.
  raw="$(bounded "$DOCKER" inspect \
           --format '{{.Name}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{or .HostConfig.RestartPolicy.Name "no"}} {{or (index .Config.Labels "com.docker.compose.project") "-"}} {{or (index .Config.Labels "coolify.managed") "-"}}' \
           -- "${id_list[@]}" 2>/dev/null | head -n "$MAX_CONTAINERS" | head -c 65536; exit "${PIPESTATUS[0]}")"
  rc=$?
  if (( rc == 124 || rc == 137 )); then
    log "docker inspect timed out or ran out of budget; skipping host_container_health and host_container_expected"
    return 1
  fi
  printf '%s\n' "$raw" > "$WORK_DIR/docker.snap"
  return 0
}

# One series per running container: host_container_health{name,status} 1, where status is
# healthy | unhealthy | starting | none (no healthcheck).
collect_containers() {
  local name running status rest count=0 header=0 total=0
  [[ "${DOCKER_SNAPSHOT_RC:-1}" == 0 ]] || return 1
  while IFS=' ' read -r name running status rest; do
    name="${name#/}"
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || continue
    case "$status" in
      healthy|unhealthy|starting|none) ;;
      *) continue ;;
    esac
    total=$(( total + 1 ))
    [[ "$running" == true ]] || continue
    if (( header == 0 )); then
      meta host_container_health gauge "1 per running container; status is the Docker healthcheck state (none = no healthcheck)"
      header=1
    fi
    emit "host_container_health{name=\"$name\",status=\"$status\"} 1"
    count=$(( count + 1 ))
  done < "$WORK_DIR/docker.snap"
  if (( total == 0 )) && [[ -s "$WORK_DIR/docker.snap" ]]; then
    log "docker inspect returned no usable lines; skipping host_container_health"
    return 1
  fi
  return 0
}

# --- containers that must be running ------------------------------------------------------
# host_container_expected{name} 1 for every container (running or stopped) that has a restart
# policy other than "no", or a compose / Coolify label. ContainerDown only alerts for these;
# throwaway `docker run --rm` containers (random adjective_surname names, no policy, no labels)
# are never expected. A random-looking name is also skipped when only the restart policy marks
# it, because compose/Coolify labels are the signal that someone deployed it.
collect_expected_containers() {
  local name running health policy compose coolify header=0
  [[ "${DOCKER_SNAPSHOT_RC:-1}" == 0 ]] || return 1
  while IFS=' ' read -r name running health policy compose coolify; do
    name="${name#/}"
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || continue
    if [[ "$compose" != "-" && -n "$compose" || "$coolify" != "-" && -n "$coolify" ]]; then
      :
    elif [[ "$policy" != "no" && -n "$policy" && ! "$name" =~ ^[a-z]+_[a-z]+$ ]]; then
      :
    else
      continue
    fi
    if (( header == 0 )); then
      meta host_container_expected gauge "1 per container (running or stopped) with a restart policy or compose/Coolify labels"
      header=1
    fi
    emit "host_container_expected{name=\"$name\"} 1"
  done < "$WORK_DIR/docker.snap"
  return 0
}

# --- listener drift (ss) -------------------------------------------------------------------
# host_public_listener{port,proto,addr_scope,process} 1 for each listening TCP socket that is
# not loopback, Tailscale, private (RFC1918/ULA) or link-local. addr_scope is "all" for
# wildcard binds (0.0.0.0, ::, *) and "public" for a specific routable address. Run without
# root: `ss -p` only names processes the user may read (others report process="unknown").
# Bounded by timeout, line and byte caps; identical label sets are emitted once (0.0.0.0 and
# [::] on the same port would otherwise be a duplicate series, which the Pushgateway rejects).
listener_scope() {
  # listener_scope <host>: sets SCOPE to all|public, or "" for addresses that are not exposed
  # (a variable, not output: a $(...) per socket forked once per listener).
  local h="${1#[}"
  SCOPE=""
  h="${h%]}"
  h="${h%%\%*}"
  case "$h" in
    ""|"*"|"0.0.0.0"|"::") SCOPE=all ;;
    127.*|::1|::ffff:127.*) ;;
    10.*|192.168.*|169.254.*) ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ;;
    [fF][eE]80:*|[fF][cCdD][0-9a-fA-F][0-9a-fA-F]:*) ;;
    *) SCOPE=public ;;
  esac
}

collect_listeners() {
  local out state rq sq local_addr peer rest host port scope proc count=0 header=0 key
  local -A seen=()
  if [[ -z "$SS" || "$SS" == "none" ]]; then
    log "listener metrics disabled (HOST_HEALTH_SS empty); skipping host_public_listener"
    return 1
  fi
  if ! is_uint "$MAX_LISTENERS" || (( MAX_LISTENERS == 0 )); then
    log "invalid HOST_HEALTH_MAX_LISTENERS=$MAX_LISTENERS; using 200"
    MAX_LISTENERS=200
  fi
  if ! out="$(bounded "$SS" -ltnHp 2>/dev/null | head -n 1000 | head -c 262144)"; then
    log "ss failed; skipping host_public_listener"
    return 1
  fi
  if [[ -z "$out" ]]; then
    log "ss returned no listeners; skipping host_public_listener"
    return 1
  fi
  while read -r state rq sq local_addr peer rest; do
    [[ "$state" == "LISTEN" && -n "$local_addr" ]] || continue
    port="${local_addr##*:}"
    host="${local_addr%:*}"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || continue
    listener_scope "$host"
    scope="$SCOPE"
    [[ -n "$scope" ]] || continue
    proc="unknown"
    if [[ "$rest" =~ \(\"([A-Za-z0-9_.-]{1,32})\" ]]; then
      proc="${BASH_REMATCH[1]}"
    fi
    key="$port/$scope/$proc"
    [[ -z "${seen[$key]:-}" ]] || continue
    seen[$key]=1
    if (( count >= MAX_LISTENERS )); then
      log "more than $MAX_LISTENERS public listeners; reporting the first $MAX_LISTENERS"
      break
    fi
    if (( header == 0 )); then
      meta host_public_listener gauge "1 per listening TCP socket on a non-loopback, non-Tailscale, non-private address"
      header=1
    fi
    emit "host_public_listener{port=\"$((10#$port))\",proto=\"tcp\",addr_scope=\"$scope\",process=\"$proc\"} 1"
    count=$(( count + 1 ))
  done <<< "$out"
  return 0
}

# Stages that wait on external programs start first and run concurrently; the cheap local reads
# (cgroup, /proc, the paused-units file) are done in this shell while they run.
spawn_stage docker_snapshot collect_docker_snapshot
spawn_stage listeners collect_listeners
spawn_stage rootfs collect_rootfs
spawn_stage units collect_units
spawn_stage auto_sync collect_auto_sync

step cgroup collect_cgroup
cgroup_ok=$?
meta host_health_orca_server_cgroup_readable gauge "1 if orca-server.service cgroup files were readable"
emit "host_health_orca_server_cgroup_readable $(( cgroup_ok == 0 ? 1 : 0 ))"
step memory collect_memory
step load collect_load
step vmstat collect_vmstat
step boot collect_boot
step paused_units collect_paused_units

wait_stages
adopt_stage rootfs
adopt_stage units
adopt_stage auto_sync
# A stage that ran out of budget is "slow", not "unreadable": its readable gauge is left out of
# this push (host_health_step_timed_out{step} 1 says why), so HostHealthDockerUnreadable only
# fires when Docker really cannot be read. A slow stage that keeps timing out raises
# HostHealthStageTimingOut instead.
adopt_stage docker_snapshot
DOCKER_SNAPSHOT_RC=$?
docker_timed_out="$ADOPT_TIMED_OUT"
step containers collect_containers
docker_ok=$?
step expected_containers collect_expected_containers
(( $? == 0 )) || docker_ok=1
if (( DOCKER_SNAPSHOT_RC != 0 && docker_timed_out == 1 )); then
  log "docker snapshot timed out; host_health_docker_readable is left out of this push"
else
  meta host_health_docker_readable gauge "1 if container health was read from the Docker API (left out when the docker_snapshot stage timed out)"
  emit "host_health_docker_readable $(( docker_ok == 0 ? 1 : 0 ))"
fi
adopt_stage listeners
listeners_ok=$?
listeners_timed_out="$ADOPT_TIMED_OUT"
if (( listeners_ok != 0 && listeners_timed_out == 1 )); then
  log "listener stage timed out; host_health_listeners_readable is left out of this push"
else
  meta host_health_listeners_readable gauge "1 if listening sockets were read with ss (left out when the listeners stage timed out)"
  emit "host_health_listeners_readable $(( listeners_ok == 0 ? 1 : 0 ))"
fi
# Exposure detection gap: 1 whenever this push has no listener data, whatever the reason
# (ss unreadable or the stage timed out). HostHealthListenerDataMissing alerts on it.
meta host_health_listener_data_missing gauge "1 if this push has no host_public_listener data (ss failed or the listeners stage timed out)"
emit "host_health_listener_data_missing $(( listeners_ok == 0 ? 0 : 1 ))"

# How this run went. PUT replaces the group, so after a stall these describe the first run that
# finished: a duration near the budget names a slow run, and host_health_step_duration_seconds
# names the step. A start time far after the previous push with a normal duration means the run
# was not started (timer / systemd) rather than slow.
now_us
if (( NOW_US > DEADLINE_US )); then
  log "run budget (${BUDGET}s) used up; later calls were skipped or cut short (see host_health_step_duration_seconds)"
fi
meta host_health_last_start_timestamp_seconds gauge "Unix time this collector run started"
emit "host_health_last_start_timestamp_seconds $(fmt_us "$START_US")"
meta host_health_run_duration_seconds gauge "Seconds this run spent collecting (before the push)"
emit "host_health_run_duration_seconds $(fmt_us $(( NOW_US - START_US )))"
meta host_health_step_duration_seconds gauge "Seconds one collection step took"
OUT+="$STEP_METRICS"
meta host_health_step_timed_out gauge "1 if a concurrent stage hit its budget and its series may be missing"
OUT+="$TIMEOUT_METRICS"

if [[ "$MODE" == "print" ]]; then
  printf '%s' "$OUT"
  exit 0
fi

if [[ ! "$PUSHGATEWAY_URL" =~ ^https?://[^/]+ ]]; then
  log "invalid HOST_HEALTH_PUSHGATEWAY_URL; not pushing"
  exit 0
fi

# PUT replaces the whole group, so metrics that disappear (e.g. cgroup gone) do not linger.
endpoint="${PUSHGATEWAY_URL%/}/metrics/job/${JOB}"
if ! printf '%s' "$OUT" | "$CURL" -fsS --connect-timeout 2 -m 5 -X PUT \
    -H 'Content-Type: text/plain; version=0.0.4; charset=utf-8' \
    --data-binary @- "$endpoint" >/dev/null; then
  log "push to $endpoint failed; HostHealthPushStale will fire if this persists"
fi
exit 0
