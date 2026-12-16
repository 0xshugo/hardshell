#!/usr/bin/env bash
# Root setup for the event core and the HardShell job timers (docs/ops/event-core.md).
# Install the executor venv (operations/install-hardshell-executor.sh --wheel) and the ops
# queue (operations/install-hardshell-opsd.sh) first: the event core runs from that venv and
# writes its requests to the queue.
#
# Review, then run from a reviewed checkout (Shugo or hardshell-ops only):
#   sudo operations/install-hardshell-events.sh --dry-run
#   sudo operations/install-hardshell-events.sh                  # inert install
#   sudo operations/install-hardshell-events.sh --verify         # inert receipt
#
# Turning it ON is a separate, explicit step (nothing else enables it):
#   sudo operations/install-hardshell-events.sh --enable --data-dir DIR --dry-run
#   sudo operations/install-hardshell-events.sh --enable --data-dir DIR
#   sudo operations/install-hardshell-events.sh --enable --verify
#
# Rollback (back to hardshell-autoremediate.timer and the Orca automations):
#   sudo operations/install-hardshell-events.sh --disable [--dry-run]
#
# What the inert install does (idempotent):
#   1. /etc/hardshell-events (root:root 0700) and the three notice credentials notify-url,
#      notify-key, notify-deny-terms, created EMPTY (root:root 0600) if absent and never
#      written after that: the owner fills them by hand (sudoedit). systemd hands them to the
#      services with LoadCredential= (readable by the service user only while it runs).
#   2. unit files: hardshell-events.service/.timer, hardshell-job@.service and one
#      hardshell-job-<task>.timer per job, then daemon-reload. Nothing is enabled or
#      started. hardshell-job@.service stays inert without /etc/hardshell-events/jobs.env.
# With --enable only (after the inert checks pass):
#   3. jobs.env (HARDSHELL_JOBS_DATA=DIR, root:root 0640) and the drop-in
#      hardshell-job@.service.d/10-paths.conf (ReadWritePaths=DIR), daemon-reload.
#   4. record whether hardshell-autoremediate.timer was enabled (legacy-autoremediate.state,
#      written once), disable --now it (the event core replaces it; the opsd cooldown would
#      refuse a double run anyway), then enable --now hardshell-events.timer and every job timer.
# With --disable only:
#   disable --now the event core and job timers, stop a run in progress (hardshell-events.service,
#   hardshell-job@*.service), enable --now hardshell-autoremediate.timer
#   again only if it was enabled before --enable (legacy-autoremediate.state), delete the heartbeat groups from the Pushgateway (so
#   HardshellScheduleStale does not keep firing on old series) and remove jobs.env. Unit
#   files, state (/var/lib/hardshell-events, /var/lib/hardshell-jobs) and the credentials stay.
#
# --verify is read-only: units equal to this checkout, /etc/hardshell-events root-owned and
# not group/other-writable, the notice credentials root:root 0600, nothing in it readable
# by others, the venv has the events and jobs commands, and the state: inert (no timer
# enabled or active, no jobs.env) or, with --enable, live (timers enabled and active,
# jobs.env and the drop-in present, hardshell-autoremediate.timer off). Exit 6 on failure.
#
# The Stop Switch (/etc/aoifuture/hardshell-ops.STOP) is never touched here; every run of
# the event core and of every job checks it first. An override may only add a stop file
# (HARDSHELL_OPS_STOP_FILE), never remove the default one.
#
# What it never does: write a webhook URL or signing key, write an ops request, run a job,
# touch the production tree, Alertmanager, sshd, the firewall, sudoers or packages.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYSTEMD_SRC="$SCRIPT_DIR/systemd"
JOBS=(score-report feedback-queue feedback-filer evidence-pack upstream-metrics release-prep review-weekly)

UNIT_DIR=/etc/systemd/system
ETC_DIR=/etc/hardshell-events
JOBS_ENV=$ETC_DIR/jobs.env
CREDENTIALS=(notify-url notify-key notify-deny-terms)
LEGACY_STATE=$ETC_DIR/legacy-autoremediate.state
VENV=/opt/hardshell-executor/venv
REQUESTS_DIR=/var/spool/hardshell-ops/requests
RUN_USER=orca-control
EVENTS_TIMER=hardshell-events.timer
LEGACY_TIMER=hardshell-autoremediate.timer
PUSHGATEWAY=http://127.0.0.1:9091
STOP_FILE=/etc/aoifuture/hardshell-ops.STOP
DATA_DIR=""

# Test seam, honoured only with --dry-run, so it can never redirect a real write.
if [[ " $* " == *" --dry-run "* ]]; then
  UNIT_DIR="${EVENTS_INSTALL_UNIT_DIR:-$UNIT_DIR}"
  ETC_DIR="${EVENTS_INSTALL_ETC_DIR:-$ETC_DIR}"
  VENV="${EVENTS_INSTALL_VENV:-$VENV}"
  JOBS_ENV=$ETC_DIR/jobs.env
  LEGACY_STATE=$ETC_DIR/legacy-autoremediate.state
fi
DROPIN_DIR=$UNIT_DIR/hardshell-job@.service.d
DROPIN=$DROPIN_DIR/10-paths.conf

DRY_RUN=0
VERIFY=0
ENABLE=0
DISABLE=0

usage() {
  cat <<EOF
Usage: sudo $0 [--dry-run]
       sudo $0 --enable --data-dir DIR [--dry-run]
       sudo $0 --verify [--enable]
       sudo $0 --disable [--dry-run]

  --dry-run         print every step without changing anything (root not required)
  --verify          read-only checks (inert state; with --enable the live state), exit 6 on failure
  --enable          write jobs.env and the drop-in, stop $LEGACY_TIMER, enable the timers
  --data-dir DIR    the Orca bot's data directory the jobs read and write (with --enable)
  --disable         rollback: stop the timers, start $LEGACY_TIMER again
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --verify) VERIFY=1 ;;
    --enable) ENABLE=1 ;;
    --disable) DISABLE=1 ;;
    --data-dir) DATA_DIR="${2:?--data-dir needs a directory}"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

if [[ "$ENABLE" -eq 1 && "$DISABLE" -eq 1 ]]; then
  echo "--enable and --disable are exclusive" >&2
  exit 64
fi
if [[ "$VERIFY" -eq 1 && "$DISABLE" -eq 1 ]]; then
  echo "--verify checks the inert (default) or live (--enable) state; not --disable" >&2
  exit 64
fi
if [[ "$ENABLE" -eq 1 && "$VERIFY" -eq 0 ]]; then
  # A plain absolute path the unit drop-in and the env file can carry unquoted.
  if [[ -z "$DATA_DIR" ]]; then
    echo "--enable needs --data-dir DIR (the bot's data directory)" >&2
    exit 64
  fi
  if [[ ! "$DATA_DIR" =~ ^/[A-Za-z0-9._/-]+$ || "$DATA_DIR" == *"/../"* || "$DATA_DIR" == */.. || "$DATA_DIR" == *"//"* ]]; then
    echo "--data-dir must be a plain absolute path: $DATA_DIR" >&2
    exit 64
  fi
  case "$DATA_DIR" in
    / | /etc | /etc/* | /usr | /usr/* | /home/shugo | /home/shugo/* | /root | /root/*)
      echo "--data-dir must be the bot's data directory, not $DATA_DIR" >&2
      exit 64
      ;;
  esac
elif [[ -n "$DATA_DIR" && "$VERIFY" -eq 0 ]]; then
  echo "--data-dir is only used with --enable" >&2
  exit 64
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "must run as root (or pass --dry-run)" >&2
  exit 1
fi

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

step() {
  printf '==> %s\n' "$*"
}

# Writes stdin to PATH with the given mode (root:root), atomically.
write_file() {
  local path="$1" mode="$2" tmp
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] write %s (mode %s):\n' "$path" "$mode"
    sed 's/^/    /'
    return 0
  fi
  tmp="$(mktemp "$path.XXXXXX")"
  cat >"$tmp"
  chown root:root "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
}

unit_sources() {
  printf '%s\n' hardshell-events.service hardshell-events.timer hardshell-job@.service
  local job
  for job in "${JOBS[@]}"; do
    printf 'hardshell-job-%s.timer\n' "$job"
  done
}

timers() {
  printf '%s\n' "$EVENTS_TIMER"
  local job
  for job in "${JOBS[@]}"; do
    printf 'hardshell-job-%s.timer\n' "$job"
  done
}

# Capture the help text first, then match it. `... --help | grep -q` under pipefail is wrong:
# grep -q exits at the first match, the writer gets SIGPIPE (141) on a long help text and the
# whole check reads as "command missing" although it is there.
venv_has_commands() {
  local out
  out=$("$VENV/bin/hardshell" events --help 2>/dev/null) || return 1
  [[ "$out" == *tick* ]] || return 1
  out=$("$VENV/bin/hardshell" jobs --help 2>/dev/null) || return 1
  [[ "$out" == *run* ]]
}

stop_note() {
  if [[ -e "$STOP_FILE" ]]; then
    echo "note: Stop Switch $STOP_FILE is ON: every run exits 4 without acting until it is removed"
  fi
}

preflight() {
  local name missing=0
  for name in $(unit_sources); do
    [[ -f "$SYSTEMD_SRC/$name" ]] || { echo "missing in checkout: $SYSTEMD_SRC/$name" >&2; missing=1; }
  done
  [[ "$missing" -eq 0 ]] || exit 1
  if ! id "$RUN_USER" >/dev/null 2>&1; then
    [[ "$DRY_RUN" -eq 1 ]] || { echo "user $RUN_USER does not exist" >&2; exit 1; }
    echo "warn: user $RUN_USER does not exist (dry run continues)"
  fi
  if ! venv_has_commands; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "warn: $VENV has no 'hardshell events' / 'hardshell jobs' (install-hardshell-executor.sh --wheel first)"
    else
      echo "$VENV has no 'hardshell events' / 'hardshell jobs': run install-hardshell-executor.sh --wheel first" >&2
      exit 1
    fi
  fi
  if [[ ! -d "$REQUESTS_DIR" ]]; then
    echo "warn: $REQUESTS_DIR is missing: the event core stays inert until install-hardshell-opsd.sh ran"
  fi
}

install_inert() {
  step "1. $ETC_DIR (root:root 0700) and empty notice credentials (never filled here)"
  run install -d -m 0700 -o root -g root "$ETC_DIR"
  local cred
  for cred in "${CREDENTIALS[@]}"; do
    if [[ -e "$ETC_DIR/$cred" ]]; then
      echo "    $ETC_DIR/$cred exists: left as it is"
    else
      run install -m 0600 -o root -g root /dev/null "$ETC_DIR/$cred"
    fi
  done
  echo "    empty notify-url: notices stay queued in the state file until the owner fills it"

  step "2. unit files (installed, NOT enabled) + daemon-reload"
  local name
  for name in $(unit_sources); do
    run install -m 0644 -o root -g root "$SYSTEMD_SRC/$name" "$UNIT_DIR/$name"
  done
  run systemctl daemon-reload
}

enable_live() {
  step "3. jobs.env and drop-in $DROPIN (ReadWritePaths=$DATA_DIR)"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    [[ -d "$DATA_DIR" ]] || { echo "--data-dir does not exist: $DATA_DIR" >&2; exit 1; }
    [[ ! -L "$DATA_DIR" ]] || { echo "--data-dir must not be a symlink: $DATA_DIR" >&2; exit 1; }
    [[ "$(stat -c %U "$DATA_DIR")" == "$RUN_USER" ]] || {
      echo "--data-dir must be owned by $RUN_USER: $DATA_DIR" >&2
      exit 1
    }
  fi
  printf 'HARDSHELL_JOBS_DATA=%s\n' "$DATA_DIR" | write_file "$JOBS_ENV" 0640
  run install -d -m 0755 -o root -g root "$DROPIN_DIR"
  printf '%s\n' "# Written by operations/install-hardshell-events.sh --enable." \
    "[Service]" "ReadWritePaths=$DATA_DIR" | write_file "$DROPIN" 0644
  run systemctl daemon-reload

  step "4. stop $LEGACY_TIMER (replaced by the event core), enable the timers"
  if [[ -f "$UNIT_DIR/$LEGACY_TIMER" ]]; then
    # Written once: a second --enable must not record "disabled" over the real prior state.
    if [[ -e "$LEGACY_STATE" ]]; then
      echo "    prior state of $LEGACY_TIMER already recorded: $(cat "$LEGACY_STATE")"
    else
      printf '%s\n' "$(legacy_prior_state)" | write_file "$LEGACY_STATE" 0600
    fi
    run systemctl disable --now "$LEGACY_TIMER"
  else
    echo "    $LEGACY_TIMER not installed: nothing to stop"
  fi
  local timer
  for timer in $(timers); do
    run systemctl enable --now "$timer"
  done
  stop_note
}

disable_live() {
  step "rollback: stop the event core and job timers"
  local timer job
  for timer in $(timers); do
    run systemctl disable --now "$timer"
  done
  # Stopping a timer leaves a run in progress: stop the services too, so nothing files an
  # issue or opens a PR after the rollback, or pushes a heartbeat after it was deleted.
  step "stop a run in progress (event core, job instances)"
  run systemctl stop hardshell-events.service 'hardshell-job@*.service'
  if [[ -f "$UNIT_DIR/$LEGACY_TIMER" && "$(cat "$LEGACY_STATE" 2>/dev/null)" == enabled ]]; then
    step "start $LEGACY_TIMER again (it was enabled before --enable)"
    run systemctl enable --now "$LEGACY_TIMER"
  else
    echo "    $LEGACY_TIMER was not enabled before --enable (or not recorded): left off"
  fi
  run rm -f "$LEGACY_STATE"
  step "remove jobs.env (job units become inert again; state and the credentials stay)"
  run rm -f "$JOBS_ENV"
  step "delete the heartbeat groups from the Pushgateway (best effort)"
  for job in event-core "${JOBS[@]}"; do
    run curl -fsS -o /dev/null -X DELETE "$PUSHGATEWAY/metrics/job/hardshell_jobs/task/$job" ||
      echo "    warn: could not delete the group for $job"
  done
}

FAILED=0
check() {
  local name="$1"
  shift
  if "$@"; then
    printf '  ok    %s\n' "$name"
  else
    printf '  FAIL  %s\n' "$name"
    FAILED=1
  fi
}

same_as_checkout() {
  local name
  for name in $(unit_sources); do
    cmp -s "$SYSTEMD_SRC/$name" "$UNIT_DIR/$name" || { echo "    differs or missing: $name"; return 1; }
  done
}

etc_is_private() {
  [[ -d "$ETC_DIR" && ! -L "$ETC_DIR" ]] || return 1
  [[ "$(stat -c %u "$ETC_DIR")" == 0 ]] || return 1
  # No group/other write anywhere, no other-read on any file.
  [[ -z "$(find "$ETC_DIR" -perm /022 -print -quit)" ]] || return 1
  [[ -z "$(find "$ETC_DIR" -type f -perm /004 -print -quit)" ]] || return 1
  [[ -z "$(find "$ETC_DIR" ! -user root -print -quit)" ]]
}

credentials_ok() {
  local cred path bad=0
  for cred in "${CREDENTIALS[@]}"; do
    path="$ETC_DIR/$cred"
    # LoadCredential= fails the unit when a source is missing: all three must exist.
    if [[ ! -f "$path" || -L "$path" || "$(stat -c '%U:%G %a' "$path")" != "root:root 600" ]]; then
      echo "    missing or not root:root 0600: $path"
      bad=1
    fi
  done
  [[ "$bad" -eq 0 ]]
}

legacy_prior_state() { # enabled | disabled
  if [[ "$DRY_RUN" -eq 1 && -n "${EVENTS_INSTALL_LEGACY_STATE:-}" ]]; then
    echo "$EVENTS_INSTALL_LEGACY_STATE" # test seam, dry-run only
  elif systemctl is-enabled --quiet "$LEGACY_TIMER" 2>/dev/null; then
    echo enabled
  else
    echo disabled
  fi
}

timer_state() { # prints "enabled active" style words, never fails
  printf '%s %s' "$(systemctl is-enabled "$1" 2>/dev/null || true)" "$(systemctl is-active "$1" 2>/dev/null || true)"
}

all_timers_inert() {
  local timer state bad=0
  for timer in $(timers); do
    state="$(timer_state "$timer")"
    if [[ "$state" == enabled* || "$state" == *" active" ]]; then
      echo "    live: $timer ($state)"
      bad=1
    fi
  done
  [[ "$bad" -eq 0 ]]
}

all_timers_live() {
  local timer state bad=0
  for timer in $(timers); do
    state="$(timer_state "$timer")"
    if [[ "$state" != "enabled active" ]]; then
      echo "    not live: $timer ($state)"
      bad=1
    fi
  done
  [[ "$bad" -eq 0 ]]
}

jobs_env_ok() {
  [[ -f "$JOBS_ENV" && ! -L "$JOBS_ENV" ]] || return 1
  local dir
  dir="$(sed -n 's/^HARDSHELL_JOBS_DATA=//p' "$JOBS_ENV")"
  [[ -n "$dir" && -d "$dir" ]] || return 1
  grep -qx "ReadWritePaths=$dir" "$DROPIN"
}

legacy_off() {
  [[ "$(timer_state "$LEGACY_TIMER")" != enabled* && "$(timer_state "$LEGACY_TIMER")" != *" active" ]]
}

verify() {
  step "verify ($([[ "$ENABLE" -eq 1 ]] && echo live || echo inert))"
  check "unit files equal to this checkout" same_as_checkout
  check "$ETC_DIR root-owned, nothing group/other-writable or other-readable" etc_is_private
  check "notice credentials present, root:root 0600" credentials_ok
  check "venv has the events and jobs commands" venv_has_commands
  if [[ "$ENABLE" -eq 1 ]]; then
    check "event core and job timers enabled and active" all_timers_live
    check "jobs.env names an existing data dir that the drop-in makes writable" jobs_env_ok
    check "$LEGACY_TIMER is off" legacy_off
  else
    check "no event core or job timer enabled or active" all_timers_inert
    check "no jobs.env (job units inert)" test ! -e "$JOBS_ENV"
  fi
  stop_note
  if [[ "$FAILED" -ne 0 ]]; then
    echo "verify: FAILED" >&2
    exit 6
  fi
  echo "verify: ok"
}

if [[ "$VERIFY" -eq 1 ]]; then
  verify
  exit 0
fi

preflight
if [[ "$DISABLE" -eq 1 ]]; then
  disable_live
  exit 0
fi
install_inert
if [[ "$ENABLE" -eq 1 ]]; then
  if [[ "$DRY_RUN" -eq 0 ]]; then
    # Refuse to enable an install whose files do not check out.
    FAILED=0
    check "unit files equal to this checkout" same_as_checkout
    check "$ETC_DIR root-owned, nothing group/other-writable or other-readable" etc_is_private
    check "notice credentials present, root:root 0600" credentials_ok
    if [[ "$FAILED" -ne 0 ]]; then
      echo "refusing to enable: fix the checks above first" >&2
      exit 6
    fi
  fi
  enable_live
fi
echo "done$([[ "$DRY_RUN" -eq 1 ]] && echo ' (dry run: nothing changed)')"
