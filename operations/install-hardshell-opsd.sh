#!/usr/bin/env bash
# One-time root setup for the ops request queue (hardshell-opsd.service/.path/.timer).
# Install the executor first (operations/install-hardshell-executor.sh): it provides
# the root-owned venv the runner starts from.
#
# Review, then run from a reviewed checkout (Shugo or hardshell-ops only):
#   sudo operations/install-hardshell-opsd.sh --dry-run
#   sudo operations/install-hardshell-opsd.sh                    # inert install
#   sudo operations/install-hardshell-opsd.sh --verify           # inert receipt
#
# Turning the queue ON is a separate, explicit step (nothing else enables it):
#   sudo operations/install-hardshell-opsd.sh --enable-queue --dry-run
#   sudo operations/install-hardshell-opsd.sh --enable-queue
#   sudo operations/install-hardshell-opsd.sh --enable-queue --verify
#
# A sandboxed requester (a service with ProtectSystem=strict, e.g. the Orca bot) can only
# write where its unit allows. Give its unit name to install a drop-in that makes only the
# requests/ dir writable for it (never the spool root or results/); restart that unit after
# (this script never restarts it; the owner has to approve the restart):
#   sudo operations/install-hardshell-opsd.sh --requester-unit orca-server.service
#
# What it does (idempotent):
#   0b. stops hardshell-opsd.path, .timer and hardshell-autoremediate.timer (those present)
#      before anything is rewritten, then waits for a run of hardshell-opsd.service to
#      finish (it is never stopped; after 960 s the install aborts, nothing rewritten).
#      A queued request must not run new helpers under the old unit.
#      Before that, in preflight: a legacy host drop-in hardshell-opsd.service.d/
#      60-home-mode.conf that is not exactly the known one stops the install.
#   1. sysusers: write-only requester group hardshell-ops-req (created EMPTY)
#   2. tmpfiles: /etc/hardshell-opsd (root), spool (requests 1730 root:req,
#      results 2750 root:req, work/done/rejected/quarantine 0700 root), state dir
#      0700, log dir 0750
#   3. example config -> /etc/hardshell-opsd/opsd.json ONLY if absent
#   4. audit log with the append-only inode flag (chattr +a)
#   5. unit files (.service + .path + .timer) + systemctl daemon-reload. Removes the legacy
#      drop-in 60-home-mode.conf first: with this unit (no BindPaths) its
#      TemporaryFileSystem=/home hides /home from the runner.
#   5b. root-owned helpers for the helper verbs (runner-prune, restart-container,
#      install-wheel) in /usr/local/libexec/hardshell/opsd-*, and the orca-control trigger units
#      hardshell-autoremediate.service/.timer (installed, NOT enabled)
#   6. adds orca-control (and only orca-control) to hardshell-ops-req. Running
#      processes keep their old groups. Restart orca-server.service afterwards
#      (not done here). Confirm the main process, not one group name and not
#      `id` / `sudo -u` (those start a new process and already see the account):
#        pid=$(systemctl show -p MainPID --value orca-server.service)
#        # /proc/$pid/status Groups plus Gid, against: id -G orca-control
#      --verify warns in running_groups when they differ and still exits 0.
#      The same restart and compare apply to any other group added to that
#      account (for example nexus-outcome). journalctl -u orca-server does not
#      show bot reconnects (the unit discards stdout). See
#      docs/ops/ops-request-queue.md for the reconnect check.
#      After the last daemon-reload, starts again the triggers from 0b that were active
#      or enabled. If the install fails in between they stay stopped (it says so); rerun.
#   6b. with --requester-unit UNIT only: drop-in /etc/systemd/system/UNIT.d/50-hardshell-ops-queue.conf
#      (ReadWritePaths=/var/spool/hardshell-ops/requests) + daemon-reload. Never restarts UNIT.
#   With --enable-queue only: systemctl enable --now hardshell-opsd.path .timer, after
#   the inert receipt passes (it refuses to enable an install that does not verify), and
#   enable --now hardshell-autoremediate.timer (the owner-approved SOC-A triggers).
#   Preflight and --verify also refuse a venv (or any parent) that is not root-owned or
#   is group/other-writable: the runner executes from it as root.
#
# --dry-run prints every step above without changing anything.
# --verify runs read-only checks and writes a JSON hardening receipt (default
# /var/lib/hardshell-opsd/hardening-receipt.json): systemd-analyze security <= 2.0 and
# "OK", oneshot unit, the verb table self-check, trigger units (inert, or live with
# --enable-queue), spool owners and modes, the requester group holding only allow-listed
# accounts (never root or shugo), both STOP paths configured and visible, the audit log
# append-only, the three programs a verb can reach root-controlled, apply-monitoring.sh and
# the runner directory not hidden by TemporaryFileSystem/ProtectHome, and the script-chain
# trust check run inside the unit's own sandbox (a transient systemd-run process with the
# unit's mount properties; it catches ProtectHome=tmpfs turning /home into a 1777 tmpfs).
#
# What it never does: write a request, run a verb, add a login user (shugo) to any
# group, touch sshd, the firewall, sudoers or packages, or enable anything without
# --enable-queue.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_UNIT="$SCRIPT_DIR/systemd/hardshell-opsd.service"
SRC_PATH="$SCRIPT_DIR/systemd/hardshell-opsd.path"
SRC_TIMER="$SCRIPT_DIR/systemd/hardshell-opsd.timer"
SRC_SYSUSERS="$SCRIPT_DIR/systemd/hardshell-opsd.sysusers"
SRC_TMPFILES="$SCRIPT_DIR/systemd/hardshell-opsd.tmpfiles"
SRC_CONFIG="$SCRIPT_DIR/systemd/hardshell-opsd.example.json"
SRC_HELPERS=("$SCRIPT_DIR/opsd/opsd-runner-prune.sh" "$SCRIPT_DIR/opsd/opsd-restart-container.sh"
  "$SCRIPT_DIR/opsd/opsd-install-wheel.sh")
SRC_TRIGGER_UNIT="$SCRIPT_DIR/systemd/hardshell-autoremediate.service"
SRC_TRIGGER_TIMER="$SCRIPT_DIR/systemd/hardshell-autoremediate.timer"
HELPER_DIR=/usr/local/libexec/hardshell
TRIGGER_TIMER_NAME=hardshell-autoremediate.timer
TRIGGER_UNIT=/etc/systemd/system/hardshell-autoremediate.service
TRIGGER_TIMER=/etc/systemd/system/$TRIGGER_TIMER_NAME

UNIT_NAME=hardshell-opsd.service
PATH_NAME=hardshell-opsd.path
TIMER_NAME=hardshell-opsd.timer
UNIT=/etc/systemd/system/$UNIT_NAME
PATH_UNIT=/etc/systemd/system/$PATH_NAME
TIMER_UNIT=/etc/systemd/system/$TIMER_NAME
# Everything that can start a run, or queue one on its own.
TRIGGER_NAMES=("$PATH_NAME" "$TIMER_NAME" "$TRIGGER_TIMER_NAME")
RESTORE_UNITS=()
RUNNER_WAIT_SECONDS=960 # longest verb timeout (900 s) and a 60 s margin
RUNNER_POLL_SECONDS=5
SYSUSERS=/etc/sysusers.d/hardshell-opsd.conf
TMPFILES=/etc/tmpfiles.d/hardshell-opsd.conf
ETC_DIR=/etc/hardshell-opsd
CONFIG=$ETC_DIR/opsd.json
SRC_DROPIN="$SCRIPT_DIR/systemd/50-hardshell-ops-queue.conf"
DROPIN_NAME=50-hardshell-ops-queue.conf
REQUESTS_DIR=/var/spool/hardshell-ops/requests
UNIT_DROPIN_DIR=/etc/systemd/system/$UNIT_NAME.d
REQUESTER_UNIT=""
DROPIN_DIR=""
DROPIN=""
VENV=/opt/hardshell-executor/venv
OPSD_LOG=/var/log/hardshell-opsd/opsd.jsonl
REQUESTER_USER=orca-control
REQUESTER_GROUP=hardshell-ops-req
RECEIPT=/var/lib/hardshell-opsd/hardening-receipt.json
# 2.3: the live unit scores 2.3 because IPAddressAllow is limited to 127.0.0.1 (owner decision 2026-12-14).
THRESHOLD=2.3

DRY_RUN=0
VERIFY=0
ENABLE_QUEUE=0

usage() {
  cat <<EOF
Usage: sudo $0 [--enable-queue] [--dry-run]
       sudo $0 --verify [--enable-queue] [--receipt PATH] [--threshold SCORE] [--dry-run]

  --dry-run            print every step without changing anything (root not required)
  --enable-queue       also enable and start $PATH_NAME and $TIMER_NAME (default: installed
                       but NOT enabled). With --verify: check the live state instead of
                       checking that the queue is inert
  --verify             read-only post-install checks; writes a JSON receipt, exit 6 on failure
  --receipt PATH       receipt path for --verify (default $RECEIPT)
  --threshold SCORE    max systemd-analyze security exposure for --verify (default $THRESHOLD)
  --requester-unit UNIT  unit of a sandboxed requester (e.g. orca-server.service): install a
                       drop-in that lets it write $REQUESTS_DIR only; restart UNIT afterwards
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --verify) VERIFY=1 ;;
    --enable-queue) ENABLE_QUEUE=1 ;;
    --receipt) RECEIPT="${2:?--receipt needs a path}"; shift ;;
    --threshold) THRESHOLD="${2:?--threshold needs a score}"; shift ;;
    --requester-unit) REQUESTER_UNIT="${2:?--requester-unit needs a unit name}"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

if [[ -n "$REQUESTER_UNIT" ]]; then
  if [[ ! "$REQUESTER_UNIT" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,62}\.service$ ]]; then
    echo "--requester-unit must be a plain unit name such as orca-server.service: $REQUESTER_UNIT" >&2
    exit 64
  fi
  DROPIN_DIR="/etc/systemd/system/$REQUESTER_UNIT.d"
  DROPIN="$DROPIN_DIR/$DROPIN_NAME"
fi

# Test seam, honoured only with --dry-run, so it can never redirect a real removal.
if [[ "$DRY_RUN" -eq 1 && -n "${OPSD_INSTALL_UNIT_DROPIN_DIR:-}" ]]; then
  UNIT_DROPIN_DIR="$OPSD_INSTALL_UNIT_DROPIN_DIR"
fi
LEGACY_DROPIN="$UNIT_DROPIN_DIR/60-home-mode.conf"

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

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "must run as root (or pass --dry-run)" >&2
  exit 1
fi

receipt_state_flag() {
  if [[ "$ENABLE_QUEUE" -eq 1 ]]; then echo --enabled; else echo --disabled; fi
}

# The runner executes from this venv as root: the venv, its parents and everything in it
# must be root-owned and not group/other-writable (symlinks themselves are skipped).
check_venv() {
  local bad dir
  [[ -d "$VENV" ]] || { echo "missing venv: $VENV" >&2; return 1; }
  dir="$VENV"
  while [[ "$dir" != "/" ]]; do
    if [[ -L "$dir" ]]; then
      echo "venv path contains a symlink: $dir" >&2
      return 1
    fi
    local info mode
    info="$(stat -c '%u %a' "$dir")"
    mode="${info#* }"
    if [[ "${info%% *}" != "0" ]] || (( 8#$mode & 8#022 )); then
      echo "venv path is not root-owned or is group/other-writable: $dir ($info)" >&2
      return 1
    fi
    dir="$(dirname "$dir")"
  done
  bad="$(find "$VENV" -xdev -not -type l \( -not -user root -o -perm /022 \) -print -quit)"
  if [[ -n "$bad" ]]; then
    echo "venv entry is not root-owned or is group/other-writable: $bad" >&2
    return 1
  fi
}

run_receipt() {
  run "$VENV/bin/hardshell" opsd hardening-receipt \
    --config "$CONFIG" --unit "$UNIT_NAME" --path-unit "$PATH_NAME" --timer-unit "$TIMER_NAME" \
    --threshold "$THRESHOLD" --receipt "$RECEIPT" "$1"
}

# True only for the known legacy drop-in: these three lines, plus comments and blanks.
is_known_legacy_dropin() {
  [[ -f "$1" && ! -L "$1" ]] || return 1
  local lines
  lines="$(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' -e '/^[#;]/d' "$1" |
    LC_ALL=C sort)" || return 1
  [[ "$lines" == $'ProtectHome=no\nTemporaryFileSystem=/home:mode=0755\n[Service]' ]]
}

# Read-only: can the requester unit write requests/? A warning, never a failure.
check_requester_rw() {
  if [[ -z "$REQUESTER_UNIT" ]]; then
    echo "warning: no --requester-unit given: a sandboxed requester cannot write $REQUESTS_DIR unless its unit allows it"
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] check: systemctl show -p ReadWritePaths --value %s must list %s\n' "$REQUESTER_UNIT" "$REQUESTS_DIR"
    return 0
  fi
  local rw
  rw="$(systemctl show -p ReadWritePaths --value "$REQUESTER_UNIT" 2>/dev/null || true)"
  if [[ " $rw " == *" $REQUESTS_DIR "* ]]; then
    echo "verify: $REQUESTER_UNIT ReadWritePaths includes $REQUESTS_DIR"
  else
    echo "warning: $REQUESTER_UNIT ReadWritePaths does not include $REQUESTS_DIR (run install with --requester-unit $REQUESTER_UNIT, then restart it)"
  fi
}

# Stop the triggers and remember which to start again. An enabled one is restored even
# if it is not active, so a rerun after a failed install brings the queue back.
# The state queries are read-only, so --dry-run runs them too.
stop_triggers() {
  local unit
  for unit in "${TRIGGER_NAMES[@]}"; do
    systemctl cat "$unit" >/dev/null 2>&1 || continue
    if systemctl is-active --quiet "$unit" 2>/dev/null \
      || systemctl is-enabled --quiet "$unit" 2>/dev/null; then
      RESTORE_UNITS+=("$unit")
    fi
    run systemctl stop "$unit"
  done
}

# A run already in progress is left to finish: stopping it would cut a verb in half.
wait_for_runner() {
  local state waited=0
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] wait: until %s is not running (at most %ss; it is not stopped)\n' \
      "$UNIT_NAME" "$RUNNER_WAIT_SECONDS"
    return 0
  fi
  while :; do
    state="$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)"
    case "$state" in
      active | activating | deactivating | reloading) ;;
      *) return 0 ;;
    esac
    if ((waited >= RUNNER_WAIT_SECONDS)); then
      echo "$UNIT_NAME is still $state after ${waited}s: nothing rewritten; rerun when it has finished" >&2
      return 1
    fi
    sleep "$RUNNER_POLL_SECONDS"
    waited=$((waited + RUNNER_POLL_SECONDS))
  done
}

start_triggers() {
  if ((${#RESTORE_UNITS[@]})); then
    run systemctl start "${RESTORE_UNITS[@]}"
  fi
  RESTORE_UNITS=()
}

warn_left_stopped() {
  local rc=$?
  if [[ "$rc" -ne 0 && "$DRY_RUN" -eq 0 ]] && ((${#RESTORE_UNITS[@]})); then
    echo "warning: install failed; left stopped: ${RESTORE_UNITS[*]}" >&2
    echo "  fix the cause and rerun, or: sudo systemctl start ${RESTORE_UNITS[*]}" >&2
  fi
}

# ----------------------------------------------------------------- --verify
if [[ "$VERIFY" -eq 1 ]]; then
  if [[ ! "$THRESHOLD" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "--threshold must be a number" >&2
    exit 64
  fi
  step "verify: read-only hardening checks for $UNIT_NAME (threshold $THRESHOLD, label OK)"
  step "verify: oneshot unit; verb table self-check (no forbidden words, closed enums)"
  if [[ "$ENABLE_QUEUE" -eq 1 ]]; then
    step "verify: $PATH_NAME and $TIMER_NAME enabled and active, watching /var/spool/hardshell-ops/requests"
  else
    step "verify: $PATH_NAME and $TIMER_NAME installed but NOT enabled and NOT active (inert)"
  fi
  step "verify: spool requests 1730 root:$REQUESTER_GROUP, results 2750, private dirs 0700, log 0750"
  step "verify: $REQUESTER_GROUP has only allow-listed accounts (never root or a login user)"
  step "verify: both STOP paths configured, root-controlled and visible to the unit"
  step "verify: $OPSD_LOG is append-only (chattr +a)"
  step "verify: $VENV and its parents are root-owned and not group/other-writable (checked first)"
  step "verify: wrapper, systemctl, apply-monitoring.sh are root-controlled, and so is every parent"
  step "verify: directory of apply-monitoring.sh up to / owned by root or shugo, not group/other-writable"
  step "verify: the unit's effective TemporaryFileSystem/ProtectHome (drop-ins included) do not hide apply-monitoring.sh or the runner directory without BindPaths"
  step "verify: the same script-chain trust check INSIDE the unit's sandbox (systemd-run with its ProtectHome/TemporaryFileSystem/Bind/ReadWrite properties); ProtectHome=tmpfs with paths under /home fails (/home is a 1777 tmpfs there)"
  step "verify: write receipt $RECEIPT"
  if [[ "$DRY_RUN" -eq 0 && ! -x "$VENV/bin/hardshell" ]]; then
    echo "missing $VENV/bin/hardshell; install the executor first" >&2
    exit 1
  fi
  if [[ "$DRY_RUN" -eq 0 ]]; then
    check_venv || exit 6
  fi
  step "verify: requester unit ${REQUESTER_UNIT:-(none given)} can write $REQUESTS_DIR (warning only)"
  check_requester_rw
  run_receipt "$(receipt_state_flag)"
  exit 0
fi

# ------------------------------------------------------------------ install
step "0. preflight: source files present; $VENV provided by the executor install, root-owned and not group/other-writable"
for f in "$SRC_UNIT" "$SRC_PATH" "$SRC_TIMER" "$SRC_SYSUSERS" "$SRC_TMPFILES" "$SRC_CONFIG" "$SRC_DROPIN" \
  "${SRC_HELPERS[@]}" "$SRC_TRIGGER_UNIT" "$SRC_TRIGGER_TIMER"; do
  [[ -f "$f" ]] || { echo "missing source file: $f" >&2; exit 1; }
done
if [[ -e "$LEGACY_DROPIN" || -L "$LEGACY_DROPIN" ]] && ! is_known_legacy_dropin "$LEGACY_DROPIN"; then
  cat >&2 <<EOF
refusing to install: $LEGACY_DROPIN is not the known legacy drop-in
(a regular file with only [Service], ProtectHome=no, TemporaryFileSystem=/home:mode=0755).
It overrides the unit and can hide /home from hardshell-opsd. Review it, then remove it
(keep other settings in a differently named drop-in) and rerun. Nothing was changed.
EOF
  exit 1
fi
if [[ "$DRY_RUN" -eq 0 ]]; then
  getent passwd "$REQUESTER_USER" >/dev/null || {
    echo "user $REQUESTER_USER missing: nothing to grant the queue to" >&2
    exit 1
  }
  if [[ -n "$REQUESTER_UNIT" ]]; then
    systemctl cat "$REQUESTER_UNIT" >/dev/null 2>&1 || {
      echo "requester unit $REQUESTER_UNIT is not known to systemd" >&2
      exit 1
    }
  fi
  [[ -x "$VENV/bin/hardshell" ]] || {
    echo "missing $VENV/bin/hardshell: run install-hardshell-executor.sh --wheel first" >&2
    exit 1
  }
  check_venv || {
    echo "refusing to install: the runner would execute from an untrusted venv" >&2
    exit 1
  }
  [[ -x /usr/local/sbin/hardshell-ops ]] || {
    echo "warning: /usr/local/sbin/hardshell-ops not found; wrapper verbs will fail until it is installed" >&2
  }
fi

# 0b. Nothing may start a run while units and helpers are being replaced.
step "0b. quiesce: stop ${TRIGGER_NAMES[*]} (those installed), let a running $UNIT_NAME finish"
trap warn_left_stopped EXIT
stop_triggers
if ! wait_for_runner; then
  start_triggers
  exit 1
fi

# 1. Identity: the requester group only (created empty).
step "1. identity: write-only requester group $REQUESTER_GROUP (created empty)"
run install -d -m 0755 -o root -g root "$(dirname "$SYSUSERS")"
run install -m 0644 -o root -g root "$SRC_SYSUSERS" "$SYSUSERS"
run systemd-sysusers "$SYSUSERS"

# 2. Directories: root-owned config, spool, state and log.
step "2. directories via tmpfiles"
run install -d -m 0755 -o root -g root "$(dirname "$TMPFILES")"
run install -m 0644 -o root -g root "$SRC_TMPFILES" "$TMPFILES"
run systemd-tmpfiles --create "$TMPFILES"

# 3. Config: never overwrite an operator-edited file.
if [[ -e "$CONFIG" ]]; then
  step "3. config: keeping existing $CONFIG"
else
  step "3. config: install example as $CONFIG"
  run install -m 0644 -o root -g root "$SRC_CONFIG" "$CONFIG"
fi

# 4. Audit log with the append-only flag, so the runner can add but not rewrite.
if [[ -e "$OPSD_LOG" ]]; then
  step "4. audit log: keeping existing $OPSD_LOG, ensuring append-only"
else
  step "4. audit log: create $OPSD_LOG append-only"
  run install -m 0640 -o root -g root /dev/null "$OPSD_LOG"
fi
run chattr +a "$OPSD_LOG"

# 5. Units, installed but not enabled or started.
step "5. units $UNIT + $PATH_UNIT + $TIMER_UNIT + daemon-reload (not enabled, not started)"
run install -m 0644 -o root -g root "$SRC_UNIT" "$UNIT"
run install -m 0644 -o root -g root "$SRC_PATH" "$PATH_UNIT"
run install -m 0644 -o root -g root "$SRC_TIMER" "$TIMER_UNIT"
if [[ -e "$LEGACY_DROPIN" ]]; then
  step "5. remove the legacy drop-in $LEGACY_DROPIN (it hides /home from this unit)"
  run rm -f -- "$LEGACY_DROPIN"
  run rmdir --ignore-fail-on-non-empty -- "$UNIT_DROPIN_DIR"
fi
run systemctl daemon-reload

# 5b. Helpers (root-owned, the runner refuses anything else) and the trigger units.
step "5b. helpers $HELPER_DIR/opsd-{runner-prune,restart-container,install-wheel} + $TRIGGER_UNIT + $TRIGGER_TIMER (not enabled)"
run install -d -m 0755 -o root -g root "$HELPER_DIR"
for helper in "${SRC_HELPERS[@]}"; do
  name="$(basename "$helper" .sh)"
  run install -m 0755 -o root -g root "$helper" "$HELPER_DIR/$name"
done
run install -m 0644 -o root -g root "$SRC_TRIGGER_UNIT" "$TRIGGER_UNIT"
run install -m 0644 -o root -g root "$SRC_TRIGGER_TIMER" "$TRIGGER_TIMER"
run systemctl daemon-reload

# 6. The requester. Only orca-control; never a login user.
step "6. requester: add $REQUESTER_USER to $REQUESTER_GROUP (restart its service to pick it up)"
run usermod -aG "$REQUESTER_GROUP" "$REQUESTER_USER"

# 6b. Optional: a sandboxed requester unit may write requests/ only (never the spool root or results/).
REQUESTER_NOTE=""
REQUESTER_ROLLBACK=""
if [[ -n "$REQUESTER_UNIT" ]]; then
  step "6b. requester unit: drop-in $DROPIN (ReadWritePaths=$REQUESTS_DIR), daemon-reload (unit NOT restarted)"
  run install -d -m 0755 -o root -g root "$DROPIN_DIR"
  run install -m 0644 -o root -g root "$SRC_DROPIN" "$DROPIN"
  run systemctl daemon-reload
  REQUESTER_NOTE="Requester unit: restart $REQUESTER_UNIT (not done here); its ReadWritePaths drop-in is inactive until it restarts."
  REQUESTER_ROLLBACK="  sudo rm -f $DROPIN && sudo rmdir --ignore-fail-on-non-empty $DROPIN_DIR && sudo systemctl daemon-reload
  sudo systemctl restart $REQUESTER_UNIT   # after the drop-in is removed"
fi

# 7. Enable, only on explicit request and only if the inert install verifies. Every unit
# file is in place and daemon-reload has returned, so triggers can be started again.
QUEUE_RESTORED=0
if [[ "$ENABLE_QUEUE" -eq 1 ]]; then
  if systemctl is-enabled --quiet "$PATH_NAME" 2>/dev/null \
    && systemctl is-enabled --quiet "$TIMER_NAME" 2>/dev/null; then
    step "7. queue: $PATH_NAME and $TIMER_NAME already enabled; start them again"
  else
    step "7. queue: inert receipt must pass before enabling"
    run_receipt --disabled
    step "7. queue: enable and start $PATH_NAME and $TIMER_NAME"
  fi
  run systemctl enable --now "$PATH_NAME" "$TIMER_NAME"
  step "7. triggers: enable and start $TRIGGER_TIMER_NAME"
  run systemctl enable --now "$TRIGGER_TIMER_NAME"
  RESTORE_UNITS=()
else
  step "7. queue: enable state unchanged (pass --enable-queue to turn the queue on)"
  if [[ " ${RESTORE_UNITS[*]} " == *" $PATH_NAME "* || " ${RESTORE_UNITS[*]} " == *" $TIMER_NAME "* ]]; then
    QUEUE_RESTORED=1
  fi
  if ((${#RESTORE_UNITS[@]})); then
    step "7. triggers: start again what was active or enabled: ${RESTORE_UNITS[*]}"
  fi
  start_triggers
fi

cat <<EOF

Done$([[ "$DRY_RUN" -eq 1 ]] && echo " (dry-run: nothing changed)").
$(if [[ "$ENABLE_QUEUE" -eq 1 ]]; then
  echo "The queue is ENABLED (--enable-queue): requests are now run."
elif [[ "$QUEUE_RESTORED" -eq 1 ]]; then
  echo "The queue was on before this install and its triggers were started again: requests are run."
else
  echo "The units are installed but NOT enabled or started: requests can be written into
the spool, but nothing reads them until the queue is enabled."
fi)

$REQUESTER_NOTE

Next:
  1. restart the Orca bot service so $REQUESTER_USER picks up every current group
     (not done here; needs the owner). Then compare /proc/<MainPID>/status
     Groups plus Gid with: id -G $REQUESTER_USER
     id and sudo -u are not that check. --verify prints a running_groups warning
     when they differ and does not fail for that warning.
     Also confirm the VPS bots reconnected (docs/ops/ops-request-queue.md).
     The unit journal only shows systemd start/stop.
  2. sudo $0 --verify$([[ "$ENABLE_QUEUE" -eq 1 ]] && echo " --enable-queue")   (writes $RECEIPT)$([[ "$ENABLE_QUEUE" -eq 0 ]] && printf '\n  3. to turn the queue on:  sudo %s --enable-queue --dry-run, then without --dry-run' "$0")

Stop Switch (either file halts the runner before the next request; docs/ops/ops-request-queue.md):
  sudo touch /etc/aoifuture/hardshell-ops.STOP
  sudo touch $ETC_DIR/STOP

Rollback:
  sudo systemctl disable --now $TRIGGER_TIMER_NAME   # stops new automatic requests only
  sudo systemctl disable --now $PATH_NAME $TIMER_NAME
  sudo systemctl stop $UNIT_NAME
  sudo systemctl reset-failed 'hardshell-opsd.*'
  sudo gpasswd -d $REQUESTER_USER $REQUESTER_GROUP
  sudo rm -f $UNIT $PATH_UNIT $TIMER_UNIT $TRIGGER_UNIT $TRIGGER_TIMER && sudo systemctl daemon-reload
  sudo rm -f $HELPER_DIR/opsd-runner-prune $HELPER_DIR/opsd-restart-container $HELPER_DIR/opsd-install-wheel
  sudo rm -f $SYSUSERS $TMPFILES
$REQUESTER_ROLLBACK
  # keep /var/spool/hardshell-ops (done/rejected/quarantine/results) and $OPSD_LOG as evidence
EOF
