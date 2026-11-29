#!/usr/bin/env bash
# One-time root setup for the HCAP broker (hardshell-broker.service/.path/.timer).
# Install the executor first (operations/install-hardshell-executor.sh): it creates
# the hardshell-broker user and the root-owned venv the broker runs from.
#
# Review, then run from a reviewed checkout (Shugo or hardshell-ops only):
#   sudo operations/install-hardshell-broker.sh --dry-run
#   sudo operations/install-hardshell-broker.sh
#   sudo operations/install-hardshell-broker.sh --verify
#
# What it does (idempotent):
#   1. sysusers: write-only drop group hardshell-broker-drop (shipped EMPTY)
#   2. tmpfiles: /etc/hardshell-broker (root), spool (inbox 1730 broker:drop,
#      work/deferred/done/rejected/quarantine 0700 broker), log dir 0750 broker
#   3. example config -> /etc/hardshell-broker/broker.json ONLY if absent (dry_run)
#   4. broker log file with the append-only inode flag (chattr +a)
#   5. unit files (.service + .path + .timer) + systemctl daemon-reload
#
# --dry-run prints every step above without changing anything.
# --verify runs read-only checks after install and writes a JSON hardening receipt
# (default /var/lib/hardshell-broker/hardening-receipt.json): systemd-analyze
# security score <= 2.0 and "OK", oneshot as hardshell-broker (member of
# hardshell-exec-clients), .path unit active on the inbox, spool owners and modes,
# drop group holds only allow-listed system accounts (never a login user such as
# shugo), mode dry_run, and both STOP paths configured and visible.
#
# What it never does: enable or start any unit, create a delivery account or add
# anyone to hardshell-broker-drop, write keys or plans, set mode "apply", or add a
# login user (e.g. shugo) to any group. Those are separate operator steps.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_UNIT="$SCRIPT_DIR/systemd/hardshell-broker.service"
SRC_PATH="$SCRIPT_DIR/systemd/hardshell-broker.path"
SRC_TIMER="$SCRIPT_DIR/systemd/hardshell-broker.timer"
SRC_SYSUSERS="$SCRIPT_DIR/systemd/hardshell-broker.sysusers"
SRC_TMPFILES="$SCRIPT_DIR/systemd/hardshell-broker.tmpfiles"
SRC_CONFIG="$SCRIPT_DIR/systemd/hardshell-broker.example.json"

UNIT_NAME=hardshell-broker.service
PATH_NAME=hardshell-broker.path
TIMER_NAME=hardshell-broker.timer
UNIT=/etc/systemd/system/$UNIT_NAME
PATH_UNIT=/etc/systemd/system/$PATH_NAME
TIMER_UNIT=/etc/systemd/system/$TIMER_NAME
SYSUSERS=/etc/sysusers.d/hardshell-broker.conf
TMPFILES=/etc/tmpfiles.d/hardshell-broker.conf
ETC_DIR=/etc/hardshell-broker
CONFIG=$ETC_DIR/broker.json
VENV=/opt/hardshell-executor/venv
BROKER_LOG=/var/log/hardshell-broker/broker.jsonl
BROKER_USER=hardshell-broker
RECEIPT=/var/lib/hardshell-broker/hardening-receipt.json
THRESHOLD=2.0

DRY_RUN=0
VERIFY=0

usage() {
  cat <<EOF
Usage: sudo $0 [--dry-run]
       sudo $0 --verify [--receipt PATH] [--threshold SCORE] [--dry-run]

  --dry-run            print every step without changing anything (root not required)
  --verify             read-only post-install checks; writes a JSON receipt, exit 6 on failure
  --receipt PATH       receipt path for --verify (default $RECEIPT)
  --threshold SCORE    max systemd-analyze security exposure for --verify (default $THRESHOLD)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --verify) VERIFY=1 ;;
    --receipt) RECEIPT="${2:?--receipt needs a path}"; shift ;;
    --threshold) THRESHOLD="${2:?--threshold needs a score}"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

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

# ----------------------------------------------------------------- --verify
if [[ "$VERIFY" -eq 1 ]]; then
  if [[ ! "$THRESHOLD" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "--threshold must be a number" >&2
    exit 64
  fi
  step "verify: read-only hardening checks for $UNIT_NAME (threshold $THRESHOLD, label OK)"
  step "verify: oneshot as $BROKER_USER, member of hardshell-exec-clients"
  step "verify: $PATH_NAME active, watching /var/spool/hardshell-broker/inbox"
  step "verify: spool inbox 1730 $BROKER_USER:hardshell-broker-drop, private dirs 0700, log 0750"
  step "verify: hardshell-broker-drop has only allow-listed system accounts (no login users)"
  step "verify: mode dry_run in $CONFIG; STOP paths configured and visible"
  step "verify: write receipt $RECEIPT"
  if [[ "$DRY_RUN" -eq 0 && ! -x "$VENV/bin/hardshell" ]]; then
    echo "missing $VENV/bin/hardshell; install the executor first" >&2
    exit 1
  fi
  run "$VENV/bin/hardshell" broker hardening-receipt \
    --config "$CONFIG" --unit "$UNIT_NAME" --path-unit "$PATH_NAME" --threshold "$THRESHOLD" --receipt "$RECEIPT"
  exit 0
fi

# ------------------------------------------------------------------ install
step "0. preflight: source files present; executor install provides $BROKER_USER and $VENV"
for f in "$SRC_UNIT" "$SRC_PATH" "$SRC_TIMER" "$SRC_SYSUSERS" "$SRC_TMPFILES" "$SRC_CONFIG"; do
  [[ -f "$f" ]] || { echo "missing source file: $f" >&2; exit 1; }
done
if [[ "$DRY_RUN" -eq 0 ]]; then
  getent passwd "$BROKER_USER" >/dev/null || {
    echo "user $BROKER_USER missing: run install-hardshell-executor.sh first" >&2
    exit 1
  }
  [[ -x "$VENV/bin/hardshell" ]] || {
    echo "missing $VENV/bin/hardshell: run install-hardshell-executor.sh --wheel first" >&2
    exit 1
  }
fi

# 1. Identity: the drop group only. Nobody is added to it here.
step "1. identity: write-only drop group hardshell-broker-drop (no members)"
run install -d -m 0755 -o root -g root "$(dirname "$SYSUSERS")"
run install -m 0644 -o root -g root "$SRC_SYSUSERS" "$SYSUSERS"
run systemd-sysusers "$SYSUSERS"

# 2. Directories: root-owned config dir, broker-owned spool and log.
step "2. directories via tmpfiles"
run install -d -m 0755 -o root -g root "$(dirname "$TMPFILES")"
run install -m 0644 -o root -g root "$SRC_TMPFILES" "$TMPFILES"
run systemd-tmpfiles --create "$TMPFILES"

# 3. Config: never overwrite an operator-edited file.
if [[ -e "$CONFIG" ]]; then
  step "3. config: keeping existing $CONFIG"
else
  step "3. config: install example (mode dry_run) as $CONFIG"
  run install -m 0644 -o root -g root "$SRC_CONFIG" "$CONFIG"
fi

# 4. Broker log with the append-only flag, so the broker can add but not rewrite.
if [[ -e "$BROKER_LOG" ]]; then
  step "4. broker log: keeping existing $BROKER_LOG, ensuring append-only"
else
  step "4. broker log: create $BROKER_LOG append-only"
  run install -m 0640 -o "$BROKER_USER" -g "$BROKER_USER" /dev/null "$BROKER_LOG"
fi
run chattr +a "$BROKER_LOG"

# 5. Units, installed but not enabled or started.
step "5. units $UNIT + $PATH_UNIT + $TIMER_UNIT + daemon-reload (not enabled, not started)"
run install -m 0644 -o root -g root "$SRC_UNIT" "$UNIT"
run install -m 0644 -o root -g root "$SRC_PATH" "$PATH_UNIT"
run install -m 0644 -o root -g root "$SRC_TIMER" "$TIMER_UNIT"
run systemctl daemon-reload

cat <<EOF

Done$([[ "$DRY_RUN" -eq 1 ]] && echo " (dry-run: nothing changed)").
The broker units are installed but NOT enabled or started; mode stays dry_run and
the drop group is empty, so nothing can be delivered yet.

Inert start (still accepts nothing: no delivery account exists):
  1. sudo systemctl enable --now $PATH_NAME $TIMER_NAME
  2. sudo $0 --verify   (writes $RECEIPT)

Later, once Shugo decides the delivery channel (docs/hcap-broker.md §4):
  - create the delivery system account (default name hardshell-drop, uid < 1000,
    no login shell) and add it to hardshell-broker-drop
  - never add shugo or any other login user

Kill switch (either file halts the broker before the next file):
  sudo touch /etc/aoifuture/hardshell-ops.STOP
  sudo touch $ETC_DIR/STOP

Rollback:
  sudo systemctl disable --now $PATH_NAME $TIMER_NAME
  sudo rm -f $UNIT $PATH_UNIT $TIMER_UNIT && sudo systemctl daemon-reload
  sudo rm -f $SYSUSERS $TMPFILES
  # keep /var/spool/hardshell-broker (done/rejected/quarantine) and $BROKER_LOG as evidence
EOF
