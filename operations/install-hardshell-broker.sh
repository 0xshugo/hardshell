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
# Delivery account (Shugo's decision 2026-11-30: SSH push to an sftp-only system
# account), installed ONLY with an explicit --enable-drop:
#   sudo operations/install-hardshell-broker.sh --enable-drop --dry-run
#   sudo operations/install-hardshell-broker.sh --enable-drop
#   sudo operations/install-hardshell-broker.sh --enable-drop --verify
#
# What it does (idempotent):
#   1. sysusers: write-only drop group hardshell-broker-drop (shipped EMPTY)
#   2. tmpfiles: /etc/hardshell-broker (root), spool (inbox 1730 broker:drop,
#      work/deferred/done/rejected/quarantine 0700 broker), log dir 0750 broker
#   3. example config -> /etc/hardshell-broker/broker.json ONLY if absent (dry_run)
#   4. broker log file with the append-only inode flag (chattr +a)
#   5. unit files (.service + .path + .timer) + systemctl daemon-reload
#   With --enable-drop only (otherwise skipped and nothing of it is installed):
#   6. sysusers: system user hardshell-drop (nologin, no password, member of
#      hardshell-broker-drop only)
#   7. tmpfiles: root-owned chroot /var/lib/hardshell-drop and an EMPTY root-owned
#      /etc/ssh/hardshell-drop/authorized_keys (no key: nobody can log in yet)
#   8. bind mount of the inbox into the chroot (enabled and started)
#   9. sshd drop-in 60-hardshell-drop.conf; `sshd -t` must pass before the reload,
#      otherwise the previous state is restored and nothing is reloaded
#
# --dry-run prints every step above without changing anything.
# --verify runs read-only checks after install and writes a JSON hardening receipt
# (default /var/lib/hardshell-broker/hardening-receipt.json): systemd-analyze
# security score <= 2.0 and "OK", oneshot as hardshell-broker (member of
# hardshell-exec-clients), .path unit active on the inbox, spool owners and modes,
# drop group holds only allow-listed system accounts (never a login user such as
# shugo), mode dry_run, both STOP paths configured and visible, and the 90-day
# retention rule. Without --enable-drop it also asserts the drop account is absent;
# with it, that the account, `sshd -T -C user=hardshell-drop`, the chroot and bind
# mount, and the key file are right.
#
# What it never does: enable or start a broker unit, write keys or plans, set mode
# "apply", or add a login user (e.g. shugo) to any group. Without --enable-drop it
# also creates no delivery account and touches no sshd config.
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

# Delivery account (--enable-drop only).
SRC_DROP_SYSUSERS="$SCRIPT_DIR/systemd/hardshell-drop.sysusers"
SRC_DROP_TMPFILES="$SCRIPT_DIR/systemd/hardshell-drop.tmpfiles"
SRC_DROP_MOUNT="$SCRIPT_DIR/systemd/hardshell-drop-inbox.mount"
SRC_SSHD_DROPIN="$SCRIPT_DIR/ssh/sshd_config.d/60-hardshell-drop.conf"
DROP_USER=hardshell-drop
DROP_SYSUSERS=/etc/sysusers.d/hardshell-drop.conf
DROP_TMPFILES=/etc/tmpfiles.d/hardshell-drop.conf
# systemd-escape --path --suffix=mount /var/lib/hardshell-drop/inbox
MOUNT_NAME='var-lib-hardshell\x2ddrop-inbox.mount'
MOUNT_UNIT=/etc/systemd/system/$MOUNT_NAME
SSHD_DROPIN=/etc/ssh/sshd_config.d/60-hardshell-drop.conf
SSHD_MAIN=/etc/ssh/sshd_config
SSHD_UNIT=ssh.service

DRY_RUN=0
VERIFY=0
ENABLE_DROP=0

usage() {
  cat <<EOF
Usage: sudo $0 [--enable-drop [--sshd-unit UNIT]] [--dry-run]
       sudo $0 --verify [--enable-drop] [--receipt PATH] [--threshold SCORE] [--dry-run]

  --dry-run            print every step without changing anything (root not required)
  --enable-drop        also install the sftp-only delivery account $DROP_USER
                       (sysusers, chroot, bind mount, sshd drop-in; sshd -t before reload).
                       With --verify: check it instead of checking that it is absent
  --sshd-unit UNIT     sshd unit to reload after sshd -t passes (default $SSHD_UNIT)
  --verify             read-only post-install checks; writes a JSON receipt, exit 6 on failure
  --receipt PATH       receipt path for --verify (default $RECEIPT)
  --threshold SCORE    max systemd-analyze security exposure for --verify (default $THRESHOLD)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --verify) VERIFY=1 ;;
    --enable-drop) ENABLE_DROP=1 ;;
    --sshd-unit) SSHD_UNIT="${2:?--sshd-unit needs a unit name}"; shift ;;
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
  step "verify: tmpfiles ages out done/rejected/quarantine after 90d (never inbox/work/deferred)"
  drop_flag=--no-drop
  if [[ "$ENABLE_DROP" -eq 1 ]]; then
    drop_flag=--drop
    step "verify: $DROP_USER is a system user, nologin, no password, in hardshell-broker-drop only"
    step "verify: sshd -T -C user=$DROP_USER: ForceCommand internal-sftp, chroot, publickey only, no forwarding"
    step "verify: chroot /var/lib/hardshell-drop root-owned with the inbox bind-mounted; key file root-owned"
  else
    step "verify: $DROP_USER absent and no sshd drop-in (delivery not enabled)"
  fi
  step "verify: write receipt $RECEIPT"
  if [[ "$DRY_RUN" -eq 0 && ! -x "$VENV/bin/hardshell" ]]; then
    echo "missing $VENV/bin/hardshell; install the executor first" >&2
    exit 1
  fi
  run "$VENV/bin/hardshell" broker hardening-receipt \
    --config "$CONFIG" --unit "$UNIT_NAME" --path-unit "$PATH_NAME" --threshold "$THRESHOLD" --receipt "$RECEIPT" "$drop_flag"
  exit 0
fi

# ------------------------------------------------------------------ install
step "0. preflight: source files present; executor install provides $BROKER_USER and $VENV"
sources=("$SRC_UNIT" "$SRC_PATH" "$SRC_TIMER" "$SRC_SYSUSERS" "$SRC_TMPFILES" "$SRC_CONFIG")
if [[ "$ENABLE_DROP" -eq 1 ]]; then
  sources+=("$SRC_DROP_SYSUSERS" "$SRC_DROP_TMPFILES" "$SRC_DROP_MOUNT" "$SRC_SSHD_DROPIN")
fi
for f in "${sources[@]}"; do
  [[ -f "$f" ]] || { echo "missing source file: $f" >&2; exit 1; }
done
if [[ "$ENABLE_DROP" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
  grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_MAIN" || {
    echo "$SSHD_MAIN does not Include /etc/ssh/sshd_config.d/*.conf; refusing --enable-drop" >&2
    exit 1
  }
fi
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

# 6-9. Delivery account, only on explicit request.
if [[ "$ENABLE_DROP" -eq 1 ]]; then
  step "6. identity: system user $DROP_USER (nologin, no password, hardshell-broker-drop only)"
  run install -m 0644 -o root -g root "$SRC_DROP_SYSUSERS" "$DROP_SYSUSERS"
  run systemd-sysusers "$DROP_SYSUSERS"

  step "7. chroot /var/lib/hardshell-drop (root 0755) + empty root-owned authorized_keys"
  run install -m 0644 -o root -g root "$SRC_DROP_TMPFILES" "$DROP_TMPFILES"
  run systemd-tmpfiles --create "$DROP_TMPFILES"

  step "8. bind mount: inbox -> /var/lib/hardshell-drop/inbox ($MOUNT_NAME)"
  run install -m 0644 -o root -g root "$SRC_DROP_MOUNT" "$MOUNT_UNIT"
  run systemctl daemon-reload
  run systemctl enable --now "$MOUNT_NAME"

  step "9. sshd drop-in $SSHD_DROPIN; sshd -t must pass before reloading $SSHD_UNIT"
  backup=""
  if [[ "$DRY_RUN" -eq 0 && -e "$SSHD_DROPIN" ]]; then
    backup="$(mktemp)"
    cp -p "$SSHD_DROPIN" "$backup"
  fi
  run install -d -m 0755 -o root -g root "$(dirname "$SSHD_DROPIN")"
  run install -m 0644 -o root -g root "$SRC_SSHD_DROPIN" "$SSHD_DROPIN"
  if ! run sshd -t; then
    echo "sshd -t failed: restoring the previous sshd config, NOT reloading $SSHD_UNIT" >&2
    if [[ -n "$backup" ]]; then
      mv -f "$backup" "$SSHD_DROPIN"
    else
      rm -f "$SSHD_DROPIN"
    fi
    exit 1
  fi
  if [[ -n "$backup" ]]; then
    rm -f "$backup"
  fi
  run systemctl try-reload-or-restart "$SSHD_UNIT"
else
  step "6-9. delivery account $DROP_USER: skipped (pass --enable-drop; nothing installed)"
fi

cat <<EOF

Done$([[ "$DRY_RUN" -eq 1 ]] && echo " (dry-run: nothing changed)").
The broker units are installed but NOT enabled or started; mode stays dry_run.
Nothing can be delivered yet: without --enable-drop no delivery account exists, and
with it $DROP_USER has no SSH key until root adds one.

Inert start:
  1. sudo systemctl enable --now $PATH_NAME $TIMER_NAME
  2. sudo $0 --verify$([[ "$ENABLE_DROP" -eq 1 ]] && echo " --enable-drop")   (writes $RECEIPT)

Delivery account (docs/hcap-broker.md §4; SSH push, decided 2026-11-30):
  - not enabled yet?  sudo $0 --enable-drop --dry-run, then without --dry-run
  - it stays inert until a key is added. To enrol the relay key (root, by hand):
      echo 'restrict,from="<relay address>" ssh-ed25519 AAAA... relay' \\
        | sudo tee -a /etc/ssh/hardshell-drop/authorized_keys
      sudo $0 --enable-drop --verify
  - never add shugo or any other login user to hardshell-broker-drop

Kill switch (either file halts the broker before the next file):
  sudo touch /etc/aoifuture/hardshell-ops.STOP
  sudo touch $ETC_DIR/STOP

Rollback:
  sudo systemctl disable --now $PATH_NAME $TIMER_NAME
  sudo rm -f $UNIT $PATH_UNIT $TIMER_UNIT && sudo systemctl daemon-reload
  sudo rm -f $SYSUSERS $TMPFILES
  # delivery account (if enabled):
  sudo rm -f $SSHD_DROPIN && sudo sshd -t && sudo systemctl reload $SSHD_UNIT
  sudo systemctl disable --now '$MOUNT_NAME' && sudo rm -f '$MOUNT_UNIT'
  sudo userdel $DROP_USER && sudo rm -f $DROP_SYSUSERS $DROP_TMPFILES
  sudo rm -rf /etc/ssh/hardshell-drop && sudo rmdir /var/lib/hardshell-drop/inbox /var/lib/hardshell-drop
  # keep /var/spool/hardshell-broker (done/rejected/quarantine) and $BROKER_LOG as evidence
EOF
