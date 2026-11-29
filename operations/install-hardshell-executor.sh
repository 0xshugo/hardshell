#!/usr/bin/env bash
# One-time root setup for the HCAP G2 executor daemon (hardshell-executor.service).
#
# Review, then run from a reviewed checkout (Shugo or hardshell-ops only):
#   sudo operations/install-hardshell-executor.sh --dry-run --wheel dist/hardshell-X.whl --wheel-sha256 <hex>
#   sudo operations/install-hardshell-executor.sh --wheel dist/hardshell-X.whl --wheel-sha256 <hex>
#
# What it does (idempotent):
#   1. sysusers: dedicated non-login user hardshell-exec + group hardshell-exec-clients
#   2. tmpfiles: /etc/hardshell-executor (root), /var/lib + /var/log dirs (hardshell-exec)
#   3. root-owned venv /opt/hardshell-executor/venv from a sha256-pinned wheel
#   4. example config -> /etc/hardshell-executor/executor.json ONLY if absent (dry-run, apply off)
#   5. audit log file with the append-only inode flag (chattr +a)
#   6. unit file + systemctl daemon-reload
#
# What it never does: enable or start the service, write policy.json or any
# trust root / credential, add anyone to hardshell-exec-clients, touch
# docker.sock, or set apply_enabled. Those are separate, explicit operator steps.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_UNIT="$SCRIPT_DIR/systemd/hardshell-executor.service"
SRC_SYSUSERS="$SCRIPT_DIR/systemd/hardshell-executor.sysusers"
SRC_TMPFILES="$SCRIPT_DIR/systemd/hardshell-executor.tmpfiles"
SRC_CONFIG="$SCRIPT_DIR/systemd/hardshell-executor.example.json"

UNIT=/etc/systemd/system/hardshell-executor.service
SYSUSERS=/etc/sysusers.d/hardshell-executor.conf
TMPFILES=/etc/tmpfiles.d/hardshell-executor.conf
ETC_DIR=/etc/hardshell-executor
CONFIG=$ETC_DIR/executor.json
VENV_ROOT=/opt/hardshell-executor
VENV=$VENV_ROOT/venv
AUDIT_LOG=/var/log/hardshell-executor/audit.jsonl
EXEC_USER=hardshell-exec

DRY_RUN=0
WHEEL=""
WHEEL_SHA256=""

usage() {
  cat <<EOF
Usage: sudo $0 [--dry-run] [--wheel PATH --wheel-sha256 HEX]

  --dry-run            print the actions without changing anything (root not required)
  --wheel PATH         hardshell wheel to install into $VENV (omit to skip the venv step)
  --wheel-sha256 HEX   required with --wheel; the install aborts on mismatch
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --wheel) WHEEL="${2:?--wheel needs a path}"; shift ;;
    --wheel-sha256) WHEEL_SHA256="${2:?--wheel-sha256 needs a digest}"; shift ;;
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

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "must run as root (or pass --dry-run)" >&2
  exit 1
fi
for f in "$SRC_UNIT" "$SRC_SYSUSERS" "$SRC_TMPFILES" "$SRC_CONFIG"; do
  [[ -f "$f" ]] || { echo "missing source file: $f" >&2; exit 1; }
done
if [[ -n "$WHEEL" ]]; then
  if [[ ! "$WHEEL_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "--wheel requires --wheel-sha256 with 64 lowercase hex characters" >&2
    exit 64
  fi
  if [[ "$DRY_RUN" -eq 0 || -f "$WHEEL" ]]; then
    actual="$(sha256sum "$WHEEL" | cut -d' ' -f1)"
    if [[ "$actual" != "$WHEEL_SHA256" ]]; then
      echo "wheel digest mismatch: expected $WHEEL_SHA256, got $actual" >&2
      exit 1
    fi
  fi
fi

# 1. Identity.
run install -m 0644 -o root -g root "$SRC_SYSUSERS" "$SYSUSERS"
run systemd-sysusers "$SYSUSERS"

# 2. Directories (root-owned trust roots, daemon-owned state and logs).
run install -m 0644 -o root -g root "$SRC_TMPFILES" "$TMPFILES"
run systemd-tmpfiles --create "$TMPFILES"

# 3. Root-owned runtime: the daemon user can execute but never modify its code.
if [[ -n "$WHEEL" ]]; then
  run install -d -m 0755 -o root -g root "$VENV_ROOT"
  run python3 -m venv "$VENV"
  run "$VENV/bin/pip" install --no-cache-dir --upgrade "$WHEEL"
  run chown -R root:root "$VENV_ROOT"
  run chmod -R go-w "$VENV_ROOT"
else
  echo "note: no --wheel given; skipping $VENV (ExecStart needs it before start)"
fi

# 4. Config: never overwrite an operator-edited file.
if [[ -e "$CONFIG" ]]; then
  echo "keeping existing $CONFIG"
else
  run install -m 0644 -o root -g root "$SRC_CONFIG" "$CONFIG"
fi

# 5. Audit log with the append-only flag, so the daemon can add but not rewrite.
if [[ -e "$AUDIT_LOG" ]]; then
  echo "keeping existing $AUDIT_LOG"
else
  run install -m 0640 -o "$EXEC_USER" -g "$EXEC_USER" /dev/null "$AUDIT_LOG"
fi
run chattr +a "$AUDIT_LOG"

# 6. Unit.
run install -m 0644 -o root -g root "$SRC_UNIT" "$UNIT"
run systemctl daemon-reload

cat <<EOF

Done$([[ "$DRY_RUN" -eq 1 ]] && echo " (dry-run: nothing changed)").
The service is installed but NOT enabled or started, and apply stays off.

Before the first start (out-of-band, by the operator):
  1. write the trust root: $ETC_DIR/policy.json (root:root 0644), then pin its
     sha256 as "policy_sha256" in $CONFIG
  2. set allowed_peer_uids / allowed_peer_gids in $CONFIG and add the client
     user to hardshell-exec-clients (usermod -aG hardshell-exec-clients <user>)
  3. optional: read token at $ETC_DIR/credentials/coolify-read.token (0600 root)
     plus a LoadCredential= drop-in
  4. sudo systemd-analyze security hardshell-executor.service
  5. sudo systemctl start hardshell-executor.service

Kill switch (either file denies every request):
  sudo touch /etc/aoifuture/hardshell-ops.STOP
  sudo touch $ETC_DIR/STOP

Rollback:
  sudo systemctl disable --now hardshell-executor.service
  sudo rm -f $UNIT && sudo systemctl daemon-reload
  sudo rm -rf $VENV_ROOT
  sudo rm -f $SYSUSERS $TMPFILES
  # keep /var/lib/hardshell-executor (replay ledger) and $AUDIT_LOG as evidence
EOF
