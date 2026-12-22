#!/usr/bin/env bash
# One-time root setup for the HCAP G2 executor daemon (hardshell-executor.service).
#
# Review, then run from a reviewed checkout (Shugo or hardshell-ops only):
#   sudo operations/install-hardshell-executor.sh --dry-run --wheel dist/hardshell-X.whl --wheel-sha256 <hex>
#   sudo operations/install-hardshell-executor.sh --wheel dist/hardshell-X.whl --wheel-sha256 <hex>
#   sudo operations/install-hardshell-executor.sh --verify
# The opsd verb install-wheel runs the same two install commands (with --source-commit)
# from the exported commit of a clean production tree (operations/opsd/opsd-install-wheel.sh).
#
# What it does (idempotent):
#   1. sysusers: non-login users hardshell-exec and hardshell-broker, group
#      hardshell-exec-clients with hardshell-broker as its only member
#   2. tmpfiles: /etc/hardshell-executor (root), /var/lib + /var/log dirs (hardshell-exec)
#   3. root-owned venv /opt/hardshell-executor/venv from a sha256-pinned wheel, and
#      /opt/hardshell-executor/installed-wheel.json (wheel name, sha256, the git commit given
#      with --source-commit or null, time). share-report copies it into version.json so drift
#      between the production tree and the venv is visible (HardshellExecutorWheelDrift).
#   4. example config -> /etc/hardshell-executor/executor.json ONLY if absent (dry-run, apply off)
#   5. audit log file with the append-only inode flag (chattr +a)
#   6. unit files (.socket + .service) + systemctl daemon-reload
#
# --dry-run prints every step above (and every check) without changing anything.
# --verify runs read-only checks after install and writes a JSON hardening receipt
# (default /var/lib/hardshell-executor/hardening-receipt.json): systemd-analyze
# security score <= 2.0 and "OK", socket hardshell-exec:hardshell-exec-clients 0660
# provided by hardshell-executor.socket (SocketUser/SocketGroup/SocketMode, active),
# apply off, STOP paths honoured, service running as hardshell-exec, and only
# hardshell-broker in hardshell-exec-clients.
#
# What it never does: enable or start the service, write policy.json or any
# trust root / credential, add a human login user (e.g. shugo) to
# hardshell-exec-clients, touch docker.sock, or set apply_enabled. Those are
# separate, explicit operator steps (and shugo is never added).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_UNIT="$SCRIPT_DIR/systemd/hardshell-executor.service"
SRC_SOCKET="$SCRIPT_DIR/systemd/hardshell-executor.socket"
SRC_SYSUSERS="$SCRIPT_DIR/systemd/hardshell-executor.sysusers"
SRC_TMPFILES="$SCRIPT_DIR/systemd/hardshell-executor.tmpfiles"
SRC_CONFIG="$SCRIPT_DIR/systemd/hardshell-executor.example.json"

UNIT_NAME=hardshell-executor.service
UNIT=/etc/systemd/system/$UNIT_NAME
SOCKET_NAME=hardshell-executor.socket
SOCKET_UNIT=/etc/systemd/system/$SOCKET_NAME
SYSUSERS=/etc/sysusers.d/hardshell-executor.conf
TMPFILES=/etc/tmpfiles.d/hardshell-executor.conf
ETC_DIR=/etc/hardshell-executor
CONFIG=$ETC_DIR/executor.json
VENV_ROOT=/opt/hardshell-executor
VENV=$VENV_ROOT/venv
WHEEL_INFO=$VENV_ROOT/installed-wheel.json
AUDIT_LOG=/var/log/hardshell-executor/audit.jsonl
EXEC_USER=hardshell-exec
RECEIPT=/var/lib/hardshell-executor/hardening-receipt.json
THRESHOLD=2.0

DRY_RUN=0
VERIFY=0
WHEEL=""
WHEEL_SHA256=""
SOURCE_COMMIT=""
DEPS_REQ=""
DEPS_DIR=""

usage() {
  cat <<EOF
Usage: sudo $0 [--dry-run] [--wheel PATH --wheel-sha256 HEX]
       sudo $0 --verify [--receipt PATH] [--threshold SCORE] [--dry-run]

  --dry-run            print every step without changing anything (root not required)
  --wheel PATH         hardshell wheel to install into $VENV (omit to skip the venv step)
  --wheel-sha256 HEX   required with --wheel; the install aborts on mismatch
  --source-commit HEX  optional with --wheel: the 40-hex git commit the wheel was built from,
                       recorded in $WHEEL_INFO (null when omitted)
  --deps-requirements FILE  with --wheel and --deps-dir: hash-pinned requirements (every line
                       name==version --hash=sha256:...), installed before the wheel with
                       --no-index --require-hashes --only-binary=:all: --no-deps
  --deps-dir DIR       the local directory holding exactly those dependency wheels
  --verify             read-only post-install checks; writes a JSON receipt, exit 6 on failure
  --receipt PATH       receipt path for --verify (default $RECEIPT)
  --threshold SCORE    max systemd-analyze security exposure for --verify (default $THRESHOLD)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --verify) VERIFY=1 ;;
    --wheel) WHEEL="${2:?--wheel needs a path}"; shift ;;
    --wheel-sha256) WHEEL_SHA256="${2:?--wheel-sha256 needs a digest}"; shift ;;
    --source-commit) SOURCE_COMMIT="${2:?--source-commit needs a commit}"; shift ;;
    --deps-requirements) DEPS_REQ="${2:?--deps-requirements needs a file}"; shift ;;
    --deps-dir) DEPS_DIR="${2:?--deps-dir needs a directory}"; shift ;;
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
  if [[ -n "$WHEEL" ]]; then
    echo "--verify does not install; drop --wheel" >&2
    exit 64
  fi
  if [[ ! "$THRESHOLD" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "--threshold must be a number" >&2
    exit 64
  fi
  step "verify: read-only hardening checks for $UNIT_NAME (threshold $THRESHOLD, label OK)"
  step "verify: $SOCKET_NAME active with SocketUser=$EXEC_USER SocketGroup=hardshell-exec-clients SocketMode=0660"
  step "verify: socket owner $EXEC_USER, group hardshell-exec-clients (gid), mode 0660"
  step "verify: apply_enabled false in $CONFIG; STOP paths configured and visible"
  step "verify: service runs as $EXEC_USER; only hardshell-broker in hardshell-exec-clients"
  step "verify: write receipt $RECEIPT"
  if [[ "$DRY_RUN" -eq 0 && ! -x "$VENV/bin/hardshell" ]]; then
    echo "missing $VENV/bin/hardshell; install with --wheel first" >&2
    exit 1
  fi
  run "$VENV/bin/hardshell" executor hardening-receipt \
    --config "$CONFIG" --unit "$UNIT_NAME" --socket-unit "$SOCKET_NAME" --threshold "$THRESHOLD" --receipt "$RECEIPT"
  exit 0
fi

# ------------------------------------------------------------------ install
step "0. preflight: source files present"
for f in "$SRC_UNIT" "$SRC_SOCKET" "$SRC_SYSUSERS" "$SRC_TMPFILES" "$SRC_CONFIG"; do
  [[ -f "$f" ]] || { echo "missing source file: $f" >&2; exit 1; }
done
if [[ -n "$SOURCE_COMMIT" ]]; then
  if [[ -z "$WHEEL" || ! "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
    echo "--source-commit needs --wheel and 40 lowercase hex characters" >&2
    exit 64
  fi
fi
if [[ -n "$DEPS_REQ" || -n "$DEPS_DIR" ]]; then
  if [[ -z "$WHEEL" || -z "$DEPS_REQ" || -z "$DEPS_DIR" ]]; then
    echo "--deps-requirements and --deps-dir go together, with --wheel" >&2
    exit 64
  fi
  if [[ "$DRY_RUN" -eq 0 || -f "$DEPS_REQ" ]]; then
    # Every requirement pinned to one version with at least one sha256: never resolution.
    unpinned="$(grep -vE '^[[:space:]]*(#|$)' "$DEPS_REQ" \
      | grep -vE '^[A-Za-z0-9._-]+==[A-Za-z0-9.+!_-]+( --hash=sha256:[0-9a-f]{64})+$' || true)"
    if [[ -n "$unpinned" ]]; then
      echo "--deps-requirements: every line must be name==version --hash=sha256:<hex>" >&2
      exit 64
    fi
  fi
fi
if [[ -n "$WHEEL" ]]; then
  step "0. preflight: wheel $WHEEL must match sha256 $WHEEL_SHA256"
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
  else
    echo "[dry-run] wheel not present here; digest will be checked on the real run"
  fi
fi

# 1. Identity.
step "1. identity: $EXEC_USER, hardshell-broker, group hardshell-exec-clients (member: hardshell-broker)"
run install -d -m 0755 -o root -g root "$(dirname "$SYSUSERS")"
run install -m 0644 -o root -g root "$SRC_SYSUSERS" "$SYSUSERS"
run systemd-sysusers "$SYSUSERS"

# 2. Directories (root-owned trust roots, daemon-owned state and logs).
step "2. directories via tmpfiles"
run install -d -m 0755 -o root -g root "$(dirname "$TMPFILES")"
run install -m 0644 -o root -g root "$SRC_TMPFILES" "$TMPFILES"
run systemd-tmpfiles --create "$TMPFILES"

# 3. Root-owned runtime: the daemon user can execute but never modify its code.
if [[ -n "$WHEEL" ]]; then
  step "3. root-owned venv $VENV from the pinned wheel"
  run install -d -m 0755 -o root -g root "$VENV_ROOT"
  run python3 -m venv "$VENV"
  if [[ -n "$DEPS_REQ" ]]; then
    step "3. pinned dependencies from $DEPS_REQ (local wheels only, hashes required)"
    run "$VENV/bin/pip" install --no-cache-dir --disable-pip-version-check --no-index \
      --find-links "$DEPS_DIR" --require-hashes --only-binary=:all: --no-deps -r "$DEPS_REQ"
  fi
  # --force-reinstall: a rebuilt wheel with an unchanged version (e.g. 0.1.0) is
  # otherwise skipped by pip. --no-deps: only the pinned wheel is installed; the
  # sha256 check above is the integrity guard.
  run "$VENV/bin/pip" install --no-cache-dir --no-deps --force-reinstall "$WHEEL"
  step "3. record $WHEEL_INFO (commit ${SOURCE_COMMIT:-unknown})"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] write $WHEEL_INFO"
  else
    info_tmp="$(mktemp "$VENV_ROOT/.installed-wheel.XXXXXX")"
    deps_sha=null
    if [[ -n "$DEPS_REQ" ]]; then deps_sha="\"$(sha256sum "$DEPS_REQ" | cut -d' ' -f1)\""; fi
    printf '{"schema": "hardshell-installed-wheel/v1", "wheel": "%s", "wheel_sha256": "%s", "git_commit": %s, "deps_sha256": %s, "installed_at": "%s"}\n' \
      "$(basename -- "$WHEEL" | tr -cd 'A-Za-z0-9._+-')" "$WHEEL_SHA256" \
      "$([[ -n "$SOURCE_COMMIT" ]] && printf '"%s"' "$SOURCE_COMMIT" || printf null)" \
      "$deps_sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$info_tmp"
    chmod 0644 "$info_tmp"
    mv -f -- "$info_tmp" "$WHEEL_INFO"
  fi
  run chown -R root:root "$VENV_ROOT"
  run chmod -R go-w "$VENV_ROOT"
else
  step "3. venv: skipped (no --wheel); ExecStart and --verify need $VENV before start"
fi

# 4. Config: never overwrite an operator-edited file.
if [[ -e "$CONFIG" ]]; then
  step "4. config: keeping existing $CONFIG"
else
  step "4. config: install example (dry-run only, apply off) as $CONFIG"
  run install -m 0644 -o root -g root "$SRC_CONFIG" "$CONFIG"
fi

# 5. Audit log with the append-only flag, so the daemon can add but not rewrite.
if [[ -e "$AUDIT_LOG" ]]; then
  step "5. audit log: keeping existing $AUDIT_LOG, ensuring append-only"
else
  step "5. audit log: create $AUDIT_LOG append-only"
  run install -m 0640 -o "$EXEC_USER" -g "$EXEC_USER" /dev/null "$AUDIT_LOG"
fi
run chattr +a "$AUDIT_LOG"

# 6. Units. The .socket unit creates the listening socket with its final owner,
# group and mode; the sandboxed daemon cannot chown and only verifies it.
step "6. units $SOCKET_UNIT + $UNIT + daemon-reload (not enabled, not started)"
run install -m 0644 -o root -g root "$SRC_SOCKET" "$SOCKET_UNIT"
run install -m 0644 -o root -g root "$SRC_UNIT" "$UNIT"
run systemctl daemon-reload

cat <<EOF

Done$([[ "$DRY_RUN" -eq 1 ]] && echo " (dry-run: nothing changed)").
The socket and service are installed but NOT enabled or started, and apply stays off.

Before the first start (out-of-band, by the operator):
  1. write the trust root: $ETC_DIR/policy.json (root:root 0644), then pin its
     sha256 as "policy_sha256" in $CONFIG
  2. peers: only the dedicated hardshell-broker user may connect (allowed_peer_users
     in $CONFIG, resolved by name at start). Do NOT add shugo or any other login
     user to hardshell-exec-clients or the allowlist.
  3. optional: read token at $ETC_DIR/credentials/coolify-read.token (0600 root)
     plus a LoadCredential= drop-in
  4. sudo systemctl enable --now $SOCKET_NAME && sudo systemctl start $UNIT_NAME
     (if a pre-socket-activation daemon is running: sudo systemctl stop $UNIT_NAME first)
  5. sudo $0 --verify   (writes $RECEIPT)

Kill switch (either file denies every request):
  sudo touch /etc/aoifuture/hardshell-ops.STOP
  sudo touch $ETC_DIR/STOP

Rollback:
  sudo systemctl disable --now $SOCKET_NAME $UNIT_NAME
  sudo rm -f $SOCKET_UNIT $UNIT && sudo systemctl daemon-reload
  sudo rm -rf $VENV_ROOT
  sudo rm -f $SYSUSERS $TMPFILES
  # keep /var/lib/hardshell-executor (replay ledger) and $AUDIT_LOG as evidence
EOF
