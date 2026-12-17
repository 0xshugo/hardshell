#!/usr/bin/env bash
# opsd-runner-prune: remove stale GitHub Actions runner directories (SOC design §3-1 A①,
# owner-approved 2026-12-13, clusters runner-stale-externals / runner-update-workdir /
# runner-container-node in operations/remediation/clusters.yaml).
#
# Run by hardshell-opsd as root for the verb `runner-prune` (no arguments). Installed
# root:root 0755 as /usr/local/libexec/hardshell/opsd-runner-prune by
# operations/install-hardshell-opsd.sh.
#
# What it may remove, under $RUNNER_DIR only, and nothing else:
#   - externals.<version>          every one except the target of the `externals` symlink
#   - _work/_update                left behind by the runner's self-update
#   - _work/__externals__/node16   container-action node the runner no longer ships
#   - _work/__externals__/node20   only when the current externals has no node20
# Never bin.*, the current externals, _work/<repo>, _diag or anything outside $RUNNER_DIR.
#
# Steps: find the runner's service -> wait (up to 10 min) until the runner is idle (no
# Runner.Worker, no self-update) -> list targets -> backup tarball (root, 0600, kept 7 days)
# -> delete AS THE RUNNER USER (a transient systemd unit, see below; root never deletes) ->
# verify the service is still active and `externals` still resolves.
#
# Why not setpriv: hardshell-opsd runs with NoNewPrivileges=yes + RestrictSUIDSGID=yes, and on
# systemd 255 that pair drops CAP_SETUID from the permitted/effective set of opsd's children
# (it stays in the bounding set), so `setpriv --reuid` died with setresuid EPERM. Instead each
# runner-user command is `systemd-run --wait --collect --pipe -p User=runner-user ...`: PID 1
# starts it, so opsd needs no capability and its hardening stays as is. The transient unit gets
# the narrowest sandbox: no capabilities, no network, read-only system and /home except
# $RUNNER_DIR, a private /tmp, no new privileges.
#
# Output: progress lines, then one final line `REPORT {json}` for the completion report.
# A target that could not be removed is explained in the report: failed_reasons (target ->
# the first 200 bytes of the delete's stderr, printable ASCII only, absolute-path prefixes
# stripped), failed_foreign_owned (target -> files inside not owned by the runner user), and
# runner_dir_owner / runner_dir_mode / setpriv_ok / runner_dir_writable (as the runner user;
# setpriv_ok is kept as the field name: it now means "a command could be run as the runner user
# through the transient unit").
# Exit: 0 pruned or nothing to prune, 1 verify failed, 2 runner not found / unsafe layout,
# 3 backup failed (nothing deleted), 4 not enough disk for the backup, 75 runner stayed busy.
#
# Test seams (never set in the unit): OPSD_RUNNER_DIR, OPSD_RUNNER_USER, OPSD_BACKUP_DIR,
# OPSD_SYSTEMCTL, OPSD_PGREP, OPSD_SLEEP, OPSD_SYSTEMD_RUN, OPSD_NO_SETPRIV=1 (run as the caller).
# jq filters are single-quoted on purpose ($vars are jq variables, not shell).
# shellcheck disable=SC2016
set -uo pipefail
# English, ASCII tool messages: the delete's stderr goes into the REPORT.
export LC_ALL=C

RUNNER_DIR="${OPSD_RUNNER_DIR:-/home/runner-user/actions-runner}"
RUNNER_USER="${OPSD_RUNNER_USER:-runner-user}"
BACKUP_DIR="${OPSD_BACKUP_DIR:-/var/backups/hardshell}"
SYSTEMCTL="${OPSD_SYSTEMCTL:-/usr/bin/systemctl}"
PGREP="${OPSD_PGREP:-pgrep}"
SLEEP="${OPSD_SLEEP:-sleep}"
SYSTEMD_RUN="${OPSD_SYSTEMD_RUN:-/usr/bin/systemd-run}"
JQ=/usr/bin/jq
command -v "$JQ" >/dev/null 2>&1 || JQ=jq
IDLE_WAIT_TRIES=20   # x 30 s = 10 min
BACKUP_KEEP_DAYS=7
DISK_MARGIN_KB=$(( 2 * 1024 * 1024 ))

say() { printf '%s\n' "$*"; }
report() {
  # report <ok:true|false> <stage> <json object with extra fields>
  printf 'REPORT %s\n' "$("$JQ" -cn --argjson ok "$1" --arg s "$2" --argjson x "$3" \
    '{verb: "runner-prune", ok: $ok, stage: $s} + $x')"
}

if [[ "${OPSD_NO_SETPRIV:-}" == "1" ]]; then
  AS_RUNNER=()
else
  # Transient unit as the runner user, narrowest sandbox; only $RUNNER_DIR is writable.
  AS_RUNNER=("$SYSTEMD_RUN" --quiet --wait --collect --pipe
    -p "User=$RUNNER_USER" -p RuntimeMaxSec=300
    -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities=
    -p ProtectSystem=strict -p ProtectHome=read-only -p "ReadWritePaths=$RUNNER_DIR"
    -p PrivateTmp=yes -p PrivateDevices=yes -p PrivateNetwork=yes -p PrivateIPC=yes
    -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
    -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes
    -p RestrictNamespaces=yes -p RestrictRealtime=yes -p RestrictSUIDSGID=yes
    -p LockPersonality=yes -p MemoryDenyWriteExecute=yes -p SystemCallArchitectures=native
    -p SystemCallFilter=@system-service -p UMask=0077
    --)
fi
as_runner() { "${AS_RUNNER[@]}" "$@"; }
# err_clip: stderr text made safe for the REPORT: one line, printable ASCII only, absolute-path
# prefixes reduced to the last component, at most 200 bytes.
err_clip() {
  tr '\n\t' '  ' | LC_ALL=C tr -cd '[:print:]' \
    | sed -E 's#(^|[^[:alnum:]_.-])(/[^/[:space:]'"'"'"`:]+)+/#\1#g' | head -c 200 | sed -E 's/ +$//'
}

# --- 1. the runner and its service ---------------------------------------------------------
real="$(realpath -e -- "$RUNNER_DIR" 2>/dev/null)" || real=""
if [[ -z "$real" || "$real" != "$RUNNER_DIR" || ! -f "$RUNNER_DIR/.runner" ]]; then
  say "refused: $RUNNER_DIR is missing, a symlink, or not a configured runner"
  report false runner_not_found '{}'
  exit 2
fi
service=""
while read -r unit _; do
  [[ "$unit" =~ ^actions\.runner\.[A-Za-z0-9._@-]+\.service$ ]] || continue
  if [[ "$("$SYSTEMCTL" show -p WorkingDirectory --value "$unit" 2>/dev/null)" == "$RUNNER_DIR" ]]; then
    service="$unit"
    break
  fi
done < <("$SYSTEMCTL" list-units --type=service --all --plain --no-legend 'actions.runner.*' 2>/dev/null)
if [[ -z "$service" ]]; then
  say "refused: no actions.runner.* service runs from $RUNNER_DIR"
  report false service_not_found '{}'
  exit 2
fi
service_before="$("$SYSTEMCTL" is-active "$service" 2>/dev/null)"
say "runner service $service: $service_before"

# --- 2. idle: no job (Runner.Worker) and no self-update ------------------------------------
busy() { as_runner "$PGREP" -u "$RUNNER_USER" -f 'Runner\.Worker|_update\.sh|SelfUpdate' >/dev/null 2>&1; }
tries=0
while busy; do
  tries=$(( tries + 1 ))
  if (( tries > IDLE_WAIT_TRIES )); then
    say "deferred: the runner stayed busy for 10 minutes"
    report false runner_busy "$("$JQ" -cn --arg s "$service" '{service: $s}')"
    exit 75
  fi
  "$SLEEP" 30
done
say "runner idle"

# --- 3. targets ------------------------------------------------------------------------------
current=""
if [[ -L "$RUNNER_DIR/externals" ]]; then
  current="$(readlink -- "$RUNNER_DIR/externals")"
  current="${current%/}"
  current="${current##*/}"
  [[ "$current" =~ ^externals\.[0-9][0-9.]*$ && -d "$RUNNER_DIR/$current" ]] || current="invalid"
elif [[ -d "$RUNNER_DIR/externals" ]]; then
  current="externals"
fi
if [[ -z "$current" || "$current" == "invalid" ]]; then
  say "refused: cannot tell the current externals from $RUNNER_DIR/externals"
  report false unsafe_layout '{}'
  exit 2
fi
targets=()
add() {
  # add <relative path>: only a real directory (no symlink anywhere below RUNNER_DIR).
  local rel="$1" p
  p="$(realpath -e -- "$RUNNER_DIR/$rel" 2>/dev/null)" || return 0
  [[ "$p" == "$RUNNER_DIR/$rel" && -d "$p" && ! -L "$p" ]] && targets+=("$rel")
}
if [[ "$current" != "externals" ]]; then
  for d in "$RUNNER_DIR"/externals.*; do
    name="${d##*/}"
    [[ "$name" =~ ^externals\.[0-9][0-9.]*$ && "$name" != "$current" ]] && add "$name"
  done
fi
add "_work/_update"
add "_work/__externals__/node16"
[[ -e "$RUNNER_DIR/$current/node20" ]] || add "_work/__externals__/node20"

if (( ${#targets[@]} == 0 )); then
  say "nothing to prune (current $current)"
  report true nothing_to_prune "$("$JQ" -cn --arg s "$service" --arg c "$current" \
    '{service: $s, current_externals: $c, removed: [], bytes: 0}')"
  exit 0
fi
say "targets: ${targets[*]}"

# --- 4. backup (root, 0600, kept 7 days) ---------------------------------------------------
bytes=0
for t in "${targets[@]}"; do
  b="$(du -sb --one-file-system -- "$RUNNER_DIR/$t" 2>/dev/null | cut -f1)"
  [[ "$b" =~ ^[0-9]+$ ]] && bytes=$(( bytes + b ))
done
install -d -m 0700 -- "$BACKUP_DIR" 2>/dev/null || true
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'runner-prune-*.tar.gz' -mtime +"$BACKUP_KEEP_DAYS" -delete 2>/dev/null
avail_kb="$(df -Pk -- "$BACKUP_DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')"
if [[ ! "$avail_kb" =~ ^[0-9]+$ ]] || (( avail_kb < bytes / 1024 + DISK_MARGIN_KB )); then
  say "refused: not enough disk in $BACKUP_DIR for a ${bytes}-byte backup"
  report false insufficient_disk "$("$JQ" -cn --argjson b "$bytes" '{bytes: $b}')"
  exit 4
fi
backup="$BACKUP_DIR/runner-prune-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
if ! (umask 077 && tar -C "$RUNNER_DIR" --one-file-system -czf "$backup" -- "${targets[@]}" 2>/dev/null); then
  rm -f -- "$backup"
  say "backup failed: nothing deleted"
  report false backup_failed '{}'
  exit 3
fi
say "backup: $backup"

# --- 5. delete as the runner user ----------------------------------------------------------
# Diagnostics first (cheap, read-only): can a transient unit run as the runner user and write in
# the runner directory at all? Tells a read-only mount or a permission problem from the rest.
runner_dir_owner="$(stat -c %U -- "$RUNNER_DIR" 2>/dev/null | err_clip)"
runner_dir_mode="$(stat -c %a -- "$RUNNER_DIR" 2>/dev/null | err_clip)"
setpriv_ok=false
as_runner true >/dev/null 2>&1 && setpriv_ok=true
runner_dir_writable=false
as_runner test -w "$RUNNER_DIR" >/dev/null 2>&1 && runner_dir_writable=true
removed=()
failed=()
failed_reasons='{}'
failed_foreign='{}'
for t in "${targets[@]}"; do
  rm_err="$(as_runner rm -rf --one-file-system -- "$RUNNER_DIR/$t" 2>&1 >/dev/null)"
  rm_rc=$?
  if (( rm_rc == 0 )) && [[ ! -e "$RUNNER_DIR/$t" ]]; then
    removed+=("$t")
  else
    failed+=("$t")
    reason="$(printf '%s' "$rm_err" | err_clip)"
    [[ -n "$reason" ]] || reason="rc=$rm_rc, no stderr"
    failed_reasons="$("$JQ" -c --arg k "$t" --arg v "$reason" '. + {($k): $v}' <<<"$failed_reasons")"
    # Files below the target the runner user does not own (root-owned build output, ...).
    foreign="$(find "$RUNNER_DIR/$t" -xdev ! -user "$RUNNER_USER" -printf . 2>/dev/null | wc -c)"
    [[ "$foreign" =~ ^[0-9]+$ ]] || foreign=0
    failed_foreign="$("$JQ" -c --arg k "$t" --argjson v "$foreign" '. + {($k): $v}' <<<"$failed_foreign")"
  fi
done

# --- 6. verify -------------------------------------------------------------------------------
"$SLEEP" 5
service_after="$("$SYSTEMCTL" is-active "$service" 2>/dev/null)"
externals_ok=false
[[ -d "$RUNNER_DIR/externals/" ]] && externals_ok=true
fields="$("$JQ" -cn --arg s "$service" --arg c "$current" --arg b0 "$service_before" \
  --arg b1 "$service_after" --arg bk "$backup" --argjson bytes "$bytes" \
  --argjson e "$externals_ok" --argjson keep "$BACKUP_KEEP_DAYS" \
  '{service: $s, current_externals: $c, service_before: $b0, service_after: $b1,
    backup: $bk, backup_keep_days: $keep, bytes: $bytes, externals_ok: $e}' \
  | "$JQ" -c --argjson r "$(printf '%s\n' "${removed[@]}" | "$JQ" -R . | "$JQ" -sc 'map(select(length > 0))')" \
    --argjson f "$(printf '%s\n' "${failed[@]}" | "$JQ" -R . | "$JQ" -sc 'map(select(length > 0))')" \
    '. + {removed: $r, failed: $f}' \
  | "$JQ" -c --argjson fr "$failed_reasons" --argjson ff "$failed_foreign" \
    --arg ow "$runner_dir_owner" --arg md "$runner_dir_mode" \
    --argjson sp "$setpriv_ok" --argjson wr "$runner_dir_writable" \
    '. + {failed_reasons: $fr, failed_foreign_owned: $ff, runner_dir_owner: $ow,
          runner_dir_mode: $md, setpriv_ok: $sp, runner_dir_writable: $wr}')"
if [[ "$service_after" == "active" && "$externals_ok" == true && ${#failed[@]} -eq 0 ]]; then
  say "verified: $service active, externals -> $current, removed ${#removed[@]} directories"
  report true pruned "$fields"
  exit 0
fi
say "verify failed: service=$service_after externals_ok=$externals_ok failed=${failed[*]:-none}"
say "rollback: tar -C $RUNNER_DIR -xzf $backup (as $RUNNER_USER), then systemctl restart $service"
report false verify_failed "$fields"
exit 1
