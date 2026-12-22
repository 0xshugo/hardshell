#!/usr/bin/env bash
# Publish a read-only copy of hardshell production output for orca-control.
#
# Installed by operations/grant-orca-readonly.sh as
#   /usr/local/libexec/hardshell/share-report   (root:root 0755)
# and run by systemd as root via the hardshell-watch drop-in 50-share-report.conf:
#   ExecStopPost=+... finish     -> after every run, success or failure
#
# Subcommands
#   finish   decide from $EXIT_CODE/$EXIT_STATUS whether to publish, then run status
#   publish  copy build/early-warning.json and the latest reports/{daily,weekly}-*.json,
#            plus reports/delta/<that daily>.delta.json as daily-delta-latest.json and
#            reports/clusters/<that daily>.clusters.json as daily-clusters-latest.json
#   status   write version.json (git commit, dirty flag and file names, last watch result,
#            AI readiness, the executor venv's installed wheel and whether its code lags the
#            tree) and push hardshell_shared_file_timestamp{file} and
#            hardshell_executor_wheel_code_drift to the Pushgateway
#
# Share decision (share_decision): the watch report is complete and valid on exit 0
# (clean), 2 (feed/coverage gaps) and 3 (AI unavailable or an AI call failed; AI is advice
# only and never changes a case). Those three publish. Exit 1, a signal, a timeout or
# anything else means the report may be missing or partial, so nothing is published and the
# previous copy stays (its age is what HardshellSharedStale alerts on). Before 2026-12-05
# exit 3 skipped the publish, so an AI outage froze early-warning.json and daily-latest.json
# for two days while detection itself kept running.
#
# Only the files listed above are ever copied. build/state/ and any .env are never
# read: they hold the Discord webhook and AI provider credentials.
#
# Source files are read with the owner's (shugo's) privileges, never root's, so a
# symlink planted in the source tree cannot expose a file shugo could not read.
# The helper is best-effort and always exits 0 so it never fails the watch unit.
#
# Environment (defaults match production):
#   HARDSHELL_HOME          /home/shugo/hardshell
#   HARDSHELL_REPORT_DIR    $HARDSHELL_HOME/reports   (where bin/scan.sh writes)
#   HARDSHELL_SHARED_DIR    /var/lib/hardshell-shared
#   HARDSHELL_OWNER         owner of $HARDSHELL_HOME (shugo)
#   HARDSHELL_SHARED_GROUP  orca-control
#   HARDSHELL_SHARE_MAX_BYTES  per-file size cap (default 256 MiB, the same bound the
#                              readers use; weekly reports are ~116 MB in production).
#                              A file over it is not copied at all, never truncated.
#   HARDSHELL_PUSHGATEWAY_URL  the watch unit's own setting (30-metrics.conf); unset = no push
#   HARDSHELL_SHARE_CURL       curl binary used for the push (default curl; tests replace it)
#   HARDSHELL_EXECUTOR_WHEEL_INFO  receipt of the venv install (default
#                              /opt/hardshell-executor/installed-wheel.json, written by
#                              install-hardshell-executor.sh; root-owned, read as root)
#
# publish records each file's outcome in $SHARED_DIR/.result-<name> and status
# copies them into version.json "share_results", so a skipped file is visible to
# orca-control without the journal:
#   {"status": "ok"} | {"status": "missing"}
#   {"status": "skipped", "reason": "too_large", "bytes": N}
#   {"status": "skipped", "reason": "not_regular_file" | "unreadable" | "forbidden" | "write_failed"}
set -uo pipefail
umask 077

HARDSHELL_HOME="${HARDSHELL_HOME:-/home/shugo/hardshell}"
REPORT_DIR="${HARDSHELL_REPORT_DIR:-$HARDSHELL_HOME/reports}"
SHARED_DIR="${HARDSHELL_SHARED_DIR:-/var/lib/hardshell-shared}"
OWNER="${HARDSHELL_OWNER:-$(stat -c %U "$HARDSHELL_HOME" 2>/dev/null || echo shugo)}"
SHARED_GROUP="${HARDSHELL_SHARED_GROUP:-orca-control}"
MAX_BYTES="${HARDSHELL_SHARE_MAX_BYTES:-268435456}"
[[ "$MAX_BYTES" =~ ^[0-9]+$ ]] || MAX_BYTES=268435456
WHEEL_INFO="${HARDSHELL_EXECUTOR_WHEEL_INFO:-/opt/hardshell-executor/installed-wheel.json}"
# What the venv runs: a commit that only changed docs or tests is not drift.
WHEEL_CODE_PATHS=(src pyproject.toml)
# Set by executor_wheel_json for the push: 1 drift or unknown, 0 none, "" tree unknown.
EXECUTOR_DRIFT=""
SHARED_NAMES=(early-warning.json daily-latest.json weekly-latest.json daily-delta-latest.json daily-clusters-latest.json)
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

log() { echo "hardshell-share-report: $*" >&2; }

is_root() { [[ "$(id -u)" -eq 0 ]]; }

# Run a command with the source owner's privileges (no-op when not root, e.g. tests).
as_owner() {
  if is_root && [[ "$OWNER" != "root" ]]; then
    local owner_home
    owner_home="$(getent passwd "$OWNER" | cut -d: -f6)"
    setpriv --reuid="$OWNER" --regid="$OWNER" --init-groups -- \
      env -i PATH="$PATH" HOME="${owner_home:-/nonexistent}" LANG=C.UTF-8 "$@"
  else
    "$@"
  fi
}

# Refuse anything outside the allowlist, even if a caller passes it in.
is_forbidden_source() {
  case "$1" in
    */build/state/* | */.env | */*.env | *.env.* | */.git/*) return 0 ;;
  esac
  return 1
}

# place_private <tmp> <dest>: make a 0640 root:<group> file and move it into place.
place_private() {
  chmod 0640 "$1"
  if is_root; then chown "root:$SHARED_GROUP" "$1"; fi
  mv -f -- "$1" "$2"
}

# record_result <name> <status> [reason] [bytes]: remember a publish outcome for status.
# Stored as one "status reason bytes" line; status re-validates it before emitting JSON.
record_result() {
  local name="$1" tmp
  tmp="$(mktemp "$SHARED_DIR/.result-${name}.XXXXXX")" || return 0
  printf '%s %s %s\n' "$2" "${3:--}" "${4:--}" >"$tmp"
  place_private "$tmp" "$SHARED_DIR/.result-${name}" || rm -f -- "$tmp"
}

# install_shared <source> <name>: atomically place a 0640 root:<group> copy in SHARED_DIR.
install_shared() {
  local src="$1" name="$2" tmp size
  if is_forbidden_source "$src"; then
    log "refusing forbidden source $src"
    record_result "$name" skipped forbidden
    return 1
  fi
  if [[ ! -e "$src" && ! -L "$src" ]]; then
    log "skip $name: $src is missing"
    record_result "$name" missing
    return 1
  fi
  if [[ -L "$src" || ! -f "$src" ]]; then
    log "skip $name: $src is not a regular file, or a symlink"
    record_result "$name" skipped not_regular_file
    return 1
  fi
  if ! tmp="$(mktemp "$SHARED_DIR/.${name}.XXXXXX")"; then
    record_result "$name" skipped write_failed
    return 1
  fi
  if ! as_owner head -c "$((MAX_BYTES + 1))" -- "$src" >"$tmp"; then
    log "skip $name: cannot read $src as $OWNER"
    rm -f -- "$tmp"
    record_result "$name" skipped unreadable
    return 1
  fi
  size="$(stat -c %s "$tmp")"
  if [[ "$size" -gt "$MAX_BYTES" ]]; then
    rm -f -- "$tmp"
    size="$(as_owner stat -c %s -- "$src" 2>/dev/null)" || size=""
    log "skip $name: ${size:-?} bytes is larger than $MAX_BYTES bytes (HARDSHELL_SHARE_MAX_BYTES)"
    record_result "$name" skipped too_large "$size"
    return 1
  fi
  touch -r "$src" "$tmp" 2>/dev/null || true
  if ! place_private "$tmp" "$SHARED_DIR/$name"; then
    rm -f -- "$tmp"
    record_result "$name" skipped write_failed
    return 1
  fi
  record_result "$name" ok
}

# install_companion <daily report> <kind> <name>: share reports/<kind>/<report>.<kind>.json,
# written by bin/scan.sh for exactly that report. Without one, an older copy would describe a
# different day, so the shared copy is removed instead (a skipped one stays, as elsewhere).
install_companion() {
  local src="$1" kind="$2" name="$3"
  if ! install_shared "$REPORT_DIR/$kind/$(basename -- "$src" .json).$kind.json" "$name"; then
    if [[ "$(cut -d' ' -f1 "$SHARED_DIR/.result-$name" 2>/dev/null)" == missing ]]; then
      rm -f -- "$SHARED_DIR/$name"
    fi
  fi
}

latest_report() {
  # Report names are <mode>-YYYY-MM-DD.json, so lexical order is date order.
  local mode="$1" f latest=""
  for f in "$REPORT_DIR/$mode"-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].json; do
    [[ -f "$f" ]] && latest="$f"
  done
  [[ -n "$latest" ]] && printf '%s\n' "$latest"
}

cmd_publish() {
  install_shared "$HARDSHELL_HOME/build/early-warning.json" early-warning.json || true
  local mode src
  for mode in daily weekly; do
    if ! src="$(latest_report "$mode")"; then
      log "skip $mode-latest.json: no $mode-YYYY-MM-DD.json in $REPORT_DIR"
      record_result "$mode-latest.json" missing
      continue
    fi
    install_shared "$src" "$mode-latest.json" || continue
    # Record which dated report the stable name points to.
    printf '%s\n' "$(basename -- "$src")" >"$SHARED_DIR/.${mode}-source"
    chmod 0640 "$SHARED_DIR/.${mode}-source"
    if is_root; then chown "root:$SHARED_GROUP" "$SHARED_DIR/.${mode}-source"; fi
    if [[ "$mode" == daily ]]; then
      install_companion "$src" delta daily-delta-latest.json
      install_companion "$src" clusters daily-clusters-latest.json
    fi
  done
}

# share_result_json <name>: emit the recorded publish outcome as a JSON object (or null).
# Every field is checked against a fixed vocabulary so version.json stays sanitized.
share_result_json() {
  local status="" reason="" bytes="" out
  read -r status reason bytes _ <"$SHARED_DIR/.result-$1" 2>/dev/null || true
  case "$status" in
    ok | missing) printf '{"status": "%s"}' "$status"; return ;;
    skipped) ;;
    *) printf 'null'; return ;;
  esac
  case "$reason" in
    too_large | not_regular_file | unreadable | forbidden | write_failed) ;;
    *) reason=unknown ;;
  esac
  out="{\"status\": \"skipped\", \"reason\": \"$reason\""
  if [[ "$reason" == too_large ]]; then
    if [[ "$bytes" =~ ^[0-9]{1,18}$ ]]; then out+=", \"bytes\": $((10#$bytes))"; else out+=', "bytes": null'; fi
    out+=", \"max_bytes\": $MAX_BYTES"
  fi
  printf '%s}' "$out"
}

# Keep only characters that are safe inside a JSON string without escaping.
sanitize() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._:/+@-' | head -c 200; }

json_str_or_null() {
  local v
  v="$(sanitize "$1")"
  if [[ -n "$v" ]]; then printf '"%s"' "$v"; else printf 'null'; fi
}

json_int_or_str() {
  if [[ "$1" =~ ^[0-9]+$ ]]; then printf '%s' "$1"; else json_str_or_null "$1"; fi
}

file_mtime() {
  [[ -f "$1" ]] && date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ
}

# share_decision: print publish|skip for the watch run described by $EXIT_CODE/$EXIT_STATUS.
# Only a normal exit with status 0, 2 or 3 publishes; see the header for why 3 does.
share_decision() {
  if [[ "${EXIT_CODE:-}" == exited ]]; then
    case "${EXIT_STATUS:-}" in
      0 | 2 | 3) echo publish; return ;;
    esac
  fi
  echo skip
}

# Reads the AI readiness out of the watch's own report (as the owner, like every source file)
# and prints one JSON object, or null when the report is missing or unreadable. Only fixed
# vocabulary leaves it: provider names llm/haiku, status ready|unavailable, reason as a short
# lowercase identifier, an ISO timestamp. Nothing else from the report is copied.
AI_STATE_PY='
import json, re, sys
ID = re.compile(r"[a-z0-9_]{1,64}")
STAMP = re.compile(r"[0-9T:.+Z-]{10,40}")
try:
    with open(sys.argv[1], "rb") as fh:
        raw = fh.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("too_large")
    report = json.loads(raw)
    readiness = report.get("ai_readiness")
    readiness = readiness if isinstance(readiness, dict) else {}
    providers = {}
    for name in ("llm", "haiku"):
        state = readiness.get(name)
        if not isinstance(state, dict):
            continue
        reason = state.get("reason")
        providers[name] = {
            "status": "ready" if state.get("status") == "ready" else "unavailable",
            "reason": reason if isinstance(reason, str) and ID.fullmatch(reason) else None,
        }
    failed = any(
        isinstance(c, dict)
        and isinstance(c.get("ai_review"), dict)
        and "failed" in [c["ai_review"].get(p) for p in ("llm", "haiku")]
        for c in (report.get("cases") or [])
    )
    stamp = report.get("generated_at")
    print(json.dumps({
        "report_generated_at": stamp if isinstance(stamp, str) and STAMP.fullmatch(stamp) else None,
        "providers": providers,
        "unavailable": [p for p, s in providers.items() if s["status"] != "ready"],
        "call_failed": failed,
    }))
except Exception:
    print("null")
'

ai_state_json() {
  local src="$HARDSHELL_HOME/build/early-warning.json" out
  if [[ -f "$src" && ! -L "$src" ]] && out="$(as_owner python3 -I -c "$AI_STATE_PY" "$src" 2>/dev/null)" && [[ -n "$out" ]]; then
    printf '%s' "$out"
  else
    printf 'null'
  fi
}

# Names (never contents or diffs) of the tracked files that differ from HEAD, so a reader
# without access to the tree can tell what stopped the auto-sync. Capped; untracked files
# are not listed.
DIRTY_FILES_PY='
import json, sys
fields = iter(sys.stdin.buffer.read(1 << 20).split(b"\0"))
names = []
for entry in fields:
    if len(entry) < 4:
        continue
    names.append(entry[3:])
    if b"R" in entry[:2] or b"C" in entry[:2]:
        names.append(next(fields, b""))  # the original path of a rename or copy
print(json.dumps([n.decode("utf-8", "replace")[:200] for n in names if n][:50]))
'

dirty_files_json() {
  local out
  if out="$(set -o pipefail
    as_owner env GIT_OPTIONAL_LOCKS=0 git -C "$HARDSHELL_HOME" status --porcelain -z --untracked-files=no 2>/dev/null |
      python3 -I -c "$DIRTY_FILES_PY" 2>/dev/null)" && [[ -n "$out" ]]; then
    printf '%s' "$out"
  else
    printf 'null'
  fi
}

# The venv receipt, validated field by field (fixed vocabulary only), as one JSON line, and
# on a second line the installed commit (or nothing). Refuses a file not owned by the
# reader's uid 0 (root in production) or a symlink.
WHEEL_INFO_PY='
import json, os, re, stat, sys
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"hardshell-[A-Za-z0-9_.+-]{1,120}[.]whl")
STAMP = re.compile(r"[0-9T:.+Z-]{10,40}")
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
        raise ValueError("untrusted")
    if os.geteuid() == 0 and info.st_uid != 0:
        raise ValueError("untrusted")
    with os.fdopen(fd, "rb") as fh:
        data = json.loads(fh.read(4097)[:4096])
    def pick(key, rx):
        v = data.get(key)
        return v if isinstance(v, str) and rx.fullmatch(v) else None
    out = {
        "wheel": pick("wheel", NAME),
        "wheel_sha256": pick("wheel_sha256", HEX64),
        "git_commit": pick("git_commit", HEX40),
        "installed_at": pick("installed_at", STAMP),
    }
    print(json.dumps(out))
    print(out["git_commit"] or "")
except Exception:
    print("null")
'

# executor_wheel_json <tree commit>: {wheel, wheel_sha256, git_commit, installed_at,
# code_drift, drift_reason}. code_drift is false only when the tree has no change under
# src/ or pyproject.toml since the installed commit; unknown (null) counts as drift for the
# metric, so a venv installed by hand without --source-commit is visible too.
executor_wheel_json() {
  local tree_commit="$1" out base installed="" drift=null reason=null rc
  EXECUTOR_DRIFT=""
  if [[ -e "$WHEEL_INFO" || -L "$WHEEL_INFO" ]]; then
    out="$(python3 -I -c "$WHEEL_INFO_PY" "$WHEEL_INFO" 2>/dev/null)" || out="null"
  else
    out="missing"
  fi
  base="$(printf '%s\n' "$out" | sed -n 1p)"
  installed="$(printf '%s\n' "$out" | sed -n 2p)"
  case "$base" in
    missing) base='{}'; reason='"not_recorded"' ;;
    null | "") base='{}'; reason='"unreadable"' ;;
  esac
  if [[ "$reason" == null && -z "$installed" ]]; then
    reason='"commit_unknown"'
  elif [[ "$reason" == null && -n "$tree_commit" ]]; then
    as_owner env GIT_OPTIONAL_LOCKS=0 git -C "$HARDSHELL_HOME" diff --quiet \
      "$installed" "$tree_commit" -- "${WHEEL_CODE_PATHS[@]}" >/dev/null 2>&1
    rc=$?
    case "$rc" in
      0) drift=false ;;
      1) drift=true; reason='"code_changed"' ;;
      *) reason='"commit_not_in_tree"' ;;
    esac
  fi
  if [[ -n "$tree_commit" ]]; then
    if [[ "$drift" == false ]]; then EXECUTOR_DRIFT=0; else EXECUTOR_DRIFT=1; fi
  fi
  python3 -I -c '
import json, sys
base = json.loads(sys.argv[1]) if sys.argv[1].startswith("{") else {}
base.update(code_drift=json.loads(sys.argv[2]), drift_reason=json.loads(sys.argv[3]))
print(json.dumps(base, sort_keys=True))' "$base" "$drift" "$reason" 2>/dev/null || printf 'null'
}

# push_shared_metrics: PUT hardshell_shared_file_timestamp{file} (the shared copy's mtime,
# which is the source report's mtime) to the Pushgateway job hardshell_share. Runs after every
# watch run, publish or skip, so a copy that stops advancing becomes visible as growing age
# (HardshellSharedStale). Best-effort: a missing URL or a failed push never fails the unit.
push_shared_metrics() {
  local url="${HARDSHELL_PUSHGATEWAY_URL:-}" curl_bin="${HARDSHELL_SHARE_CURL:-curl}"
  local name ts body="" count=0
  [[ -n "$url" ]] || return 0
  if [[ ! "$url" =~ ^https?://[^/[:space:]]+/?$ ]]; then
    log "invalid HARDSHELL_PUSHGATEWAY_URL; not pushing shared file timestamps"
    return 0
  fi
  for name in "${SHARED_NAMES[@]}"; do
    [[ -f "$SHARED_DIR/$name" && ! -L "$SHARED_DIR/$name" ]] || continue
    ts="$(stat -c %Y "$SHARED_DIR/$name" 2>/dev/null)" || continue
    [[ "$ts" =~ ^[0-9]+$ ]] || continue
    body+="hardshell_shared_file_timestamp{file=\"$name\"} $ts"$'\n'
    count=$((count + 1))
  done
  if ((count > 0)); then
    body=$'# HELP hardshell_shared_file_timestamp Unix mtime of a file shared with orca-control\n'$'# TYPE hardshell_shared_file_timestamp gauge\n'"$body"
  fi
  if [[ "$EXECUTOR_DRIFT" == 0 || "$EXECUTOR_DRIFT" == 1 ]]; then
    body+=$'# HELP hardshell_executor_wheel_code_drift 1 when the executor venv code lags the production tree (or is unknown)\n'
    body+=$'# TYPE hardshell_executor_wheel_code_drift gauge\n'
    body+="hardshell_executor_wheel_code_drift $EXECUTOR_DRIFT"$'\n'
    count=$((count + 1))
  fi
  ((count > 0)) || return 0
  if ! printf '%s' "$body" | "$curl_bin" -fsS -m 5 -X PUT \
    -H 'Content-Type: text/plain; version=0.0.4; charset=utf-8' \
    --data-binary @- "${url%/}/metrics/job/hardshell_share" >/dev/null 2>&1; then
    log "push of shared file timestamps to ${url%/} failed; HardshellSharedStale judges the last pushed values"
  fi
  return 0
}

cmd_finish() {
  local decision
  decision="$(share_decision)"
  if [[ "$decision" == publish ]]; then
    cmd_publish
  else
    log "not publishing: watch ended with EXIT_CODE=${EXIT_CODE:-?} EXIT_STATUS=${EXIT_STATUS:-?} (publish only on exit 0, 2, 3)"
  fi
  cmd_status || log "status write failed"
}

cmd_status() {
  local commit="" branch="" dirty="null" dirty_files="null" porcelain now tmp wheel_json
  commit="$(as_owner git -C "$HARDSHELL_HOME" rev-parse HEAD 2>/dev/null)" || commit=""
  [[ "$commit" =~ ^[0-9a-f]{40,64}$ ]] || commit=""
  branch="$(as_owner git -C "$HARDSHELL_HOME" rev-parse --abbrev-ref HEAD 2>/dev/null)" || branch=""
  if [[ -n "$commit" ]]; then
    if porcelain="$(as_owner env GIT_OPTIONAL_LOCKS=0 git -C "$HARDSHELL_HOME" status --porcelain --untracked-files=no 2>/dev/null)"; then
      if [[ -n "$porcelain" ]]; then dirty=true; else dirty=false; fi
      dirty_files="$(dirty_files_json)"
    fi
  fi
  executor_wheel_json "$commit" >"$SHARED_DIR/.executor-wheel.json" 2>/dev/null || true
  wheel_json="$(cat "$SHARED_DIR/.executor-wheel.json" 2>/dev/null)"
  rm -f -- "$SHARED_DIR/.executor-wheel.json"
  [[ "$wheel_json" == \{* ]] || wheel_json=null
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  tmp="$(mktemp "$SHARED_DIR/.version.json.XXXXXX")" || return 1
  {
    printf '{\n'
    printf '  "schema": "hardshell-shared-version/v1",\n'
    printf '  "written_at": "%s",\n' "$now"
    printf '  "source_dir": %s,\n' "$(json_str_or_null "$HARDSHELL_HOME")"
    printf '  "git_commit": %s,\n' "$(json_str_or_null "$commit")"
    printf '  "git_branch": %s,\n' "$(json_str_or_null "$branch")"
    printf '  "git_dirty": %s,\n' "$dirty"
    printf '  "git_dirty_files": %s,\n' "$dirty_files"
    printf '  "watch": {\n'
    printf '    "finished_at": "%s",\n' "$now"
    printf '    "service_result": %s,\n' "$(json_str_or_null "${SERVICE_RESULT:-}")"
    printf '    "exit_code": %s,\n' "$(json_str_or_null "${EXIT_CODE:-}")"
    printf '    "exit_status": %s,\n' "$(json_int_or_str "${EXIT_STATUS:-}")"
    printf '    "share_decision": "%s"\n' "$(share_decision)"
    printf '  },\n'
    # AI readiness from the watch report; exit_status 3 plus providers[].reason tells a
    # reader why AI was down without journal access. null when the report is unreadable.
    printf '  "ai": %s,\n' "$(ai_state_json)"
    # The wheel the jobs, the event core and opsd actually run (not the tree above).
    printf '  "executor_wheel": %s,\n' "$wheel_json"
    printf '  "shared_files": {\n'
    printf '    "early-warning.json": %s,\n' "$(json_str_or_null "$(file_mtime "$SHARED_DIR/early-warning.json")")"
    printf '    "daily-latest.json": %s,\n' "$(json_str_or_null "$(file_mtime "$SHARED_DIR/daily-latest.json")")"
    printf '    "weekly-latest.json": %s,\n' "$(json_str_or_null "$(file_mtime "$SHARED_DIR/weekly-latest.json")")"
    printf '    "daily-delta-latest.json": %s,\n' "$(json_str_or_null "$(file_mtime "$SHARED_DIR/daily-delta-latest.json")")"
    printf '    "daily-clusters-latest.json": %s\n' "$(json_str_or_null "$(file_mtime "$SHARED_DIR/daily-clusters-latest.json")")"
    printf '  },\n'
    printf '  "report_sources": {\n'
    printf '    "daily": %s,\n' "$(json_str_or_null "$(cat "$SHARED_DIR/.daily-source" 2>/dev/null)")"
    printf '    "weekly": %s\n' "$(json_str_or_null "$(cat "$SHARED_DIR/.weekly-source" 2>/dev/null)")"
    printf '  },\n'
    printf '  "share_results": {\n'
    local i last=$((${#SHARED_NAMES[@]} - 1))
    for i in "${!SHARED_NAMES[@]}"; do
      printf '    "%s": %s' "${SHARED_NAMES[$i]}" "$(share_result_json "${SHARED_NAMES[$i]}")"
      if [[ "$i" -lt "$last" ]]; then printf ',\n'; else printf '\n'; fi
    done
    printf '  }\n'
    printf '}\n'
  } >"$tmp"
  chmod 0640 "$tmp"
  if is_root; then chown "root:$SHARED_GROUP" "$tmp"; fi
  mv -f -- "$tmp" "$SHARED_DIR/version.json" || return 1
  push_shared_metrics
}

main() {
  if [[ ! -d "$SHARED_DIR" || -L "$SHARED_DIR" ]]; then
    log "shared dir $SHARED_DIR missing; run operations/grant-orca-readonly.sh"
    exit 0
  fi
  case "${1:-}" in
    finish) cmd_finish ;;
    publish) cmd_publish ;;
    status) cmd_status || log "status write failed" ;;
    *)
      echo "usage: $0 {finish|publish|status}" >&2
      exit 64
      ;;
  esac
  exit 0
}

main "$@"
