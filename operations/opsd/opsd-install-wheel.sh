#!/usr/bin/env bash
# opsd-install-wheel: rebuild the root-owned executor venv from the production tree.
#
# Run by hardshell-opsd as root for the verb `install-wheel` (no arguments; Tier 0 PR, owner
# review). Installed root:root 0755 as /usr/local/libexec/hardshell/opsd-install-wheel by
# operations/install-hardshell-opsd.sh. Design: docs/ops/ops-request-queue.md (install-wheel).
#
# Why: hardshell-auto-sync fast-forwards /home/shugo/hardshell, but jobs, the event core and
# opsd run the sha256-pinned wheel in /opt/hardshell-executor/venv. Without this verb merged
# fixes stayed undeployed until the owner rebuilt the wheel by hand.
#
# Stages (only the first is reachable from a request; the others are started by this
# script, as the installed root-owned copy, inside systemd transient units):
#   (no argument)        inside the opsd sandbox. Runs `--stage deploy` in a transient unit
#                        and waits for it; on success schedules `--stage restart-opsd` in
#                        another transient unit that starts only after this opsd run ended.
#                        It runs nothing as the tree owner itself: inside opsd (NoNewPrivileges
#                        + RestrictSUIDSGID) setpriv fails with EPERM (see opsd-runner-prune).
#   --stage deploy       root, outside the opsd sandbox (it must write /opt and units), no IP
#                        network. Checks the tree as its owner (setpriv): on branch main, no
#                        tracked change, HEAD contained in origin/main; refuses otherwise.
#                        Exports that commit C with
#                        `git archive` into a root-owned dir, runs `--stage build` as the tree
#                        owner in a sandboxed transient unit, copies the wheel to a root-owned
#                        file and hashes it, runs install-hardshell-executor.sh (from the
#                        exported commit) with --dry-run, then for real, smoke-tests the venv,
#                        keeps the wheel for rollback, then runs one hardshell-events tick.
#                        Dependencies: root exports uv.lock of the same commit into hash-pinned
#                        requirements (operations/opsd/uv-lock-export.py, wheels only); the
#                        build unit downloads exactly those files; root installs them with
#                        --no-index --require-hashes before the wheel (--no-deps). Nothing is
#                        resolved from an index, so the venv matches uv.lock.
#   --stage build W      the tree owner (never root), ProtectSystem=strict, writable: W/out
#                        only, network for PyPI. Downloads the hash-pinned build backend
#                        (operations/opsd/install-wheel-build-requirements.txt of the same
#                        commit) and the runtime dependency wheels root exported from uv.lock,
#                        then builds the wheel offline from W/src.
#   --stage restart-opsd root. Waits until hardshell-opsd.service is not running (the run that
#                        asked has written its result), then starts it once with the new code
#                        if the queue is enabled.
#
# Output: progress lines, then one final line `REPORT {json}` (git_commit, wheel_sha256,
# wheel, events_tick, opsd_restart, ...). Nothing from the tree but the commit id is echoed.
# Exit: 0 installed, 1 build/install/smoke failed (see stage), 2 refused (tree state),
# 3 could not start a transient unit.
#
# Test seams (never set in the unit; the runner scrubs the environment): OPSD_TREE,
# OPSD_IW_STATE, OPSD_IW_SELF, OPSD_IW_PYTHON, OPSD_IW_VENV, OPSD_SYSTEMD_RUN,
# OPSD_SYSTEMCTL, OPSD_JQ, OPSD_SLEEP, OPSD_IW_WAIT_SECONDS.
# jq filters are single-quoted on purpose ($vars are jq variables, not shell); cleanup runs
# from the EXIT trap.
# shellcheck disable=SC2016,SC2317
set -uo pipefail
umask 022

TREE="${OPSD_TREE:-/home/shugo/hardshell}"
STATE="${OPSD_IW_STATE:-/var/lib/hardshell-install-wheel}"
SELF="${OPSD_IW_SELF:-/usr/local/libexec/hardshell/opsd-install-wheel}"
VENV="${OPSD_IW_VENV:-/opt/hardshell-executor/venv}"
PY="${OPSD_IW_PYTHON:-$VENV/bin/python}"
SYSTEMD_RUN="${OPSD_SYSTEMD_RUN:-/usr/bin/systemd-run}"
SYSTEMCTL="${OPSD_SYSTEMCTL:-/usr/bin/systemctl}"
JQ="${OPSD_JQ:-/usr/bin/jq}"
SLEEP="${OPSD_SLEEP:-sleep}"
OPSD_WAIT_SECONDS="${OPSD_IW_WAIT_SECONDS:-2700}" # opsd run budget 2400 s + margin
BRANCH=main
UPSTREAM=refs/remotes/origin/main
BUILD_REQS=operations/opsd/install-wheel-build-requirements.txt
INSTALLER=operations/install-hardshell-executor.sh
LOCK_EXPORT=operations/opsd/uv-lock-export.py
KEEP_WHEELS=3
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH LANG=C.UTF-8

say() { printf '%s\n' "$*"; }
is_root() { [[ "$(id -u)" -eq 0 ]]; }

# json_report <prefix> <ok> <stage> <extra json object>
json_report() {
  printf '%s %s\n' "$1" "$("$JQ" -cn --argjson ok "$2" --arg s "$3" --argjson x "$4" \
    '{verb: "install-wheel", ok: $ok, stage: $s} + $x')"
}

OWNER=""
owner_of_tree() {
  OWNER="$(stat -c %U -- "$TREE" 2>/dev/null)" || OWNER=""
}

# Run a command as the tree owner (git refuses a tree owned by someone else, and root must
# never execute or trust anything from it). No-op when not root (tests).
as_owner() {
  if is_root; then
    local home
    home="$(getent passwd "$OWNER" | cut -d: -f6)"
    setpriv --reuid="$OWNER" --regid="$OWNER" --init-groups -- \
      env -i PATH="$PATH" HOME="${home:-/nonexistent}" LANG=C.UTF-8 GIT_OPTIONAL_LOCKS=0 "$@"
  else
    env GIT_OPTIONAL_LOCKS=0 "$@"
  fi
}

# Sets COMMIT, or prints `refused: <reason>` and returns 1 (REASON set).
COMMIT=""
REASON=""
check_tree() {
  local branch porcelain
  owner_of_tree
  if [[ ! -d "$TREE/.git" || -L "$TREE" || -z "$OWNER" ]]; then
    REASON=tree_missing
  elif is_root && [[ "$OWNER" == root ]]; then
    REASON=tree_owned_by_root
  elif ! branch="$(as_owner git -C "$TREE" symbolic-ref --quiet --short HEAD 2>/dev/null)" \
    || [[ "$branch" != "$BRANCH" ]]; then
    REASON=not_on_main
  elif ! porcelain="$(as_owner git -C "$TREE" status --porcelain --untracked-files=no 2>/dev/null)"; then
    REASON=git_status_failed
  elif [[ -n "$porcelain" ]]; then
    REASON=tree_dirty
  elif ! COMMIT="$(as_owner git -C "$TREE" rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null)" \
    || [[ ! "$COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
    COMMIT=""
    REASON=no_head
  elif ! as_owner git -C "$TREE" merge-base --is-ancestor "$COMMIT" "$UPSTREAM" 2>/dev/null; then
    REASON=head_not_on_origin_main
  else
    return 0
  fi
  say "refused: $REASON"
  return 1
}

# ------------------------------------------------------------------ request (opsd sandbox)
stage_request() {
  local stamp out rc deploy commit restart=not_scheduled
  stamp="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  # The deploy unit gets no IP network (installing a local wheel needs none) and is bounded
  # below the verb timeout (900 s), so opsd never kills a half-finished install. No
  # NoNewPrivileges: it switches to the tree owner with setpriv for every git command.
  out="$("$SYSTEMD_RUN" --wait --pipe --collect --quiet --service-type=exec \
    --unit="hardshell-install-wheel-$stamp" \
    -p RuntimeMaxSec=840 -p IPAddressDeny=any \
    -p ProtectHome=read-only -p PrivateDevices=yes \
    -- "$SELF" --stage deploy 2>&1)"
  rc=$?
  # Pass the progress through; keep only the deploy's DEPLOY line for the report.
  printf '%s\n' "$out" | grep -v '^DEPLOY ' | tail -n 40
  deploy="$(printf '%s\n' "$out" | sed -n 's/^DEPLOY //p' | tail -n 1)"
  if [[ -z "$deploy" ]] || ! "$JQ" -e 'type == "object"' >/dev/null 2>&1 <<<"$deploy"; then
    say "deploy unit did not report (systemd-run exit $rc)"
    json_report REPORT false unit_failed "$("$JQ" -cn --argjson rc "$rc" \
      '{git_commit: null, systemd_run_exit: $rc}')"
    return 3
  fi
  commit="$("$JQ" -r '.git_commit // empty' <<<"$deploy")"
  if [[ "$("$JQ" -r '.stage' <<<"$deploy")" == refused ]]; then
    printf 'REPORT %s\n' "$("$JQ" -c '. + {opsd_restart: "not_scheduled"}' <<<"$deploy")"
    return 2
  fi
  [[ -n "$commit" ]] && say "deployed commit: $commit"
  if [[ "$rc" -eq 0 && "$("$JQ" -r '.ok' <<<"$deploy")" == true ]]; then
    # opsd is a oneshot and this very run is the one that asked: it must write the result
    # first, so the start happens from another unit after this run has ended.
    if "$SYSTEMD_RUN" --no-block --collect --quiet --service-type=exec \
      --unit="hardshell-install-wheel-restart-$stamp" \
      -p RuntimeMaxSec=3000 -p IPAddressDeny=any -p NoNewPrivileges=yes \
      -- "$SELF" --stage restart-opsd >/dev/null 2>&1; then
      restart=scheduled
    else
      restart=schedule_failed
    fi
    printf 'REPORT %s\n' "$("$JQ" -c --arg r "$restart" '. + {opsd_restart: $r}' <<<"$deploy")"
    [[ "$restart" == scheduled ]] && return 0
    return 1
  fi
  printf 'REPORT %s\n' "$("$JQ" -c '. + {ok: false, opsd_restart: "not_scheduled"}' <<<"$deploy")"
  return 1
}

# ------------------------------------------------------------------ deploy (root, transient)
WORK=""
cleanup() { [[ -n "$WORK" && -d "$WORK" ]] && rm -rf -- "$WORK"; }

# deploy_fail <stage> [extra json object]: the deploy's DEPLOY line for a failure.
WANT=""
deploy_fail() {
  local extra="${2:-}"
  [[ -n "$extra" ]] || extra='{}'
  json_report DEPLOY false "$1" "$("$JQ" -cn --arg c "$WANT" --argjson x "$extra" \
    '{git_commit: $c} + $x')"
  return 1
}

stage_deploy() {
  local want fields wheels name pkg sha events dep deps_sha deps_count
  if ! check_tree; then
    json_report DEPLOY false refused "$("$JQ" -cn --arg r "$REASON" --arg c "$COMMIT" \
      '{reason: $r, git_commit: (if $c == "" then null else $c end)}')"
    return 2
  fi
  # From here on only this commit is used (git archive of the sha, not of HEAD), so a later
  # move of the tree cannot change what is built.
  want="$COMMIT"
  WANT="$want"
  say "tree: $BRANCH at $want, clean, contained in origin/main"
  install -d -m 0755 "$STATE" "$STATE/wheels" || { deploy_fail state_dir; return 1; }
  chmod 0700 "$STATE/wheels"
  WORK="$(mktemp -d "$STATE/work.XXXXXX")" || { deploy_fail state_dir; return 1; }
  trap cleanup EXIT
  chmod 0755 "$WORK"
  if ! mkdir -m 0755 "$WORK/src" "$WORK/out" || ! mkdir -m 0700 "$WORK/pkg"; then
    deploy_fail state_dir
    return 1
  fi

  # 1. Export exactly the commit (tracked content only, no untracked file can slip in) and
  #    unpack it root-owned, so nothing run as root below can be changed by the tree owner.
  say "export: git archive $want"
  if ! as_owner git -C "$TREE" archive --format=tar "$want" >"$WORK/src.tar" \
    || ! tar -x --no-same-owner --no-same-permissions -C "$WORK/src" -f "$WORK/src.tar"; then
    deploy_fail export_failed
    return 1
  fi
  rm -f -- "$WORK/src.tar"
  chmod -R u+rwX,go+rX,go-w "$WORK/src"
  if [[ ! -f "$WORK/src/$INSTALLER" || ! -f "$WORK/src/$BUILD_REQS" \
    || ! -f "$WORK/src/$LOCK_EXPORT" || ! -f "$WORK/src/uv.lock" ]]; then
    deploy_fail export_incomplete
    return 1
  fi
  # Runtime dependencies: exported by root from the commit's uv.lock (hash-pinned wheels).
  # The build unit only downloads them; pip checks every file against these hashes.
  say "deps: export uv.lock (runtime, wheels only, sha256-pinned)"
  if ! "$PY" -I "$WORK/src/$LOCK_EXPORT" "$WORK/src/uv.lock" >"$WORK/requirements.txt"; then
    deploy_fail deps_export_failed
    return 1
  fi
  chmod 0644 "$WORK/requirements.txt"
  if is_root; then chown -- "$OWNER:" "$WORK/out"; fi

  # 2. Build as the tree owner in a sandbox: it can write $WORK/out and nothing else.
  say "build: as $OWNER (hash-pinned build backend, offline wheel build)"
  if is_root; then
    if ! "$SYSTEMD_RUN" --wait --pipe --collect --quiet --service-type=exec \
      --unit="hardshell-install-wheel-build-$(basename "$WORK")" \
      -p User="$OWNER" -p RuntimeMaxSec=300 -p NoNewPrivileges=yes \
      -p ProtectSystem=strict -p ProtectHome=read-only -p PrivateTmp=yes -p PrivateDevices=yes \
      -p ReadWritePaths="$WORK/out" -p CPUQuota=100% -p MemoryMax=1G \
      -- "$SELF" --stage build "$WORK" 2>&1 | tail -n 15; then
      deploy_fail build_failed
      return 1
    fi
  elif ! stage_build "$WORK" 2>&1 | tail -n 15; then
    deploy_fail build_failed
    return 1
  fi

  # 3. Take the wheel into a root-owned file and hash that copy (what is installed).
  wheels=()
  for name in "$WORK/out/dist"/hardshell-*.whl; do
    [[ -f "$name" && ! -L "$name" ]] && wheels+=("$name")
  done
  if [[ "${#wheels[@]}" -ne 1 ]]; then
    deploy_fail build_failed "$("$JQ" -cn --argjson n "${#wheels[@]}" '{wheels_found: $n}')"
    return 1
  fi
  name="$(basename -- "${wheels[0]}")"
  [[ "$name" =~ ^hardshell-[A-Za-z0-9_.+-]+\.whl$ ]] || { deploy_fail build_failed; return 1; }
  pkg="$WORK/pkg/$name"
  install -m 0644 -- "${wheels[0]}" "$pkg" || { deploy_fail build_failed; return 1; }
  sha="$(sha256sum -- "$pkg" | cut -d' ' -f1)"
  # Dependency wheels into a root-owned dir (regular *.whl only); pip verifies the hashes.
  mkdir -m 0755 "$WORK/pkg/deps" || { deploy_fail build_failed; return 1; }
  for dep in "$WORK/out/deps"/*.whl; do
    [[ -f "$dep" && ! -L "$dep" ]] || continue
    install -m 0644 -- "$dep" "$WORK/pkg/deps/" || { deploy_fail build_failed; return 1; }
  done
  install -m 0644 -- "$WORK/requirements.txt" "$WORK/pkg/requirements.txt"
  deps_sha="$(sha256sum -- "$WORK/pkg/requirements.txt" | cut -d' ' -f1)"
  deps_count="$(grep -c '==' "$WORK/pkg/requirements.txt")"
  fields="$("$JQ" -cn --arg c "$want" --arg w "$name" --arg s "$sha" --arg d "$deps_sha" \
    --argjson n "$deps_count" \
    '{git_commit: $c, wheel: $w, wheel_sha256: $s, deps_sha256: $d, deps_pinned: $n}')"
  say "wheel: $name sha256 $sha; $deps_count pinned dependencies"

  # 4. The reviewed installer of the same commit: dry-run first, then the real install.
  say "install: dry-run"
  if ! "$WORK/src/$INSTALLER" --dry-run --wheel "$pkg" --wheel-sha256 "$sha" \
    --source-commit "$want" --deps-requirements "$WORK/pkg/requirements.txt" \
    --deps-dir "$WORK/pkg/deps" 2>&1 | tail -n 5; then
    json_report DEPLOY false dry_run_failed "$fields"
    return 1
  fi
  say "install: apply"
  if ! "$WORK/src/$INSTALLER" --wheel "$pkg" --wheel-sha256 "$sha" \
    --source-commit "$want" --deps-requirements "$WORK/pkg/requirements.txt" \
    --deps-dir "$WORK/pkg/deps" 2>&1 | tail -n 5; then
    json_report DEPLOY false install_failed "$fields"
    return 1
  fi
  if ! "$PY" -I -c 'import hardshell.cli, hardshell.opsq.runner, hardshell.eventcore.core' \
    || ! "$VENV/bin/hardshell" --help >/dev/null 2>&1; then
    say "smoke test failed: roll back with a kept wheel (docs/ops/ops-request-queue.md)"
    json_report DEPLOY false smoke_failed "$fields"
    return 1
  fi

  # 5. Keep the installed wheel for a manual rollback (the newest $KEEP_WHEELS), under its own
  #    sha256 directory: pip refuses a wheel whose file name was changed.
  if install -d -m 0700 "$STATE/wheels/$sha" \
    && install -m 0600 -- "$pkg" "$STATE/wheels/$sha/$name"; then
    touch "$STATE/wheels/$sha"
  else
    say "warning: could not keep $name for rollback"
  fi
  find "$STATE/wheels" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended \
    -regex '.*/[0-9a-f]{64}' -printf '%T@ %p\n' \
    | sort -rn | tail -n +$((KEEP_WHEELS + 1)) | cut -d' ' -f2- | xargs -r rm -rf --

  # 6. hardshell-events is a oneshot driven by its timer: let a running tick finish (never
  #    cut it), then run one tick on the new code. Only when the owner enabled the timer.
  events="$(events_tick)"
  fields="$("$JQ" -c --arg e "$events" --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '. + {installed_at: $t, events_tick: $e}' <<<"$fields")"
  printf '%s\n' "$fields" >"$STATE/last.json.tmp" && mv -f -- "$STATE/last.json.tmp" "$STATE/last.json"
  json_report DEPLOY true installed "$fields"
}

# wait_inactive <unit> <seconds>: 0 once the unit is not running, 1 on timeout.
wait_inactive() {
  local waited=0
  while :; do
    case "$("$SYSTEMCTL" is-active "$1" 2>/dev/null)" in
      active | activating | deactivating | reloading) ;;
      *) return 0 ;;
    esac
    ((waited >= $2)) && return 1
    "$SLEEP" 5
    waited=$((waited + 5))
  done
}

events_tick() {
  if ! "$SYSTEMCTL" is-enabled --quiet hardshell-events.timer 2>/dev/null; then
    echo skipped_timer_disabled
  elif ! wait_inactive hardshell-events.service 120; then
    echo busy
  elif timeout 150 "$SYSTEMCTL" start hardshell-events.service >/dev/null 2>&1; then
    echo ok
  else
    echo failed
  fi
}

# ------------------------------------------------------------------ build (tree owner)
stage_build() {
  local work="$1"
  if is_root; then say "build: refusing to run as root"; return 1; fi
  [[ -d "$work/src" && -d "$work/out" && -f "$work/requirements.txt" ]] \
    || { say "build: no work dir"; return 1; }
  # Only the pinned, hashed build backend wheels; then the build itself never touches an index.
  "$PY" -I -m pip download --quiet --no-cache-dir --disable-pip-version-check \
    --require-hashes --only-binary=:all: --no-deps \
    --dest "$work/out/wheelhouse" -r "$work/src/$BUILD_REQS" || return 1
  "$PY" -I -m pip download --quiet --no-cache-dir --disable-pip-version-check \
    --require-hashes --only-binary=:all: --no-deps \
    --dest "$work/out/deps" -r "$work/requirements.txt" || return 1
  HOME="$work/out" PIP_NO_INDEX=1 PIP_FIND_LINKS="$work/out/wheelhouse" \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \
    "$PY" -I -m pip wheel --quiet --no-deps --no-index --find-links "$work/out/wheelhouse" \
    --wheel-dir "$work/out/dist" "$work/src" || return 1
}

# ------------------------------------------------------------------ restart-opsd (root)
stage_restart_opsd() {
  local result
  if ! "$SYSTEMCTL" is-enabled --quiet hardshell-opsd.path 2>/dev/null \
    && ! "$SYSTEMCTL" is-enabled --quiet hardshell-opsd.timer 2>/dev/null; then
    result=skipped_queue_disabled
  elif ! wait_inactive hardshell-opsd.service "$OPSD_WAIT_SECONDS"; then
    result=busy
  elif "$SYSTEMCTL" start --no-block hardshell-opsd.service >/dev/null 2>&1; then
    result=started
  else
    result=failed
  fi
  say "opsd restart: $result"
  if [[ -d "$STATE" ]]; then
    printf '{"opsd_restart": "%s", "at": "%s"}\n' "$result" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      >"$STATE/last-opsd-restart.json"
  fi
  [[ "$result" == started || "$result" == skipped_queue_disabled ]]
}

# ------------------------------------------------------------------ main
if (($# == 0)); then
  stage_request
  exit $?
fi
if [[ "${1:-}" != --stage ]]; then
  say "refused: install-wheel takes no arguments"
  json_report REPORT false refused '{"reason": "arguments_not_allowed"}'
  exit 2
fi
case "${2:-}:$#" in
  deploy:2) stage_deploy; exit $? ;;
  build:3) stage_build "$3"; exit $? ;;
  restart-opsd:2) stage_restart_opsd; exit $? ;;
  *) say "refused: unknown stage"; exit 64 ;;
esac
