# HCAP G2 — Hardened Executor Daemon

Status: design + slice 1 (daemon skeleton, dry-run only). Refs #23 (with #25 folded in).
Related: #26 (resource leases / TOCTOU), #27 (independent attestation).
Builds on: [executor-security-contract-v0.2.md](executor-security-contract-v0.2.md),
[control-adapter-protocol.md](control-adapter-protocol.md).

HCAP v0.2 has a signed, bounded **in-process** executor (`BoundedExecutor`). G2 moves
it into a separate, sandboxed system service so that nothing that runs as `shugo`
(Hardshell Core, AI agents, the Coolify read-only adapter, Orca workers) can hold a
write credential or call a write handler directly. The only path to a provider
mutation is: a plan signed by two independent keys, sent over a local socket,
verified by a process those callers cannot modify.

Slice 1 ships the daemon with **apply off**. Nothing in this PR is installed on the
host.

## 1. Threat model

Assets: the Coolify write token, the replay ledger, the trust root (policy +
public keys), the audit trail, and the integrity of production apps that Coolify
manages.

| Adversary / failure | Capability assumed | Mitigation in this design |
| --- | --- | --- |
| Compromised or confused AI agent running as `shugo` | Arbitrary code as `shugo`. `shugo` is not a socket client (only `hardshell-broker` is), so it cannot connect at all | Cannot connect: `shugo` is neither in `hardshell-exec-clients` nor on the peer allowlist. Even through the broker it cannot sign: plan and approval keys are not on the host as `shugo`-readable files. The executor checks both signatures, an exact local allowlist and fresh evidence. Rate limit and apply quota cap the damage from a flood. Dry-run leaks only accept/deny. |
| Prompt-injected planner produces a hostile plan | Controls plan content | Signatures cover every field. `extra=forbid`. Exact operation, resource and parameter allowlist. No shell, no generic HTTP. |
| Replay of a captured valid plan | Has an old signed plan | Durable nonce + plan_id claim before side effects; short plan lifetime (≤300s); evidence digest must still match. |
| Local user who is not a client | Shell on the VPS as another uid | Socket is 0660 and owned by group `hardshell-exec-clients`. The kernel reports the peer's uid and gid (SO_PEERCRED), which must be on an explicit allowlist. The daemon reads nothing from a peer that is not allowed. |
| Tampering with executor code or config | Write access as `shugo` | Code lives in root-owned `/opt/hardshell-executor/venv`, installed from a sha256-pinned wheel. Config and policy are root-owned, not group- or world-writable, and opened with O_NOFOLLOW. The policy can also be pinned by sha256. `ProtectHome=yes`, so `/home/shugo/hardshell` is not even visible. |
| Executor process compromise (RCE in daemon) | Code exec as `hardshell-exec` | No capabilities, NoNewPrivileges, seccomp `@system-service` minus privileged sets, no docker.sock (InaccessiblePaths), IP egress only to localhost (+ explicit Coolify peer). Worst case: it holds the scoped Coolify token, so it can deploy or restart enrolled apps. That is why the token scope matters (§8). |
| Network partition / slow Coolify | Requests hang or reset mid-flight | Observation timeout means deny with nothing claimed. A write timeout or ambiguous error means **UNKNOWN**, never success; the ledger keeps the claim and the daemon latches against more applies. |
| Disk full / ledger or audit unavailable | I/O errors | Ledger error before the claim means deny. Audit failure before the effect means deny. Ledger or audit failure after the effect means UNKNOWN plus `audit_degraded`. |
| Operator wants everything to stop now | — | Kill switch: `hardshell-ops.STOP` or the executor's own `STOP` denies every request, checked on arrival and again under the execution lock. |
| Root / Docker daemon compromise | Full host | **Out of scope.** Root can subvert any local verifier. Independent attestation is #27, and off-host audit (§6) limits silent rewriting. |

Non-goals for G2: serialization of *different* plans on the same resource across
nodes (#26), TPM/IMA attestation (#27), rollback (Coolify adapter has
`supports_rollback=False`).

## 2. Process model

- **Identity:** system user `hardshell-exec` (sysusers, nologin, no home). Client
  group `hardshell-exec-clients` is separate. Its only member is the dedicated,
  non-login system user `hardshell-broker` (same sysusers file), which is the only
  identity allowed on the socket (decided by Shugo). Human login users, including
  `shugo`, are **not** allowed: they are never added to `hardshell-exec-clients` or
  to the peer allowlist, and they reach the executor only through the broker.
- **Code:** `/opt/hardshell-executor/venv`, root:root, built from a wheel whose
  sha256 the operator passes to the install script. The daemon cannot modify its
  own code.
- **Units:** `operations/systemd/hardshell-executor.socket` (socket activation, see
  §3) and `operations/systemd/hardshell-executor.service` (`Type=simple`,
  `Requires=`/`After=hardshell-executor.socket`,
  `ExecStart=… hardshell executor serve --require-socket-activation --config /etc/hardshell-executor/executor.json`).
  Sandboxing:
  `NoNewPrivileges=yes`, `CapabilityBoundingSet=` (empty — no capability is
  needed: the socket comes from systemd, loopback HTTP), `AmbientCapabilities=`,
  `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
  `PrivateIPC=yes`, `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`,
  `ProtectProc=invisible`, `RestrictNamespaces=yes`, `RestrictSUIDSGID=yes`,
  `LockPersonality`, `MemoryDenyWriteExecute`,
  `SystemCallFilter=@system-service ~@privileged @resources @mount @debug …`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `IPAddressDeny=any` +
  `IPAddressAllow=localhost`, `InaccessiblePaths=` docker.sock/containerd,
  `CPUQuota=20%`, `MemoryMax=256M`, `TasksMax=32`.
  The executor itself still forks `openssl` for Ed25519 verification (same as v0.2).
  Moving verification in-process would allow `ExecPaths=`/`NoExecPaths=/` lockdown;
  listed as a follow-up.
- **Exit codes:** 78 = refused to start on trust configuration or on a listening
  socket with the wrong owner, group or mode (`RestartPreventExitStatus=78`, so no
  restart loop). Socket checks run inside the event loop and are mapped to 78 too;
  previously they escaped as a plain exit 1, which `Restart=on-failure` retried
  every 10 s. Because the socket unit would re-trigger a refusing daemon on the next
  connection, the service also has `StartLimitBurst=3` per 300 s; after that systemd
  marks it failed until an operator runs `systemctl reset-failed`.
- **Shutdown:** SIGTERM closes the listener, waits for an in-flight apply (bounded by
  `handler_timeout_seconds` < `TimeoutStopSec=45s`). If killed mid-apply, the ledger
  row stays `claimed`, which reconciles as UNKNOWN.

Installation is root-level, so per the ops rules only Shugo or あらもと (via
`/usr/local/sbin/hardshell-ops`) run `operations/install-hardshell-executor.sh`.
It supports `--dry-run`. It never enables or starts the unit, never writes trust
roots or credentials, and never sets `apply_enabled`.

## 3. IPC

- Unix stream socket `/run/hardshell-executor/executor.sock`, socket 0660, owner
  `hardshell-exec`, group `socket_group` = `hardshell-exec-clients`. TCP is not
  offered; remote callers (Solo Guardian broker) relay through a local client.
- **Socket activation (systemd):** `hardshell-executor.socket` creates the socket
  with `SocketUser=hardshell-exec`, `SocketGroup=hardshell-exec-clients`,
  `SocketMode=0660`, `RemoveOnStop=yes`, and its directory root-owned 0755
  (`DirectoryMode=`; the service has no `RuntimeDirectory=`, so a service restart
  never deletes the listening socket). The daemon reads `LISTEN_PID`/`LISTEN_FDS`
  itself (`sd_listen_fds` semantics, no libsystemd dependency) and accepts exactly
  one fd: a listening `AF_UNIX` stream socket bound to `socket_path`. It then
  checks the path's owner (= its own uid), group (= `socket_group`) and mode (0660)
  and exits 78 on any mismatch. Malformed or foreign `LISTEN_*` values are refused,
  not ignored, and `--require-socket-activation` (set in the shipped unit) refuses
  to start when no socket was passed. There is no silent fallback to a
  self-created socket.
- **Why not chown in the daemon:** the unit's `SystemCallFilter=~@privileged`
  includes `@chown`, so `chown(2)` returns EPERM. The daemon also no longer needs
  `SupplementaryGroups=hardshell-exec-clients`; it is not a client of itself.
- **Self-created socket (dev/non-systemd only):** without `LISTEN_FDS` the daemon
  binds the socket itself (umask 0117), chgrps it to `socket_group` if needed,
  chmods 0660, then runs the same owner/group/mode check; on failure it removes the
  socket and refuses (no stale socket for a later start).
- **Peer check first:** `SO_PEERCRED` → (pid, uid, gid). Allowed iff uid ∈
  `allowed_peer_uids` or gid ∈ `allowed_peer_gids`. Both default to empty. In
  addition, `allowed_peer_users` (default `["hardshell-broker"]`) is resolved to
  uids by name once at start and added to the uid allowlist; a name that does not
  exist, or resolves to root, adds nothing, so a host without the broker user
  denies everyone (fail closed). A broker user created later needs a daemon
  restart. The resolved allowlist is recorded in the `daemon.start` audit record.
  The daemon reads no bytes from an unauthorized peer; the
  rejection is audited with the peer's pid, uid and gid.
- **Framing:** one request per connection: one JSON line (≤ `max_request_bytes`,
  default 16 KiB, read timeout 5 s), one JSON line response.
- **Envelope** (`hardshell.executor-ipc/v1`, `extra=forbid`):
  `{"schema_version", "mode": "dry_run"|"apply", "request": SignedExecutorPlan}`.
- **Response:** `{"schema_version", "request_id", "decision", "reason", "receipt"}`,
  where `decision` ∈ `dry_run_ok | accepted | unknown | denied`. Reasons are fixed
  strings and never echo exception text from providers.
- **How plans arrive:** Hardshell Core (or the Solo Guardian broker) builds an
  `AuthorizedPlan` from a ChangePlan, gets it signed by the plan key and then
  independently by the approval authority, and submits it with
  `hardshell executor submit plan.json [--apply]`. The executor never fetches plans
  and never contacts the signer.

Evaluation order (`ExecutorDaemon.handle`): peer → kill switch → size → request
rate → parse → apply flag → [execution lock] → (apply) kill switch again, UNKNOWN
latch, durable quota, replay pre-check, audit intent → `BoundedExecutor` (observe
fresh evidence → verify → claim → handler) → receipt.

## 4. Trust bootstrap and key custody

- **Trust root:** `/etc/hardshell-executor/policy.json` (`ExecutorLocalPolicy`):
  tenant/environment/executor IDs, the Business policy digest, the allowed
  operations with exact resource IDs and parameter values, and the trusted Ed25519
  public keys with role and validity window. root:root 0644. The daemon refuses
  symlinks, non-root owners and group/world-writable files.
  `policy_sha256` in `executor.json` optionally pins the exact bytes. To change the
  policy, root must edit two files, and the daemon refuses to start on a mismatch.
- **Out-of-band path:** the operator obtains the public keys and policy bundle
  from Business over a channel the VPS agents do not control (e.g. Shugo's laptop →
  `scp` to a root-only staging path → `install -o root -m 0644`), compares the
  fingerprints against a second channel, then pins the digest. Nothing on the host
  as `shugo` ever writes these files. Private keys are never on the VPS: the plan key
  is held by the planner (Business/Core signing service) and the approval key by the
  approval authority (Solo Guardian 1-tap approval, i.e. Shugo's device).
- **Rotation:** add the new key with a `valid_from` in the future and an overlapping
  window, then install the policy, update the pin and restart. Remove the old key after
  its `valid_until`. The policy is loaded only at start, so there is no hot reload
  and no half-applied state.
- **Revocation (emergency):** (1) `touch /etc/hardshell-executor/STOP` (immediate),
  (2) set `"revoked": true` on the key or remove it, (3) update the pin and restart,
  (4) remove STOP. Plans signed by the revoked key are then denied even if still
  within their lifetime.
- **Credentials:** the Coolify tokens come in as systemd credentials
  (`LoadCredential=` drop-in, source `/etc/hardshell-executor/credentials/*` 0600 root).
  They never appear in `Environment=`, argv or the audit log. The write token is not
  even read unless `apply_enabled` is true.

## 5. Replay ledger

`/var/lib/hardshell-executor/ledger/replay.sqlite3`, parent directories 0700
`hardshell-exec`, file 0600, WAL + `synchronous=FULL` (existing
`PersistentReplayStore`). The daemon additionally uses it for:

- `is_consumed()` for dry-run and pre-apply duplicate checks (an unreadable ledger
  counts as consumed);
- `claims_since()` for the **durable apply quota** (default 4/hour, 12/day), which
  survives restarts.

The `UNKNOWN.latch` file sits next to it in `/var/lib/hardshell-executor`.

## 6. Audit forwarding

- **Local:** `/var/log/hardshell-executor/audit.jsonl` holds one JSON record per
  decision, plus `apply.intent` (written *before* the claim) and `daemon.start` /
  `daemon.stop`. Each record carries `prev` and `hash` (SHA-256 over canonical
  JSON), forming a hash chain; `hardshell executor audit-verify` checks it. The
  install script sets `chattr +a` so the daemon can append but not rewrite. The
  daemon refuses to start if the chain tail is corrupt.
- **Contents:** request id, peer pid/uid/gid, mode, decision, reason, plan id,
  nonce, operation, resource, approval id, key ids, and the receipt status and
  change ids. No tokens and no parameters beyond what is in the plan.
- **Metric:** if `pushgateway_url` is set, every decision schedules a best-effort PUT
  to `job=hardshell_executor` with `hardshell_executor_requests_total{decision}`,
  `…_kill_switch_engaged`, `…_unknown_latched`, `…_apply_enabled` and
  `…_last_request_timestamp`. Metrics are not a gate; push failures are ignored.
  Suggested alerts (follow-up): `unknown_latched == 1`, `apply_enabled == 1` outside
  a maintenance window, and a spike in denials.
- **Off-host:** a separate root-owned shipper copies the JSONL off-host (Solo Guardian
  Out-of-Band Witness). This is not in slice 1; the hash chain makes gaps
  detectable once shipped.

## 7. Limits and kill switch (#25)

| Limit | Default | Where |
| --- | --- | --- |
| Request size | 16 KiB | read loop + `handle` |
| Read timeout | 5 s | per connection |
| Concurrent connections | 4 | `busy` beyond |
| Requests (all modes) | 12/min | in-memory sliding window, so floods can't burn CPU on `openssl` |
| Applies | 4/hour, 12/day | durable, counted from the ledger |
| In-flight executions | 1 | asyncio lock (node-local serialization) |
| Observe timeout | 10 s | deny, no claim |
| Handler timeout | 30 s | UNKNOWN |

**Kill switch:** `stop_files` defaults to `/etc/aoifuture/hardshell-ops.STOP` and
`/etc/hardshell-executor/STOP`. If any exists (including a dangling symlink), every
request is denied. A path that cannot be inspected (EACCES, ENOTDIR) also counts as
engaged, so `/etc/aoifuture` must stay traversable by `hardshell-exec`. The switch
is checked on arrival and again after acquiring the execution lock. It does not
interrupt an apply already talking to Coolify; that one finishes or times out to
UNKNOWN.

**UNKNOWN latch:** any UNKNOWN outcome writes `UNKNOWN.latch` (and sets an
in-memory flag). Applies are then refused until an operator reconciles via Coolify
readback and deletes the file. Dry runs stay available.

## 8. Failure behaviour

| Stage | Failure | Result |
| --- | --- | --- |
| Before parse | peer, kill switch, size, rate, JSON | `denied` |
| Observe | timeout, HTTP error, no evidence source | `denied` (`evidence_unavailable` or the reason) |
| Verify | signature, keys, scope, expiry, evidence drift | `denied` |
| Pre-claim | ledger unreadable, quota, audit intent write | `denied` |
| Handler | timeout, connect/reset, 5xx, bad JSON, any exception | `unknown` + latch |
| Post-handler | ledger record fails | `unknown` (`error_code=ledger_record_failed`) + latch |
| Post-handler | audit write fails | the true decision + `;audit_degraded` |
| Unexpected exception anywhere | | `denied` if the ledger shows no claim, otherwise `unknown` |

The daemon never reports `succeeded`. `accepted` means only that Coolify accepted the
request; final verification is independent provider readback (CoolifyAdapter
`verify`), as in v0.2.

## 9. Coolify without docker.sock

- **Observe:** `CoolifyAdapter.observe` (read-only REST, read token) produces the
  sanitized facts, which go through `evidence_digest()`. The plan's
  `evidence_digest` must equal this fresh value.
- **Apply:** `CoolifyWriteHandler` supports only `POST /deploy?uuid=` and
  `POST /applications/{uuid}/restart`, with the uuid regex-checked and the
  parameters exact.
- **Token:** a Coolify API token for a dedicated team that contains *only* the
  enrolled applications, with deploy permission and no `read:sensitive`. Coolify's
  self-hosted API IP allowlist is set to the loopback/tailnet address the executor
  uses. Transport is HTTPS, or HTTP only to a literal loopback/Tailscale IP with
  `coolify_allow_private_http` and a matching `IPAddressAllow=`.
- The executor never touches docker.sock. If a Docker-level action is ever needed,
  it needs a separately designed, narrowly scoped proxy and a new issue.

## 10. Community vs Solo Guardian

| Component | Tier |
| --- | --- |
| `hardshell executor serve/submit/audit-verify`, verifier, replay ledger, limits, kill switch, local audit chain, systemd hardening, Coolify typed handler | **Community** (this repo, MIT) — a self-hoster can run it with their own two keys |
| Approval authority (approval-key custody, 1-tap approval, RBAC / separation of duties) | **Solo Guardian** |
| Plan-signing service + signed policy bundles / key distribution and revocation feed | **Solo Guardian** (Business) |
| Off-host Out-of-Band Witness for audit records, alerting on latch/apply | **Solo Guardian** |
| Fleet (>1 node) executor inventory | Business |

Rationale: the security boundary has to be inspectable and usable without a
subscription, and it fails closed on its own. What is commercial is governed
approval and off-host evidence. If the subscription lapses, no new approvals
arrive, so no applies happen, while Community scans keep working (fail-open
monitoring, fail-closed mutation).

## 11. Slices

1. **This PR:** design, daemon skeleton, dry-run default, limits, kill switch, latch,
   audit chain, metric, unit/sysusers/tmpfiles (not installed), install script with
   `--dry-run`, and tests.
2. Host install in dry-run mode by Shugo/あらもと (next slice, decided by Shugo).
   `install-hardshell-executor.sh --dry-run` prints every step; after the real
   install and start, `install-hardshell-executor.sh --verify` runs read-only checks
   and writes a JSON hardening receipt (default
   `/var/lib/hardshell-executor/hardening-receipt.json`, `--receipt` to change):
   `systemd-analyze security` exposure ≤ 2.0 with label SAFE/OK (the shipped unit
   scores 1.1 OK offline), `hardshell-executor.socket` loaded and active with
   `Listen=<socket_path> (Stream)`, `SocketUser=hardshell-exec`,
   `SocketGroup=hardshell-exec-clients`, `SocketMode=0660`, `RemoveOnStop=yes` and
   `Triggers=hardshell-executor.service`, the socket file
   `hardshell-exec:hardshell-exec-clients` (gid checked) 0660,
   `apply_enabled` false, both STOP paths configured, root-controlled and not hidden
   by `InaccessiblePaths=`, the main process running as `hardshell-exec`, and
   `hardshell-broker` as the only client. Exit 6 if any check fails.
3. Reconciliation tooling: `hardshell executor reconcile <plan_id>` does the Coolify
   readback, moves the ledger from unknown to verified or failed, and clears the latch
   with an audit record.
4. In-process Ed25519 (drop the `openssl` fork) → `NoExecPaths=/` lockdown; pinned
   dependency hashes (`pip --require-hashes`) for the venv.
5. Off-host audit shipping + Prometheus alert rules for executor metrics.
6. Solo Guardian broker integration (approval signing, policy bundle delivery,
   revocation feed).
7. #26 resource-scoped leases; #27 attestation gate before `apply_enabled`.
8. Go-live gate: enable apply for one enrolled app (Postiz canary) after a security
   review, a failure-injection drill (kill switch, partition, revocation) on the host,
   and Shugo's sign-off.

## 12. Open questions for Shugo

1. **Repo placement:** should the daemon stay in Community (this design's
   recommendation: the boundary is OSS, governance is paid), or move to
   `hardshell-business`?
2. ~~**Clients:** which identities may connect?~~ **Decided:** a dedicated
   `hardshell-broker` system user only. `shugo` is not allowed (see §2 and §3).
3. **Approval-key custody:** is the approval key on Shugo's phone via Solo Guardian
   1-tap, or a hardware key on the laptop? Where does the plan-signing key live?
4. **Coolify reachability:** loopback (`http://127.0.0.1:8000/api/v1` with
   `coolify_allow_private_http`) or Tailscale IP? This sets `IPAddressAllow=`.
5. **Coolify token scope:** can we create a dedicated Coolify team that holds only
   Postiz so the write token cannot touch other apps?
6. **Executor's own STOP path:** `/etc/hardshell-executor/STOP` is root-only. Should a
   non-root path also be writable by a `hardshell-ops-stop` group, so Shugo can stop it
   without sudo?
7. **Limits:** are 4 applies/hour, 12/day and 12 requests/min acceptable for the
   Postiz canary?
8. **hardshell-ops integration:** should `/usr/local/sbin/hardshell-ops` gain
   `executor-install` / `executor-stop` / `executor-unlatch` verbs, so あらもと can run
   the install script and clear the latch under the existing kill-switch and approval
   flow?
