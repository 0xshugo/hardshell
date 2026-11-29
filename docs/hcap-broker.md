# HCAP broker

Status: slice 1 (module, units, installer, receipt). Not installed. Refs #23.
Builds on: [hcap-executor-daemon.md](hcap-executor-daemon.md) (§2 and §3 define the
broker as the only executor client), [control-adapter-protocol.md](control-adapter-protocol.md),
[executor-security-contract-v0.2.md](executor-security-contract-v0.2.md).

The broker is the only identity allowed on the executor socket. It runs as the
non-login system user `hardshell-broker`. `shugo` is never allowed: it is not in
`hardshell-exec-clients`, not on the executor's peer allowlist, and the broker
rejects inbox files that `shugo` (or any login user) owns.

## 1. What the broker can and cannot do

| Can | Cannot |
| --- | --- |
| Read signed plan bundles from its inbox | Sign anything. Plan and approval private keys are never on the VPS |
| Check file shape and forward to `/run/hardshell-executor/executor.sock` | Choose the mode per file. `dry_run`/`apply` comes from the root-owned broker config, and the executor still needs its own `apply_enabled` |
| Record the executor's answer and push a metric | Re-send anything the executor has seen |
| Write to `/var/spool/hardshell-broker` and `/var/log/hardshell-broker` | Write anywhere else, execute dropped files, or reach the network beyond 127.0.0.1 |

The broker is a relay with a narrow pre-check. It is not a security boundary for
plan content: the executor verifies both signatures, the local allowlist, expiry,
replay and fresh evidence on every request. The broker's checks are about the inbox
itself (who put what there) and about not wasting the executor's rate limit on files
that can never pass.

Threat notes:

- **Compromised agent as `shugo`:** it cannot write to the inbox (not in the drop
  group, and the spool root is 0710), and files it owns are quarantined anyway.
  Even with a captured valid plan it gains nothing new: the executor's replay
  ledger refuses a second use.
- **Compromised delivery account:** it can drop files, but they still need two valid
  signatures from off-host keys. It cannot read back, list, rename or delete other
  deliveries (write-only, sticky inbox). A flood is bounded by `max_files_per_run`,
  the forward throttle and the executor's own limits.
- **Compromised broker process:** it holds no keys and no Coolify token, so it can
  only submit plans that someone already signed. Its sandbox matches the executor's
  (§6).

## 2. Spool layout

| Path | Owner | Mode | Purpose |
| --- | --- | --- | --- |
| `/var/spool/hardshell-broker` | `hardshell-broker:hardshell-broker-drop` | 0710 | The drop group may only traverse it |
| `…/inbox` | `hardshell-broker:hardshell-broker-drop` | 1730 | Drop group: create only (no listing, no read-back). Sticky: nobody can remove another's file |
| `…/work` | `hardshell-broker` | 0700 | Claimed files while they are being processed |
| `…/deferred` | `hardshell-broker` | 0700 | Validated files that were never sent (executor socket refused the connection) |
| `…/done` | `hardshell-broker` | 0700 | Forwarded; the executor answered (or the answer was lost) |
| `…/rejected` | `hardshell-broker` | 0700 | Content failed the pre-check |
| `…/quarantine` | `hardshell-broker` | 0700 | Anything odd at the file level |
| `/var/log/hardshell-broker/broker.jsonl` | `hardshell-broker` | 0640, `chattr +a` | Hash-chained log |

The task brief suggested an inbox owned `hardshell-broker:hardshell-broker 0770`.
This design uses a separate drop group with 1730 instead. With group
`hardshell-broker` and 0770, the delivery agent could list, read, rename and delete
every delivery and every in-flight file. With the drop group it can only create files.

Every file in `done/`, `rejected/` and `quarantine/` has a sibling
`<name>.result.json` sidecar with the outcome, the reason, the owner uid, the sha256
and (for `done/`) the executor's decision, reason and request id. The broker refuses
to start (exit 78) if any spool directory is missing, is a symlink, is not owned by
the broker, or is open to others, or if a private directory is not 0700.

## 3. Processing one file

1. **Kill switch:** if `/etc/aoifuture/hardshell-ops.STOP` or
   `/etc/hardshell-broker/STOP` exists (or cannot be inspected, or is a dangling
   symlink), the run stops before the next claim. Nothing is moved.
2. **Claim:** the broker renames `inbox/<name>` to `work/<UTC>_<rand>_<name>`. After
   that the deliverer can no longer swap the entry, and two runs can never process
   the same file. Names starting with `.` are ignored (uploads in progress).
   Entries the broker cannot move, such as a directory owned by the deliverer,
   are logged as `broker.unclaimable` and skipped.
3. **File checks → `quarantine/`:** symlink (moved, never followed),
   not a regular file (FIFO, directory, socket), a name other than
   `[A-Za-z0-9][A-Za-z0-9._-]*.json`, more than one hard link, an owner not on the
   allowlist (§4), or a file replaced between `lstat` and `open`. Reading uses
   `O_NOFOLLOW|O_NONBLOCK`, and the open inode must match the inspected one.
4. **Content pre-check → `rejected/`:** `too_large` (default cap 12 KiB, never more
   than the executor's 16 KiB request limit), `invalid_json` (also NaN/Infinity),
   `unsigned` (`plan_signature` or `approval_signature` missing or null, which
   includes a bare `AuthorizedPlan`), `schema_invalid:<field>` (`SignedExecutorPlan`
   with `extra=forbid`, so a file cannot carry a `mode`), `signature_malformed`,
   `signatures_not_independent` (same key id twice), and `expired`. The broker does
   not verify signatures. The executor does that again.
5. **Forward:** the broker writes a `broker.forward` log record first, so nothing is
   sent unless that record exists. It then throttles (`min_forward_interval_seconds`,
   default 5 s, under the executor's 12 requests/min), connects and sends one
   `hardshell.executor-ipc/v1` envelope in the configured mode.
6. **Record:** the answer goes to the log as `broker.result`, and the file moves to
   `done/`.

| Executor result | Broker outcome | Retried? |
| --- | --- | --- |
| `dry_run_ok` / `accepted` | same | no |
| `denied` (any reason, including `rate_limited` or `kill_switch_engaged`) | `denied` | **no** |
| `unknown` | `unknown` | **no** |
| connection made, then no response, a malformed one, or an unknown decision value | `unknown` (`executor_response_lost` / `executor_response_invalid`) | **no** |
| `connect()` refused or socket missing (no byte sent) | `deferred`; the run stops (exit 3) | yes, on the next run, from `deferred/` first |

A file left in `work/` by a crash may or may not have reached the executor. The
next run moves it to `quarantine/` as `interrupted_processing` and never sends it.
An operator who wants a plan tried again asks the signer for a new plan with a new
nonce. The executor would refuse the old one anyway.

A broker log write failure before forwarding sends nothing and stops the run
(exit 7). After forwarding, the file still moves to `done/` with its sidecar, and
the run stops with exit 7.

## 4. Delivery and ownership policy

**Ownership (decided here, Shugo to confirm):** an inbox file is accepted only if
its owner uid is on the broker allowlist (`allowed_owner_users`, default
`["hardshell-drop"]`, plus `allowed_owner_uids`) **and** is a system account
(1 ≤ uid ≤ `owner_uid_max`, default 999). Root and login users (uid ≥ 1000, so
`shugo`) are never accepted, even if listed. Root is also refused at config
validation. A file that fails this check goes to `quarantine/` with
`owner_not_allowed`. Until the `hardshell-drop` account exists, nothing is
accepted (fail closed).

**Delivery contract:** write the bundle under a dot-name in the inbox, then rename it
to `<something>.json` (for example sftp `put plan.json .plan.json.part` followed by
`rename .plan.json.part plan.json`). A plain `scp` creates the final name at once, so
the path unit could fire on a half-written file. That file would be rejected as
`invalid_json`, never forwarded.

**Channel options (open question for Shugo):**

1. *Push over SSH (simplest):* a dedicated system account `hardshell-drop`
   (uid < 1000, member of `hardshell-broker-drop` only). Its `authorized_keys` holds
   only the relay's key, with `restrict,command="internal-sftp"`. sshd uses
   `Match User hardshell-drop` → `ForceCommand internal-sftp`, no TTY or
   forwarding. The relay (Solo Guardian, or Shugo's laptop for the canary) uploads
   with the rename convention above. A chroot is optional: the account can't read
   anything useful, and the drop group grants no listing.
2. *Pull over HTTPS (later):* a small `hardshell-drop` timer service fetches signed
   bundles from the Solo Guardian relay over Tailscale and writes them with the same
   rename convention. This keeps inbound SSH out of the picture but adds an egress
   allowance and a relay credential on the host.

Either way the delivery agent is only a courier: it never holds signing keys, and
a stolen courier credential gives no ability to sign.

## 5. Log and metrics

- `broker.jsonl` uses the executor's `AuditLog`: SHA-256 hash chain, `O_APPEND`,
  fsync, and the install script sets `chattr +a`. Check it with
  `hardshell executor audit-verify /var/log/hardshell-broker/broker.jsonl`.
  Events: `broker.forward`, `broker.result`, `broker.rejected`,
  `broker.quarantined`, `broker.deferred`, `broker.halted`, `broker.unclaimable`.
  Records hold ids, digests, key ids and the executor's fixed-string reason, never
  plan parameters or file contents.
- Pushgateway (`job=hardshell_broker`, only `http://127.0.0.1:<port>` is accepted):
  `hardshell_broker_files_total{outcome}` (cumulative, persisted in
  `spool/counters.json`; outcomes `dry_run_ok`, `accepted`, `denied`, `unknown`,
  `rejected`, `quarantined`, `deferred`), `hardshell_broker_kill_switch_engaged`,
  `hardshell_broker_inbox_pending`, `hardshell_broker_last_run_ok`, and
  `hardshell_broker_last_run_timestamp`. Best effort, never a gate. Suggested
  alerts (follow-up): any `quarantined` increase, `unknown` increase, and
  `inbox_pending > 0` for more than 15 minutes.

## 6. Units and hardening

- `hardshell-broker.service`: `Type=oneshot`, `User=hardshell-broker`,
  `ExecStart=/opt/hardshell-executor/venv/bin/hardshell broker run-once`. The
  supplementary group `hardshell-exec-clients` comes from sysusers through
  initgroups. The sandbox matches the executor's, plus:
  `ReadWritePaths=` only the spool and log dirs, `NoExecPaths=/` with
  `ExecPaths=/usr /opt/hardshell-executor/venv` (the broker never forks, so a
  dropped file can never run), `RestrictAddressFamilies=AF_UNIX AF_INET`,
  `IPAddressAllow=127.0.0.1`, and the executor's credentials and state paths made
  inaccessible. Offline `systemd-analyze security` gives **1.1 OK**.
- `hardshell-broker.path`: `PathChanged=` on the inbox, with a trigger limit.
- `hardshell-broker.timer`: a 5-minute backstop for changes that land during a run
  and for deferred files.
- CLI: `hardshell broker run-once | watch | status | hardening-receipt`. `watch` is a
  foreground poll for dev and non-systemd use. `status` is read-only. Exit codes:
  0 ok or halted, 3 executor unreachable, 6 receipt failed, 7 log or receipt
  unwritable, 78 bad config or spool.

`NoExecPaths=/` has not run on the host yet. If the interpreter or its shared
libraries live outside `/usr` or the venv, the unit fails at start, and
`--verify` will report it.

## 7. Install (root; Shugo or hardshell-ops only)

```
sudo operations/install-hardshell-broker.sh --dry-run    # prints every step
sudo operations/install-hardshell-broker.sh              # inert install
sudo systemctl enable --now hardshell-broker.path hardshell-broker.timer
sudo operations/install-hardshell-broker.sh --verify     # receipt
```

The executor must be installed first: it provides the `hardshell-broker` user, its
membership in `hardshell-exec-clients`, and the venv. The installer creates the
empty drop group, the spool and log directories, the example config (`dry_run`,
only if absent) and the append-only log. It installs the three units and never
enables or starts them, creates the delivery account, or adds anyone (and never
`shugo`) to any group.

`--verify` writes `/var/lib/hardshell-broker/hardening-receipt.json` and exits 6
on any failure. It checks: systemd-analyze ≤ 2.0 SAFE/OK; oneshot as
`hardshell-broker`, a system uid in `hardshell-exec-clients`; the path unit loaded,
active and watching the inbox; spool and log owners and modes; the drop group
holding only allow-listed system accounts (no root, no login user) with
`owner_uid_max` ≤ 999; mode `dry_run`; and both STOP paths configured,
root-controlled and not hidden by `InaccessiblePaths=`.

## 8. Open questions for Shugo

1. **Delivery channel** from Solo Guardian / Business: SSH push to a restricted
   `hardshell-drop` sftp account (recommended for the canary), or an HTTPS pull
   from the relay? (§4)
2. **Inbox ownership:** confirm the drop-group design (1730,
   `hardshell-broker-drop`) instead of `hardshell-broker:hardshell-broker 0770`,
   and the rule that only allow-listed system accounts may own inbox files, so
   `shugo` and other login users are always quarantined. (§2, §4)
3. **Mode for the canary:** the broker forwards `dry_run` until its config says
   `apply`, and that config change is a second root step next to the executor's
   `apply_enabled`. Keep both, or drop the broker-side switch?
4. **Retention:** `done/`, `rejected/` and `quarantine/` grow without limit. Should
   tmpfiles age them out (e.g. 90 days), or should the off-host witness ship them
   first?
