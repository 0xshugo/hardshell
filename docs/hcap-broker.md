# HCAP broker

Status: slice 2 (sftp delivery account `hardshell-drop`, 90-day retention, receipt
checks for both). Not installed. Refs #23.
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

Delivery side (only after `--enable-drop`, §4):

| Path | Owner | Mode | Purpose |
| --- | --- | --- | --- |
| `/var/lib/hardshell-drop` | `root:root` | 0755 | sshd `ChrootDirectory` for `hardshell-drop`. sshd requires it and every parent to be root-owned and not group/other writable, which the broker-owned spool root is not |
| `/var/lib/hardshell-drop/inbox` | (the inbox) | (1730) | Bind mount of `/var/spool/hardshell-broker/inbox` (`var-lib-hardshell\x2ddrop-inbox.mount`, `nosuid,nodev,noexec`). The chroot's only entry; the sftp session starts here (`-d /inbox`) |
| `/etc/ssh/hardshell-drop/authorized_keys` | `root:root` | 0644 | `AuthorizedKeysFile` for the account; created empty |
| `/etc/ssh/sshd_config.d/60-hardshell-drop.conf` | `root:root` | 0644 | `Match User hardshell-drop` drop-in |

The broker never uses the chroot path. It claims files by renaming
`/var/spool/hardshell-broker/inbox/<name>` to `/var/spool/hardshell-broker/work/…`,
both on the spool's own mount, so the bind mount never puts a rename across two
mounts (which would fail with `EXDEV`). The `.path` unit's inotify watch is on the
inode, so uploads through the bind mount trigger it. If the mount is missing, the
chroot shows an empty root-owned 0755 directory and uploads fail (fail closed).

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

**Ownership (decided by Shugo, 2026-11-30):** an inbox file is accepted only if
its owner uid is on the broker allowlist (`allowed_owner_users`, default
`["hardshell-drop"]`, plus `allowed_owner_uids`) **and** is a system account
(1 ≤ uid ≤ `owner_uid_max`, default 999). Root and login users (uid ≥ 1000, so
`shugo`) are never accepted, even if listed. Root is also refused at config
validation. A file that fails this check goes to `quarantine/` with
`owner_not_allowed`. Until the `hardshell-drop` account exists, nothing is
accepted (fail closed). `hardshell-drop` is a sysusers system account (uid < 1000)
and is on the default allowlist, so its uploads pass this rule unchanged.

**Delivery contract:** write the bundle under a dot-name in the inbox, then rename it
to `<something>.json` (for example sftp `put plan.json .plan.json.part` followed by
`rename .plan.json.part plan.json`). A plain `scp` creates the final name at once, so
the path unit could fire on a half-written file. That file would be rejected as
`invalid_json`, never forwarded.

**Channel (decided by Shugo, 2026-11-30): SSH push to the sftp-only system
account `hardshell-drop`.** Installed only by
`install-hardshell-broker.sh --enable-drop`; the default install creates none of it.

- **Account** (`operations/systemd/hardshell-drop.sysusers`): system uid, shell
  `/usr/sbin/nologin`, home `/`, no password (sysusers writes a locked `!*`), its
  own private primary group, and `hardshell-broker-drop` as its only supplementary
  group. `internal-sftp` runs inside sshd, so the nologin shell is never executed.
- **sshd** (`operations/ssh/sshd_config.d/60-hardshell-drop.conf`, generated from
  `hardshell.broker.drop.render_sshd_dropin`, a test keeps them equal):
  `Match User hardshell-drop` with `ForceCommand internal-sftp -u 0033 -l INFO -d /inbox`,
  `ChrootDirectory /var/lib/hardshell-drop`,
  `AuthorizedKeysFile /etc/ssh/hardshell-drop/authorized_keys`,
  `AuthorizedKeysCommand none`, `AuthenticationMethods publickey`,
  `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitTTY no`,
  `PermitTunnel no`, `PermitUserRC no`, `X11Forwarding no`, `AllowTcpForwarding no`,
  `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`,
  `DisableForwarding yes`, then `Match all` so the block cannot leak into anything
  included later. Checked against OpenSSH 9.6p1 with `sshd -T`.
- **Why umask 0033, not 0007:** the broker owns the inbox directory but not the
  uploaded file, and it is in neither of `hardshell-drop`'s groups, so it reads
  uploads through the *other* bits. `0007` would strip `o+r` and every delivery
  would be quarantined as `unreadable`. `0033` turns a 0644/0666 upload into 0644
  and removes every write and exec bit for group and other. Nobody else can reach
  the file anyway: the spool root is 0710 and the inbox 1730, so only the broker
  and the drop group can traverse them.
- **Keys:** one line per relay key in the root-owned key file, each restricted and
  pinned to the relay's address:

  ```
  restrict,from="100.101.102.103" ssh-ed25519 AAAA... solo-guardian-relay
  ```

  `restrict` turns off every forwarding, the pty and `~/.ssh/rc` even if sshd
  allowed them; `from=` limits where the key works (the Tailscale address of the
  relay, or Shugo's laptop for the canary). The file ships empty, so the account
  stays inert until root adds a key. `--verify` fails on a key without `restrict`
  or `from=`.
- **Upload:** `sftp -i <key> hardshell-drop@<host>`, then
  `put plan.json .plan.json.part`, `chmod 644 .plan.json.part` (only needed if the
  local file is not world-readable), `rename .plan.json.part plan.json`. The session
  cannot list the inbox, read back other files or leave the chroot.
- **Residual risk:** an sftp handle stays open after the broker claims the file, so
  the courier could still change bytes it wrote. It gains nothing: the broker reads
  the file once, and the executor verifies both signatures on what was read.
- **Host prerequisites:** `/etc/ssh/sshd_config` must `Include
  /etc/ssh/sshd_config.d/*.conf` (the installer refuses otherwise). If the host
  restricts logins with `AllowUsers`/`AllowGroups`, `hardshell-drop` must be added
  there by hand; `--verify` reports it. A locked password (`!…`) needs `UsePAM yes`
  (the Ubuntu default) for public-key login.

A later HTTPS pull from the relay remains possible with the same rename convention.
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
- **Retention (decided by Shugo, 2026-11-30): 90 days** for `done/`, `rejected/`
  and `quarantine/` (files and their `.result.json` sidecars), never for `inbox/`,
  `work/` or `deferred/`. It is a tmpfiles.d age (`90d` on those three `d` lines in
  `hardshell-broker.tmpfiles`) applied by `systemd-tmpfiles-clean.timer`, not an
  in-process prune, so nothing is written to `broker.jsonl` when a file ages out.
  The log keeps every file's sha256, outcome and ids for good, so an aged-out file
  stays traceable. Age counts from the newest of atime, mtime and ctime; the rename
  into the outcome directory sets ctime, so a file lives 90 days after it settled.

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

# delivery account, only when Shugo's relay key is ready to enrol:
sudo operations/install-hardshell-broker.sh --enable-drop --dry-run
sudo operations/install-hardshell-broker.sh --enable-drop
sudo operations/install-hardshell-broker.sh --enable-drop --verify
```

`--enable-drop` adds steps 6–9: the sysusers account, the chroot and the empty
root-owned key file (tmpfiles), the bind mount (enabled and started), and the sshd
drop-in. The drop-in is installed, then `sshd -t` must pass; if it fails the
previous file is restored (or the new one removed) and sshd is not reloaded.
Otherwise `systemctl try-reload-or-restart ssh.service` (`--sshd-unit` to change).
It never writes a key.

The executor must be installed first: it provides the `hardshell-broker` user, its
membership in `hardshell-exec-clients`, and the venv. The installer creates the
empty drop group, the spool and log directories, the example config (`dry_run`,
only if absent) and the append-only log. It installs the three units and never
enables or starts them. Without `--enable-drop` it creates no delivery account and
touches no sshd config. It never adds a login user (`shugo`) to any group and never
writes a key.

`--verify` writes `/var/lib/hardshell-broker/hardening-receipt.json` and exits 6
on any failure. It checks: systemd-analyze ≤ 2.0 SAFE/OK; oneshot as
`hardshell-broker`, a system uid in `hardshell-exec-clients`; the path unit loaded,
active and watching the inbox; spool and log owners and modes; the drop group
holding only allow-listed system accounts (no root, no login user) with
`owner_uid_max` ≤ 999; mode `dry_run`; and both STOP paths configured,
root-controlled and not hidden by `InaccessiblePaths=`; and the retention rule
(`90d` on `done/rejected/quarantine`, `-` on `inbox/work/deferred`,
`systemd-tmpfiles-clean.timer` active). Without `--enable-drop` it also checks that
nothing of the drop account exists (no user, no sysusers file, no mount unit, no
sshd drop-in), so a half install fails. With `--enable-drop` (`--drop` on
`hardshell broker hardening-receipt`) it checks instead: `drop_account` (system uid,
nologin shell, `/etc/shadow` field locked with no hash, groups exactly
`hardshell-broker-drop` plus its private group), `drop_sshd` (`sshd -T -C
user=hardshell-drop` prints the expected `forcecommand`, `chrootdirectory`,
`authorizedkeysfile`, `authenticationmethods publickey`, `passwordauthentication no`
and every forwarding/TTY/tunnel setting `no`, and `AllowUsers`/`AllowGroups`/
`DenyUsers` do not lock the account out), `drop_chroot` (chroot and parents
root-owned, not group/other writable, only `inbox` inside, and that entry is the
same inode as the spool inbox, i.e. the bind mount is live) and
`drop_authorized_keys` (root-owned file and directory; every key has `restrict`
and `from=`; zero keys passes as inert). The receipt records `drop_enabled`.

## 8. Decisions (Shugo, 2026-11-30) and open questions

Decided:

1. **Delivery channel:** SSH push to the sftp-only system account
   `hardshell-drop` (chrooted `internal-sftp`, public key only, no forwarding).
   Installed only with `--enable-drop`; inert until root enrols the relay key. (§4)
2. **Inbox ownership:** `1730 hardshell-broker:hardshell-broker-drop` (write-only
   drop group), and inbox files are accepted only from allow-listed system accounts;
   `shugo` and other login users are always quarantined. (§2, §4)
3. **Retention:** 90 days for `done/`, `rejected/` and `quarantine/` through
   tmpfiles.d; `inbox/`, `work/` and `deferred/` never age out. (§5)

Still open:

4. **Mode for the canary:** the broker forwards `dry_run` until its config says
   `apply`, and that config change is a second root step next to the executor's
   `apply_enabled`. Keep both, or drop the broker-side switch?
5. **Relay address for `from=`** on the first key (Solo Guardian relay or Shugo's
   laptop for the canary), and whether the off-host witness should ship outcome
   files before the 90-day cleanup.
