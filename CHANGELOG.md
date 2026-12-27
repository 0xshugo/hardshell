# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- **`rsi-upstream` reads issue and PR state again** (2026-12-28): `upstream_fixes_shipped` and
  `signal_to_release_days` were `unknown (RuntimeError)` since the first Community ops issue
  (2026-12-17) because gh 2.45 has no `closedByPullRequestsReferences` JSON field. The closing
  PRs now come from one GraphQL call, and a gap names the failing call and its first stderr line
  (paths and tokens scrubbed).

### Added

- **Auto-remediation runs `install-wheel` when the executor wheel drifts** (2026-12-27, SOC-A,
  owner-approved): when `hardshell_executor_wheel_code_drift` is 1, `hardshell ops auto-remediate`
  requests the existing opsd verb and reports the result like the other two actions. At most one
  run per production commit; a failed run is reported and not repeated until the commit changes.
  Nothing is requested while the Stop Switch is engaged or unless the production tree is clean on
  `main`. It does not wait for the alert's 24 hours. No new root path, unit or permission. Only
  `hardshell-autoremediate.timer` does this, not the event core, whose installer turns that timer
  off.
- **`hardshell guardian unpublish / publish`, and `deactivate` now unregisters** (2026-12-24):
  `unpublish` takes the trust page down and keeps the registration; sending goes on and never brings
  the page back. `publish [--slug]` shows it again, also under another name. `deactivate` now asks the
  server to take the page down and to remove the registration, and deletes the local key only after
  the server confirmed it; before, it only deleted the local files, which is now
  `deactivate --local-only`. `--node-id` with `--key-file` does it for a machine whose files are gone.
  When the server cannot be reached or refuses, the key is kept and the output says that the page must
  be taken as still public, also when the registration file is missing or damaged and when the
  command is interrupted. Local files are deleted only when both the name and the key match. Only
  `publish --slug` changes the public name; `send --slug` sets the first one and says so afterwards.
  Each command then opens the public address and reports what it saw. Before a request that may
  publish the page is sent, the state is saved as not known, and only a clear answer settles it: after
  a lost answer, `Ctrl-C` or a kill, `status` says `NOT KNOWN` and never `unpublished`. While the page
  is or may be public, `deactivate --local-only` keeps the key unless `--page-may-be-public` is given,
  and `activate` does not replace the registration of another name or key unless `--replace` is given.
  A replacement always names the old page, if it is known, and how to take it down. The new
  registration starts as not known, and the old public name is not carried over to it. A registration
  file with a wrong mode is not replaced: the output says how to correct the mode.
- **`hardshell guardian activate / send / status / deactivate`** (2026-12-23): the client of the paid version.
  It registers a machine, sends a posture summary and publishes a trust page. The scan report
  itself is never sent: the summary is built from counts, fixed-vocabulary words, normalised
  times and digests, and an unknown word becomes `other`. `send --dry-run` prints everything that
  would be sent without using the network. The licence key is read from a private file or standard
  input, never from an argument; the destination is fixed and redirects are refused. Exit codes:
  1 temporary, 2 action needed, 3 report missing, broken, older than 24 hours or over 128 MB. A zero is sent
  only when it was verified: unless `trivy` or `grype` finished checking the OS packages of the
  host, after an incomplete scan, with a vulnerability of unknown severity, or without matching
  against CISA KEV, it is sent as `null` ("not verified"), and `completed_scanners` names what
  did finish. The default scan is `system` only and therefore never "verified". One command at a time uses the state directory, so a
  running `send` cannot write back what `deactivate` or `activate` replaced. `--remediation-dir`
  names the receipts folder. Example units `hardshell-guardian.*` (send every 15 minutes),
  `hardshell-guardian-scan.*` (scan with `--scanner system,trivy --enrich` every 12 hours; needs
  Trivy) and `hardshell-guardian-watch.*` (early warning every hour, because one source allows
  four requests an hour), run so far only on an Ubuntu 24.04 test machine, and `docs/guardian.md`. No new dependency.
- **`allowlisted` in the scan report** (2026-12-23): how many findings the `allowlist` took out, by
  severity and in CISA KEV. The findings shown, the score, the notification and the exit code are
  as before. `hardshell guardian send` counts them as open and the check as partial, so a summary
  is never "verified" because of the allowlist. No new item is sent. In the JSON of the free scan,
  taking out a finding that has only a GHSA number with the `allowlist` now changes `kev_checked`
  from `true` to `false`: what was taken out is also matched against CISA KEV, and a finding
  without a CVE number cannot be.
- **`kev_checked` in the scan report** (2026-12-23): `true` when `--enrich` really matched the
  findings against a valid CISA KEV catalog, so "none exploited" and "not checked" can be told
  apart. An empty or malformed catalog, a scan in which neither `trivy` nor `grype` finished the
  host and a vulnerability without a CVE number count as not checked. A `grype` finding under
  another id (GHSA, GO) is matched, and marked, by the CVE ids that grype relates to it; without
  one it counts as not checked. The default free scan is unchanged.
- **`coverage` in `scanner_evidence`** (2026-12-23): a scanner says `complete` only with evidence
  that it looked. Everything else is `partial` with the reason: an OS release that is not on the
  list of releases whose advisories were seen to match (Debian testing and Kali finish without an
  error and match nothing), out of support or without checked packages (`trivy`, `trivy-image`,
  `grype`), scanner settings that can hide findings (`trivy.yaml`, `.trivyignore`, `TRIVY_*`,
  grype's own), a system setting that could not be read (`system`), a report that is old or cut
  off (`lynis`). nginx or PHP running outside the containers that `docker ps` lists, which early
  warning does not inspect, is now listed in `coverage_gaps`: on the host, in Podman, Kubernetes
  or LXC, PHP inside Apache, FrankenPHP. Their exit codes are unchanged.
- **opsd verb `install-wheel`** (2026-12-23, Tier 0 PR, owner review: it widens what opsd can
  do as root): rebuilds `/opt/hardshell-executor/venv` from the production tree at HEAD, only
  when the tree is on `main`, has no tracked change and HEAD is in `origin/main`. The helper
  leaves the opsd sandbox through `systemd-run` transient units: `git archive` of that commit
  into a root-owned dir, an offline build as the tree owner (hatchling pinned by sha256),
  runtime dependencies exported from the commit's `uv.lock` and installed with
  `--no-index --require-hashes`, `install-hardshell-executor.sh --dry-run` then the real
  install, a smoke test, one `hardshell-events` tick, and an opsd start only after the asking
  run has written its result. The result's `REPORT` line carries the commit and the wheel
  sha256. `install-hardshell-executor.sh` gains `--source-commit`, `--deps-requirements` and
  `--deps-dir` and writes `/opt/hardshell-executor/installed-wheel.json`; `version.json` gains
  `executor_wheel` and the metric `hardshell_executor_wheel_code_drift` feeds the new alert
  `HardshellExecutorWheelDrift` (venv code behind the tree for 24h).

### Changed

- **`hardshell watch` does not wait for news of PHP on a server without PHP** (2026-12-23): when
  the sources of PHP are incomplete, it reads the names of all files on the host (with the images
  and stopped containers of Docker) and in every running container. Only when all of it was read
  and no PHP was found are the gaps of the PHP sources left out, so that `watch` can exit 0; the
  report then says `php_confirmed_absent`. Anything that could not be read leaves them as before.
- **`hardshell watch` also looks for PHP that is not running** (2026-12-24): the same search now runs
  every time, so that PHP started by cron is seen. PHP files that no checked version explains, and a
  search that could not be finished, are listed as `php_runtime_unverified` in `coverage_gaps`.
  The exit code is unchanged; a run takes some seconds longer. Running programs whose name contains
  `nginx` or `php`, and `swoole-cli`, are now recognised as nginx and PHP.
- **`runtime-eol` lists every other disk it did not search** (2026-12-24): file systems of any type
  that is not known to hold no programs (CIFS, virtiofs, 9p, SSHFS, NTFS through FUSE, Ceph, exFAT,
  ReiserFS and unknown ones) are in `not_searched`, and the scanner is then `partial`.
- **A scanner that did not look no longer reads as "nothing found"** (2026-12-23):
  `hardshell scan --scanner all` now lists scanners that are not installed as `unavailable`, and
  `nuclei` without a target fails; both make the scan partial (exit 2). `scanner_evidence` gains
  `coverage` (`complete`, `partial`, `none`) for `trivy`, `trivy-image`, `grype`, `nuclei`, `ssl`
  and `runtime-eol`, for example when Trivy does not recognise the operating system. The default
  scan (`system`) is unchanged.
- README and roadmap: the paid version is in preparation and new purchases are paused, as on the
  product page.
- README, roadmap and the Guardian guide (2026-12-26): Solo Guardian is described as a paid
  subscription with a 14-day free trial, with a link to the product page for current plans.

### Removed

- **Jev funding check and the Jev triage provider** (2026-12-19): the owner dropped Jev on
  2026-12-15, and Jev could not run without the funding check. `analysis/funding.py` and
  `analysis/funding_bridge.py` (TypeSafe console scraping and the signed Mac mini bridge client),
  the Jev call path in `triage.py` / `budget.py` / `cli.py`, the `jev` entry in
  `ai-policy.example.json`, the funding tests and the matching docs are gone. Triage is the fixed
  table, then the local LLM, then optional Claude Haiku. This also closes CodeQL
  `py/weak-sensitive-data-hashing` alert #3 (the API-key SHA-256 in `funding_bridge.py`). An old
  `providers.jev` entry in a deployed `policy.json` is ignored. Outside the repo: stop the funding
  broker on the Mac mini (`:18537`) and drop `TYPESAFE_API_KEY`,
  `HARDSHELL_TYPESAFE_BILLING_COOKIE`, `HARDSHELL_JEV_MODEL`, `HARDSHELL_FUNDING_URL` and
  `funding-public.pem` from the host.

### Fixed

- **host-health: slow stages no longer read as "Docker unreadable"** (2026-12-24): on 12/23–24
  `docker_snapshot` and `listeners` hit their 12 s budget in about half the runs, and
  `HostHealthDockerUnreadable` fired 10 times. The commands take 0.1–0.4 s; the stages were
  waiting for CPU. The unit has `CPUQuota=10%`, and the stage wait loop forked `sleep 0.05` and
  `$(jobs -rp)` 20 times a second (about 0.12 CPU-s per second, more than the quota). Stages now
  report done on a FIFO the collector blocks on with `read -t` (no polling; `wait -n` /
  `wait <pids>` were dropped because bash 5.2 sometimes returned early). One
  `systemctl is-active` call covers all units, and cgroup / listener parsing uses builtins instead
  of a subshell per value. A run now uses about 0.55 CPU-s, down from about 0.8 plus the polling.
  `CPUQuota` goes up to 25%. A timed-out stage leaves `host_health_docker_readable` /
  `host_health_listeners_readable` out of the push instead of pushing 0. New
  `host_health_listener_data_missing`, plus the warnings `HostHealthStageTimingOut` (a stage timed
  out on every run for 15 minutes) and `HostHealthListenerDataMissing` (3 runs in a row without
  listener data).
- **host-health: host-wide OOM kills and the orca-server memory breakdown** (2026-12-24): the
  collector pushes `host_health_oom_kills_total` from `/proc/vmstat` `oom_kill`, and the new warning
  `HostOOMKill` fires on any increase in 15 minutes. An OOM kill on 12/22–23 raised no alert. For
  `OrcaServerMemoryThrottled`, it also pushes `orca_server_memory_{file,shmem,kernel,sock}_bytes`
  and `orca_server_memory_events_{low,oom}_total`, so the cgroup contents at alert time can be
  read from Prometheus history. Unreadable files are skipped without a log line.
- **`runtime-eol` says when it did not search the whole host** (2026-12-23): a root that is not
  there or could not be read in full, a `runtime_eol_roots` without `/`, and other disks (such as a
  separate `/home`) were left out in silence, with the coverage `complete`. They are now listed in
  `scanner_evidence.runtime-eol.not_searched` and the coverage is `partial`. The findings and the
  exit code of `scan` are unchanged.
- **Every nginx and PHP that `watch` sees now has a checked version or a coverage gap**
  (2026-12-23): in a container started through a script, with the program off `PATH`, or with nginx
  and PHP side by side, `watch` could report no gap and exit 0 without knowing a version. What the
  process list, the image metadata and the probes show is now tied to a version one by one, per
  product and container. `watch` can exit 2 for an nginx it did not report before. A container
  left out with `php_probe_exclude` is listed as a gap marked `excluded` (exit code unchanged).
- **End of support dates** (2026-12-23): `system.os` uses the last day of free public security
  updates everywhere. Ubuntu 24.04 is 2029-05-31, not 2034-03-31, which needs a subscription; the
  dates of Debian 11 and 12, Ubuntu 20.04, 22.04, 25.10 and 26.04 and AlmaLinux 8 move by days or
  weeks.
- **`posture-export` read two fields of the scan report under the wrong name** (2026-12-23):
  the number of exploited vulnerabilities (`kev_open`) was always 0 and failed scanners were never
  named, so a summary could say `verified` with either present. It now reads `in_cisa_kev` and the
  plain `scanner_status` words that `scan --format json` writes; the older form still works.

- **rsi score report no longer scores retired provider `jev`** (2026-12-22): `ai_readiness_share` kept listing `jev` after PR #148 removed it, so `last_24h.jev` / `last_7d.jev` showed up as unscored gaps every day. Only `llm` is scored now.

- **`review_due` / `job_failed` notices carry a real event id** (2026-12-22): job timers queue with no `event_id` and the sink filled in `0000000000000000`, so the receiver got an id `hardshell events show` could not find. The event core now creates the event row (`source: job`) before sending and a notice with no row is rejected, not sent.

- **host-health collector: bounded calls and run self-metrics** (2026-12-19): on 2026-12-18
  `HostHealthPushStale` fired twice (no push for 12 and 9 minutes) and the cause could not be read.
  `df`, `systemctl`, `docker` and `ss` now run under `timeout -k 1` (10 s each, 22 s for the whole
  run), the push uses `-m 5`, and the unit has `TimeoutStopSec=10`. The collector pushes
  `host_health_last_start_timestamp_seconds`, `host_health_run_duration_seconds` and
  `host_health_step_duration_seconds{step}`. Installing the new script and unit needs
  `apply-monitoring.sh --apply` (root).

- **runner-prune deletes through a transient systemd unit, not setpriv** (2026-12-17): with
  `NoNewPrivileges=yes` and `RestrictSUIDSGID=yes` systemd 255 drops CAP_SETUID from opsd's
  children, so `setpriv --reuid=runner-user` failed with setresuid EPERM. The delete now runs
  as `systemd-run --wait --collect -p User=runner-user` with a minimal sandbox (only the runner
  directory writable); `hardshell-opsd.service` hardening is unchanged.

### Changed

- **AI triage is now a fixed table first; models only see what it cannot decide** (2026-12-15):
  `analysis/rules.py` picks `choice` and `steps` from the case evidence (reason, packaging,
  exposure, distro package rows, KEV, EPSS) and records them in `ai_review.rules`. Only
  `uncertain` cases go to the local LLM (still one call per run). On the 46 cases the local LLM
  had answered, the table agrees with 46 of 46 choices and 40 of 46 step lists; a replay test
  keeps that. The LLM request now carries the evidence only, so its cache key no longer depends on
  another provider's answer. `model_state()` sends `web_exposure` and `vendor_backport` from the
  evidence (omitted when unknown) instead of the fixed `"unknown"` / `false`. Detection, case
  status and priority are unchanged.
- **Jev is off unless the policy enables it** (2026-12-15): with `providers.jev.enabled` not
  `true`, `watch --ai` neither calls Jev nor checks its funding, and reports no `jev` readiness.
  The Jev code and the funding broker stay. A host whose `policy.json` enables Jev keeps using it
  until the owner sets `false`.

### Fixed

- **No permanent `HardshellFeedGaps` for nginx.org's unlabelled advisories** (2026-12-17): the
  nginx.org advisories page lists no severity for any advisory, so every one was `unknown` and
  `nginx_severity_unparsed` fired forever (the gap lists only the first 20 ids, all old). The gap
  now fires only when the page carries a `Severity` label and an advisory still yields no value
  (layout drift). Severity stays `unknown` (never guessed) and floors, ranges, affected
  judgement and priorities are unchanged. Fixture: `tests/fixtures/nginx_security_advisories_2026-12-17.html`.

- **The feedback tools no longer print host paths** (2026-12-16): `upstream_metrics.py` reported
  the file it wrote by absolute path, which stopped the daily loop at that step. It now prints the
  file name only. The queue, filer, evidence pack and release scripts no longer put the stop
  file's path, a production path or the file named by an `OSError` into their output (absolute
  paths become `<path>`; the filer summary says `"halted": "stop_switch"`). The filer log file
  and the redaction allowlist, filing caps and routes are unchanged.

- **early-warning exposure, severity and PHP evidence** (2026-12-16): `_exposure_class()` is now the
  only place that classifies published ports, using `ipaddress`: loopback, RFC1918/ULA, link-local
  and Tailscale (100.64.0.0/10) are never `public`, and an nginx published on a global address is
  `public` on any port (a `0.0.0.0:8080` edge was `local` before). Coolify's Tailscale-only bind is
  no longer labelled `public_listener`; `host_bindings` gains `private_network`. PHP keeps its 80/443
  filter. Official nginx images no longer carry `distro_backport_unverified`; the advice table uses
  `vendor_backport="n/a_official_upstream"` for them. An nginx.org advisory whose `Severity:` cannot be
  parsed is `unknown` (not `medium`) and raises an `nginx_severity_unparsed` feed gap. PHP cases carry
  `fixed_versions`, `published_at` and `fix_availability` (`same_branch`, `other_branch_only`,
  `unreleased`). The actionable severity set, Discord rules and KEV/EPSS handling are unchanged.

- **runner-prune says why a delete failed** (2026-12-15): the REPORT now carries `failed_reasons`
  (per target, the first 200 bytes of `rm` stderr, printable ASCII, absolute paths stripped),
  `failed_foreign_owned` (files below the target not owned by the runner user), `runner_dir_owner`,
  `runner_dir_mode`, `setpriv_ok` and `runner_dir_writable` (`test -w` as the runner user). The delete
  itself is unchanged.

### Added

- **Event core watchdog and installer** (2026-12-16): `HardshellScheduleStale` fires when the
  event core or a job timer has not succeeded within 1.5 times its interval plus 10 minutes
  (a task that never succeeded counts from its first run), and `HardshellEventNotifyFailing`
  when outbound notices fail or the notification settings are refused; both have promtool tests
  and runbook sections. `operations/install-hardshell-events.sh` installs
  `hardshell-events.service/.timer` (every minute), `hardshell-job@.service` and the job timers
  inert; `--enable --data-dir DIR` writes the job settings, stops
  `hardshell-autoremediate.timer` and enables the timers; `--verify` checks the inert or live
  state and the notice credentials (`/etc/hardshell-events/notify-*`, root:root 0600,
  passed with `LoadCredential=`); `--disable` rolls back and restores
  `hardshell-autoremediate.timer` only if it was enabled before.
  Operator steps: docs/ops/event-core.md §10.
- **Event core (`hardshell events tick`, inert until enabled)** (2026-12-16): pulls the active
  alerts from Alertmanager over loopback (no listening socket) and reads an inbox of webhook-v4
  payloads; routes each alert by a table fixed in code; requests only the owner-approved
  `restart-container <postiz>` and `runner-prune` through the ops queue; writes completion reports;
  resolves events when the alert clears or the daily report is clean; queues notices for what needs
  a person. State is one JSON file under a lock. Always checks the shared Stop Switch (exit 4).
  Design: `docs/ops/event-core.md`.
- **Event core follow-ups replace hand-written waits** (2026-12-16): after a remediation runs, the
  core looks again (15 minutes later for an alert, on the next daily report for runner residue,
  at most 48 h), asks once more after the ops queue's 24 h cooldown, and gives up after two tries
  with a `remediation_failed` notice. `hardshell events check add --kind
  alert-cleared|promql-empty|opsq-ok|case-cleared --after --every --tries --ref` registers a
  one-off check (read-only) that the same one-minute timer evaluates; a pass writes a report and a
  `resolved` notice, the last failed try a `check_failed` notice. A source that cannot be read is
  not a try and has a deadline.
- **Event core notices go to a generic webhook sink** (2026-12-16): only for what needs a person
  (`remediation_failed`, `new_critical`, `chronic_alert`, `approval_needed`, `check_failed`,
  `job_failed`, `review_due`, and `resolved` for something already told). The address and an
  optional HMAC-SHA256 key come from a root-only environment file; https, or http to loopback
  only, no credentials in the URL, no redirects. Each payload (`hardshell.event-notice/v1`) is
  rebuilt through the feedback redaction allowlist and its summary is text-checked; labels,
  container names and paths never leave, and alert names outside the rule files are `unlisted`.
  One notice per dedupe key per 24 h, at most 6 per hour and 30 per day, highest priority first;
  failed sends back off for 24 h. `hardshell events show <id>` gives the receiver the details on
  the host.
- **Deterministic scheduled jobs run from HardShell timers** (2026-12-16): `hardshell jobs run
  <task>` with a command table fixed in code (`score-report`, `feedback-queue`, `feedback-filer`,
  `evidence-pack`, `upstream-metrics`, `release-prep`, `review-weekly`), started by
  `hardshell-job-<task>.timer` through the hardened `hardshell-job@.service` as `orca-control`.
  Each run checks the shared Stop Switch, uses a dedicated clean clone at `origin/main` (never the
  production tree), keeps every script's own caps (the filer still files at most 5 per run and per
  day), pushes a heartbeat with its expected interval, and sends `job_failed` or `review_due`
  through the event-core sink. The filer runs only after that day's queue succeeded; the release
  PR is prepared on the first weekday of the month only.

- **early-warning: KEV promotion and a daily notify tier** (2026-12-16, owner decision): a case whose CVE is
  in the CISA KEV catalog (`intel/kev.py` `fetch_kev_catalog`, cached under `build/state/kev`) becomes
  `actionable`/`P1` even when its exposure is local, with `kev: true`, `kev_date_added` and `kev_listed` in
  the reason; only cases with valid evidence are promoted. A catalog older than 48 hours (or missing) promotes
  nothing and raises the feed gap `kev_stale_or_missing`. EPSS does not promote. Separately, `potentially_affected`
  cases with `exposure == "public"` and any severity except low/minor go to Discord as one notice per day
  (`deliver_early_warning_notify_tier`, own state file, deduplicated by `case_id`, at most 8 listed); they stay
  `potentially_affected`, never reach the HIGH delivery and do not fire `HardshellActionableCase`. The report
  gains `notify_tier`.

- **Optional Claude Haiku 5.5 fallback, off by default** (2026-12-15): used only for `uncertain`
  cases when the local LLM is unavailable or does not answer (timeout or HTTP error). Needs
  `providers.haiku.enabled: true` in the budget policy and your own `ANTHROPIC_API_KEY`; daily and
  monthly caps, `price_valid_until` and the response cache apply, one call per run. Only the
  validated `model_state` fields are sent. New metric `hardshell_watch_ai_rules_cases{choice}`;
  provider label `haiku` on the AI series. The share report needs
  `sudo operations/grant-orca-readonly.sh` to list `haiku` (the helper is a root-owned copy).

### Fixed

- **A local user can no longer stall `runtime-eol` or hide a Node.js from it** (2026-12-15): the
  scanner read every file named `node` to its end, so one huge sparse executable could keep the
  scan from finishing, and it silently dropped all but the first 200 paths. Reads are now limited
  per binary (512 MiB) and in total (600 s), a file swapped for a FIFO, device or symlink is
  refused, and up to 1000 binaries are taken one per file owner in turn. Anything left out is in
  `scanner_evidence.runtime-eol` (`not_fully_read`, `dropped_binaries`, `incomplete_roots`) and
  marks the scanner `failed` (report `partial`, `HardshellScannerFailed`). Unlike before, the
  findings from the binaries that were read stay in that report, also when a root's walk times out.
- **`install-hardshell-opsd.sh --verify` accepts the live unit's exposure score** (2026-12-14):
  the default `--threshold` is now 2.3 (was 2.0). The live unit scores 2.3 because
  `IPAddressAllow` stays limited to `127.0.0.1` (owner decision).
- **A leftover opsd drop-in no longer hides `/home` unnoticed** (2026-12-14): with the current
  unit the legacy `60-home-mode.conf` leaves `/home` an empty tmpfs (the cause of
  `runner_not_found`). `install-hardshell-opsd.sh` removes it (or stops if its content differs),
  and `--verify` fails on `sandbox_needed_paths`. Needs the new wheel and a reinstall.
- **Reinstalling hardshell-opsd no longer lets a queued request run mid-install** (2026-12-13):
  `install-hardshell-opsd.sh` wrote new helpers before `daemon-reload` had finished, and a queued
  `runner-prune` ran them under the old unit and failed with `runner_not_found`. The installer now
  stops `hardshell-opsd.path`, `.timer` and `hardshell-autoremediate.timer`, waits for a running
  `hardshell-opsd.service` to finish, rewrites units and helpers, reloads, and only then starts
  the triggers that were active or enabled.
- **A larger weekly report is still shared with orca-control** (2026-12-10): the share step skips a
  file over its cap, the weekly report was already 116 MB against 128 MiB, and a skipped weekly
  copy raised no alert. The default cap is now 256 MiB (`HARDSHELL_SHARE_MAX_BYTES`, the bound the
  readers already use); reports are still copied whole with the same permissions, or not at all.
  `HardshellSharedStale` now also fires for `weekly-latest.json` older than 8 days.
  `score_report.py` reads the daily and weekly reports one finding at a time: on the same files its
  peak fell from 495 MiB to 36 MiB. Needs `sudo operations/grant-orca-readonly.sh` (the helper is
  a root-owned copy) and a rule merge on the host.
- **`hardshell watch` no longer loads the weekly report whole** (2026-12-10): reading the ~110 MB
  report for the distro-nginx evidence peaked at about 450 MiB under the unit's `MemoryMax=512M`
  with `OOMPolicy=stop`, so a somewhat larger report would have stopped monitoring. The report is
  now read one finding at a time (`report_stream.py`, standard library only); on the same report a
  whole `watch` run peaks at 56 MiB and publishes the same cases. `MemoryMax` is unchanged. No
  root step: `sync-hardshell` is enough.
- **Scan staleness is still detected after a Pushgateway restart** (2026-12-10): the host rebooted
  at 04:02, the Pushgateway keeps no persistence, and `hardshell_scan_timestamp{mode="weekly"}`
  was gone until the next Sunday, so `HardshellScanStale` could not fire for it. Each
  `hardshell watch` run now restores an absent `hardshell_scan_timestamp` /
  `hardshell_scanner_ok` from the newest report in `reports/`, with the report's own timestamp.
  Present series are never replaced; `bin/metrics.sh` takes the same `flock` on the report
  directory. No root step: `sync-hardshell` is enough.
- **trivy rootfs scan survives files that vanish mid-walk; failed scanners alert** (2026-12-07): a
  deleted SQLite `-shm` file (`~/.codex/goals_1.sqlite-shm`) aborted the whole daily rootfs scan
  (`scanner_status.trivy: failed`). The rootfs scan now passes `--skip-files` for
  `**/*-shm`, `**/*-wal`, `**/*-journal`, `**/LOCK`, `**/.lock` and `**/*.lck` (no directory is
  skipped and `*.lock` package manifests are still scanned), and reruns once when stderr is a
  walk / lstat "no such file or directory" error. The rerun is recorded as
  `scanner_evidence.trivy.retried: true` with `first_error`; a second failure stays `failed`.
  `bin/metrics.sh` pushes `hardshell_scanner_ok{mode,scanner}` (1 ok, 0 otherwise) and the new
  `HardshellScannerFailed` warning alert fires on `== 0` (needs `apply-monitoring`).
- **hardshell-opsd no longer refuses `apply-monitoring` with an untrusted script chain**
  (2026-12-05): `ProtectHome=tmpfs` made `/home` a mode-1777 tmpfs inside the sandbox, which the
  script-chain trust check (unchanged) rejects as world-writable on every run. The unit now uses
  `ProtectHome=read-only` with the existing `ReadWritePaths` (exposure 2.2, threshold 2.2; the
  `TemporaryFileSystem=/home:mode=0755` alternative scores 2.3), so the check sees the host's real
  `/home`. `install-hardshell-opsd.sh --verify` gains `sandbox_script_chain`, which runs the same
  trust check inside the unit's sandbox (`hardshell opsd check-script-chain` under `systemd-run`)
  and fails on `ProtectHome=tmpfs` with paths under `/home`. After reinstalling, remove the host
  drop-in `60-home-mode.conf` (docs/ops/ops-request-queue.md 7.1).
- **Local LLM fallback can finish a case; AI failures carry a reason** (2026-12-05): the LLM
  request timeout was 55 s while qwen3:1.7b on 1 CPU takes up to ~60 s per call, so with Jev
  down the only LLM call of a run always ended `failed` and the rest hit the 30 s run clock.
  Limits are now per provider and set in `ai-policy.json` (`timeout_seconds`,
  `run_budget_seconds`, `max_calls_per_run`): Jev 10 s per call within 30 s, LLM 90 s and one
  uncached call per run. A call starts only if its full timeout fits in the provider's
  remaining budget (the timeout is also the hard deadline); cases past the allowance are
  deferred (`run_time_budget` / `run_call_limit`) without using the daily cap, and cache
  replays stay free. A failed call keeps `ai_review.<provider> == "failed"` and adds
  `failure_reasons` (`timeout`, `http_error`, `parse_error`) plus
  `hardshell_watch_ai_run_failures{provider,reason}`. `hardshell-watch.service`
  `TimeoutStartSec` 240 -> 300 (needs `systemctl daemon-reload` after install). Until that
  unit is installed, `watch_deadline_seconds` (ai-policy, default 210, from process start)
  keeps the AI phase safe on its own: a Jev/LLM call starts only if elapsed + its full timeout
  + 15 s fits, otherwise the case is deferred as `watch_deadline`.
- **AI readiness is per provider; exit 3 no longer fails the watch unit** (2026-12-05):
  with Jev unavailable (`typesafe_login_missing`) and the local LLM ready, the all-providers
  gate deferred every case (`ai_pipeline_unavailable`) and the LLM never ran, defeating the
  documented Jev-down fallback. `triage_batch` now runs with whichever providers are ready:
  Jev down records `jev: skipped / jev_unavailable` and the LLM runs within its own budget and
  run-time limit, highest priority first; LLM down records `llm: skipped / llm_unavailable` for
  cases Jev marks relevant or uncertain. Only when no provider is ready are cases deferred.
  Exit 3 is unchanged while any provider is unavailable, but `hardshell-watch.service` now has
  `SuccessExitStatus=2 3` (via `50-share-report.conf`), so the unit is no longer marked failed
  on every run; exit 1 still fails it. Needs `sudo operations/grant-orca-readonly.sh` on the host.

- **Shared outputs froze while AI was unavailable** (2026-12-03 to 12-05):
  `/var/lib/hardshell-shared/{early-warning,daily-latest}.json` were only published
  after a watch exit of 0 or 2, so AI being down (exit 3) stopped the bot and the RSI
  score report from seeing new detection output. `share-report finish` now runs in
  `ExecStopPost` and publishes on exit 0, 2 and 3 (not 1, signals or timeouts); exit 3
  stays a failed run. `version.json` gains `watch.share_decision` and `ai` (provider
  status and reason, `call_failed`). New metrics `hardshell_watch_ai_ready{provider}`,
  `hardshell_watch_exit_status` and `hardshell_shared_file_timestamp{file}`; new alerts
  `HardshellAIUnavailable` and `HardshellSharedStale`. Needs
  `sudo operations/grant-orca-readonly.sh` and a rule merge on the host.

### Autonomous Defense

- **Jev-first AI triage**: the local LLM now runs only for cases Jev marks
  `review`/`uncertain` (or when Jev is unavailable); `model_state()` accepts
  nginx and distro-package cases with strict, normalized fields; backlogs are
  ordered by exposure/severity and spread over the daily caps with a reported
  deferral list; new `hardshell_watch_ai_*` cost metrics. See
  `docs/ops/monitoring.md`.
- **RSI stage-0 data collection**: `docs/rsi/ledger.jsonl` (seeded with the five
  owner-approved changes of 2026-12-04/05), `scripts/rsi/validate_ledger.py`, and the
  read-only `scripts/rsi/score_report.py` that writes one `hardshell.rsi-score/v0`
  record per run (source inventory, scan health, alert volume, case counts, gaps as
  `unknown`). The bot runs it daily from its own Orca automation; no new host timer.
  `hardshell-opsd.timer` gains `OnActiveSec=2min` so the #80 timer test passes. See
  `docs/rsi/security-check-vps.md` §10.
- **RSI stage 0 specification for the Security check VPS bot** (docs only):
  scoring loop, improvement ledger, stages 0-2, meta-loop, immutable scope,
  open items and read-only baseline plan in `docs/rsi/security-check-vps.md`.
  Nothing is implemented or enabled.
- **SignalEvent v1 (O0, observe-only)** (#32): versioned event/evidence schema
  (`schemas/signal-event.v1.schema.json`, `hardshell.events`), with
  OBSERVED/PARTIAL/STALE/UNKNOWN states, self-reported/witnessed/signed trust
  and redaction markers. Pure adapters convert scan reports, watch cases and
  gaps, and guard trips without changing those formats.
  `hardshell events export <report>` prints NDJSON; `hardshell events schema`
  prints the schema. Trust boundaries and versioning:
  `docs/autonomous-defense/o0-trust-boundaries.md`.
- **SignalEvent 1.1 (additive)** (#35): new kinds `tool.call.request`,
  `egress.attempt`, `secret.access` and `policy.status`. Events of these kinds
  must declare `schema_version: "1.1"`. 1.0 records and all existing adapter
  output validate unchanged and stay `1.0`.
- **E0 fixture catalog (O4)** (#35): 13 synthetic, replayable scenarios under
  `tests/fixtures/e0/` (3 normal, 5 unauthorized, 5 failure), each a SignalEvent
  trace plus an expected `allow`/`deny`/`pause` verdict, the worst evidence
  state and the fields that must be witnessed. A checker
  (`tests/e0_harness.py`) validates schema, digests, replay determinism and
  evidence-grading consistency. There is no enforcement yet: the fixtures are
  the acceptance tests for #33. Docs: `docs/autonomous-defense/e0-fixtures.md`.

### Added

- **RSI upstream review records** (2026-12-15): spec §1.5 adds six review records next to §1.4
  (`ops_issues_filed`, `upstream_fixes_shipped`, `signal_to_release_days`,
  `unreleased_fix_age_days`, `biz_requirements_raised`, `evidence_pack_coverage`), printed by
  `scripts/rsi/upstream_metrics.py`. They are not §1 scores. Ledger: `rsi-20261215-002`
  (proposed, medium).
- **Monthly release preparation** (2026-12-15): `scripts/release/prepare_release.py` moves the
  Unreleased changelog into the next minor version, bumps `pyproject.toml`, `__version__` and
  `uv.lock`, and with `--open-pr` opens the release PR listing the merged PRs since the last tag.
  It never tags, releases or merges. Docs: `docs/feedback-loop.md` §5.
- **Evidence pack `hardshell.evidence-pack/v0`** (2026-12-15): `scripts/feedback/evidence_pack.py`
  computes six measures (verified defence outcomes, MTTD, MTTR, false-positive rate, cost per
  case, owner burden per week) from local records. A measure without a source stays
  `{"value": "unknown", "gap": ...}`; the pack holds no identifiers and is rebuilt through the
  redaction before it is written. Schema: `schemas/evidence-pack.v0.schema.json`. Signing and
  the Trust Page stay with Solo Guardian (`--canonical-out` writes the bytes to sign).
- **Feedback issue filer** (2026-12-15): `scripts/feedback/filer.py` files `proposed` queue rows
  as issues. The repository and labels come from each signal's fixed route, never from the row:
  generic product defects (rule logic, install friction) to `0xshugo/hardshell` with
  `ops-origin` or `install-friction`, no earlier than 7 days after first seen unless the fix is
  merged; anything showing the host's live posture to the private `0xshugo/hardshell-business`
  (checked private first). Dry run unless `--apply`, at most 5 new issues per run and 5 per day,
  write-ahead `filing` state so an issue is never created twice, dedupe against this account's
  own issues by marker, redacted text only, and nothing at all while the shared ops stop file
  exists. Docs: `docs/feedback-loop.md` §3.
- **Feedback queue** (2026-12-15): `scripts/feedback/feedback_queue.py` turns the RSI score
  records, the bot's self-evaluation, merged PRs and the ALERTS history into one redacted JSONL
  row per signal (chronic alerts, case reversals, silent scanner failures, AI unavailability,
  owner burden, install friction, missed detections, unreleased fixes) with a destination,
  status and dedupe key. Local only; nothing is sent. Docs: `docs/feedback-loop.md` §2.
- **Redacting export for the operations feedback loop** (2026-12-15): `hardshell.feedback.redact`
  rebuilds every exported record from allowlisted, validated fields (counts, rates, durations,
  CVE IDs, listed products and versions, HardShell's own alert, metric and reason names). Unknown
  fields fail closed, and rendered text is checked against deny patterns (addresses, URLs, paths,
  digests, fingerprints, tokens, tracker references, this host's name). Docs:
  `docs/feedback-loop.md`.
- **Ops request queue (shipped disabled)**: a root-side queue so the bot can run the
  pre-approved Tier-1 operations without waiting for a human. `orca-control` drops a
  JSON request (`hardshell ops request <verb> [args] --reason ... --ref ...`) into
  `/var/spool/hardshell-ops/requests` (1730, group `hardshell-ops-req`); the hardened
  root oneshot `hardshell-opsd` (`.path`-triggered, systemd-analyze 2.0 OK) claims it
  with the broker's private-rename, owner and symlink checks, validates it against a
  fixed 8-verb allowlist (`sync-hardshell`, `reload-alerts`, `apply-compose
  <svc>`, `apply-monitoring`, `timer-start|restart`, `service-start|restart`) with
  per-verb argument enums, honours both Stop Switch files, applies a persistent
  10/hour rate limit and writes `results/<id>.json`, a hash-chained append-only audit
  log and Pushgateway counters by verb and outcome. `hardshell ops result <id>` reads
  the answer back. `operations/install-hardshell-opsd.sh` supports `--dry-run`,
  `--verify` (hardening receipt) and prints the rollback; enabling is a separate
  `--enable-queue`. Threat model, audit trail and the Stop Switch:
  `docs/ops/ops-request-queue.md`. Review hardening: request age is measured from the
  ctime taken before the claim rename (so requests queued during a Stop Switch expire);
  `apply-monitoring.sh` and every parent directory must be root/shugo-owned and not
  group/other-writable (runner and `--verify`); per-run claim and time budgets, deletion
  of oversize files, capped retention, a single-run `flock`, 90-day request-id index,
  `CAP_KILL` with `timeout_kill_failed` reporting, 500-char result tails with a log
  reference, and path/service start limits that degrade a flood to the timer.
- `hardshell executor serve|submit|audit-verify`: HCAP G2 executor daemon skeleton
  on a peer-credential-checked unix socket. Dry-run by default; adds size and rate
  limits, a durable apply quota, a kill switch (`hardshell-ops.STOP` plus its own
  `STOP`), an UNKNOWN latch, a hash-chained audit log and a Pushgateway metric.
  Ships a systemd unit, sysusers/tmpfiles and `install-hardshell-executor.sh
  --dry-run`, none of them installed. Design: `docs/hcap-executor-daemon.md`. (#23)
- Executor socket identity: a dedicated non-login `hardshell-broker` user (sysusers,
  sole member of `hardshell-exec-clients`) is the only allowed peer. The daemon
  resolves `allowed_peer_users` (default `["hardshell-broker"]`) by name at start and
  fails closed if the user is missing. Login users such as `shugo` are not allowed.
- `install-hardshell-executor.sh --dry-run` now announces every step, and `--verify`
  plus `hardshell executor hardening-receipt` run read-only post-install checks
  (`systemd-analyze security` ≤ 2.0 "OK", socket owner/group/0660, apply off, STOP
  paths, service user, client identity) and write a JSON receipt to
  `/var/lib/hardshell-executor/hardening-receipt.json`. (#23)

## [0.1.0] - 2026-11-29

First tagged release. It covers everything on `main` from the initial import
(2026-10-22) through PR #56 (2026-11-29). Items without a PR number landed
before the PR-based workflow, mostly in the initial import.

### Scanners

- **Built-in system scanner** (no external tools): OS packages, SSH config,
  firewall, fail2ban and Docker audit.
  - Docker daemon and container isolation checks: daemon and socket exposure,
    namespaces, capabilities, seccomp/AppArmor, devices, host-root mounts and
    Linux LSM posture.
  - Docker–UFW bypass detection (`SYS-DOCKER-UFW-BYPASS`, critical). It fires
    when UFW is active, `DOCKER-USER` has no `DROP`/`REJECT`, and containers
    publish non-80/443 ports on wildcard addresses. Wildcard-bound database
    ports are raised to critical, and self-hosted admin and AI ports to high.
    (#40)
- **trivy (rootfs)** wrapper:
  - Records a redacted stderr tail and a failure kind
    (`scanner_nonzero` / `scanner_invalid_report`) in `scanner_evidence`
    when trivy fails. (#36)
  - Redacts structured and quoted secrets (JSON keys, escaped values,
    truncated secrets) before any diagnostics are saved, and clears stale
    failure evidence at the start of each scan. (#37)
  - Skips container storage, pseudo filesystems, temp directories and
    volatile agent-runtime directories, so files that vanish mid-walk no
    longer abort host scans. (#39)
  - Findings keep trivy's `Target` / package path (`location`), so a CVE can
    be traced to the file or venv it lives in. (#54)
- **trivy-image** (new): CVE-scans the images of running containers. It uses
  the local Docker daemon read-only, argv only (no shell), and pins the exact
  image ID each container runs. Images are de-duplicated by ID. Each image has
  its own timeout, and the whole run has a time budget. Findings carry the
  image ref/ID, container names and the path inside the image. (#54)
- **grype**: errors such as a missing vulnerability DB or unparseable output
  now fail loudly instead of being reported as `ok` with 0 findings. grype is
  no longer part of the scheduled weekly scan and is kept for manual
  cross-checks. (#55)
- **lynis** and **nuclei** wrappers. nuclei targets are checked to be
  `http`/`https` before it runs.
- **ssl** certificate expiry scanner (`/etc/letsencrypt` auto-discovery or
  explicit cert paths).
- **AI agent registry scanner** (`agent-registry`): read-only checks for
  agent kill switches and writable tool exposure, plus a Hermes registry
  collector (`hardshell collect-hermes-registry`).
- **MCP / tool posture scanner** (`tool-mcp`): network egress allowlists and
  audit logging for MCP servers.
- **Secret config scanner** (`secret-config`): plaintext and unscoped
  credential metadata.
- Every scanner wrapper is auto-detected, skips cleanly when its tool is
  missing, and runs as an argument vector without shell interpolation.

### Early warning (`hardshell watch`)

- nginx early warning for public-edge CVEs: runtime nginx inventory,
  nginx.org advisory fetching through the allowlisted `PoliteSource`, and an
  `nginx-upgrade` playbook. (#42)
- PHP ChangeLog CVE parsing and a `php-upgrade` playbook. (#42)
- PHP runtime collection runs in parallel within a bounded overall budget.
  (#39)
- Detects Coolify redeploys that revert embedded nginx to an older cached
  tag, and detects nginx embedded in application images. (#46)
- `coolify_recreate_*` gaps carry `exposure_context` (host bindings,
  networks, proxy presence), so internal-only containers are not weighted
  like the public edge. (#47)
- The PHP probe is gated on image metadata. Containers whose images do not
  ship PHP are no longer probed with `docker exec`, which removes false
  `php_runtime_unverified` coverage gaps. (#55)
- Distro-packaged nginx (for example Debian with backported fixes) is judged
  against the trivy-image package scan instead of upstream nginx.org fix
  floors. Packaging is taken from image metadata (`packaging_evidence`), not
  from the image name. (#56)
- Guardian status lists coverage gaps, actionable cases and remediation
  state in `hardshell status`, and sends Discord lifecycle alerts
  (`approve_then_apply` templates). (#42)

### CTI enrichment

- EPSS exploit probability and CISA KEV enrichment (`hardshell scan
  --enrich`), with risk scoring (severity × exploit factor) and prioritised
  output.
- Bounded OSV.dev / GHSA advisory lookup, including CVE-less GitHub Security
  Advisories for self-hosted stacks (n8n, Coolify, Traefik, Caddy), with
  response-size caps. (#40)
- Optional LLM analysis (`claude -p`) with a timeout, for contextual
  remediation advice.

### Monitoring rules

- Prometheus alert rules and a host-health collector. (#49)
  - HardShell: `HardshellWatchStale`, `HardshellActionableCase`,
    `HardshellDiscordNotifyFailing`, `HardshellFeedGaps`,
    `HardshellCoverageGapsGrowing`, `HardshellScanStale`, and the
    *new*-finding alerts `HardshellNewCriticalFindings`, `HardshellNewKEV`
    and `HardshellNewHighEPSS`. The new-finding alerts replace the
    always-firing totals that paged every hour without new information.
  - Host: disk, available memory, inactive systemd units, and Orca server
    task and memory limits and OOM kills.
- `hardshell watch` metrics are pushed to Prometheus Pushgateway. (#43)
- Orca server `memory.high` and session reaper alerts. (#52)
- Container `HighMemoryUsage` is judged on the working set instead of usage
  that includes page cache, which stops false alerts after bursty jobs.
  (#53)
- Alert groups are merged into an existing Prometheus config with
  `merge-alert-groups.py` / `apply-monitoring.sh --merge`, with rule tests.
  (#49, #53)

### Ops tooling

- Cron wrapper scripts under `bin/` (daily and weekly scans, Discord status,
  metrics push, scratch sync). They resolve paths from the script location
  and the owning user, so they behave the same under root cron.
- systemd units for `hardshell-watch`. The interval drop-in now keeps
  `OnBootSec`, so the watch runs again after a reboot. (#51)
- `hardshell ops-check` and an ops-health monitor automation. (#42)
- Production early-warning output and the latest reports are shared
  read-only with `orca-control` through a root-owned helper. (#45) The
  default share size cap is raised to 128 MiB, and each file's share result
  is recorded in `version.json`. (#48)
- SSL auto-renewal only runs for findings of medium severity or above, which
  stops daily `certbot renew` and nginx reloads. (#43)
- Signed posture export (`hardshell posture-export`). (#40)
- Dependency updates with a synchronised `uv.lock` (#38), and a CI action
  bump (#50).

### Security hardening and control plane

- **Hardshell Control Adapter Protocol (HCAP)**: typed contracts,
  fail-closed adapter discovery through the `hardshell.adapters` entry-point
  group, application security manifests, and a Coolify reference adapter
  with independent deployment readback.
- **HCAP v0.2 signed executor reference contract**: dual Ed25519 signature
  verification, local resource and operation policy, a replay ledger, and a
  bounded Coolify handler. The direct-write bypass is removed. This is a
  reference implementation; a production daemon and host isolation are still
  gated.
- The signing key path is passed straight to OpenSSL, and the executor
  verifier is reused for posture export. (#40)
- **Local AI runaway and cost circuit breaker** (`hardshell guard
  status|check|kill|reset`). It is SQLite-backed and works fully offline,
  with rate limits, duplicate-action loop detection, daily and monthly spend
  caps, error-storm trips and a manual kill switch. Its append-only audit
  ledger stores only action fingerprints. (#41)
- The Docker image runs as a non-root user. CI runs with a read-only
  `GITHUB_TOKEN` and SHA-pinned actions.

### Documentation

- Official overview and Solo Guardian links in the README. (#44)
- Ops docs: VPS guardian runtime, weekly ops, monitoring, and nginx-gap
  notes.

[0.1.0]: https://github.com/0xshugo/hardshell/releases/tag/v0.1.0
