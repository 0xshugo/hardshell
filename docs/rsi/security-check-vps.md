# RSI stage 0 — Security check VPS (specification)

Status: **specification, plus the stage-0 data collection described in §10** (the seeded ledger and the read-only score report). Stages 1 and 2 are not implemented or enabled. No timer, service or systemd change is part of this document. Stage 0 means "score and log, change nothing".
Scope: the HardShell operations bot `Security check VPS` (Orca, user `orca-control`) and the detection and reporting rules it operates on this VPS.
Origin: request from Shugo via あらもと (approved). Pattern borrowed from aoi-nexus `docs/rsi.md` and `docs/governance.md` (immutable scope), adapted to this bot.
Related: [`../ops/runbook-alerts.md`](../ops/runbook-alerts.md) (SLAs, Needs-you escalation), [`../ops/monitoring.md`](../ops/monitoring.md) (metrics), [`../ops/weekly-ops.md`](../ops/weekly-ops.md), [`../ops/vps-guardian-runtime.md`](../ops/vps-guardian-runtime.md), [`../autonomous-defense/o0-trust-boundaries.md`](../autonomous-defense/o0-trust-boundaries.md) (SignalEvent).

## 0. Purpose

Let the bot measure how good its own detection and reporting are, record proposed improvements, and later adopt some of them, without ever touching the security boundary. The order is fixed: **measure first, propose second, adopt last**. Thresholds that need a baseline are left open on purpose (§7).

Principles:
- Scores come from deterministic, recorded facts. An LLM judgement may be stored as a side value but is never the score.
- Missing data is `unknown`, never zero and never "good". Absence of events is absence of evidence (same rule as SignalEvent).
- Detection must not get weaker because a number improved (§6).

## 1. Scoring loop

One score record per **subject** and **period**. Stage 0 computes them read-only from existing outputs. Where a source does not exist yet it is listed as a **gap**; stage 0 does not create it.

### 1.1 Was the detection real?

| Score | Definition | Data source |
|---|---|---|
| Case reversal rate | Cases whose status later moved `potentially_affected`/`actionable` → `not_affected`, by `reason` (for example `distro_backport_fixed`, the postiz nginx case), over cases that were ever flagged | `build/early-warning.json` `cases[]` (`status`, `reason`, `distro_evidence`), compared across runs |
| Case confirmation rate | `potentially_affected`/`needs_evidence` cases later confirmed `actionable`, or confirmed by an owner action (playbook applied, version changed) | same, plus the Orca item answer and the Linear AOI record |
| Advisory miss | An advisory the owner or an external source reported about an asset that `hardshell watch` and the scanners had not flagged at that time | Linear AOI / Orca item text that cites an advisory id; matched against `cases[].advisory_id` and `findings[].id` in `reports/*.json` at the time |
| KEV real vs stale | A new `in_cisa_kev` finding counted as real if the asset is in the running inventory and the package is present (not build-time only, not a removed image); stale if the CVE was already known earlier or the asset is gone | `reports/daily-*.json` / `weekly-*.json` `findings[]` (`in_cisa_kev`, `location`, `metadata.image_ref`), `hardshell_kev_count{mode}`, inventory from early-warning `observed_runtimes` |
| Alert false-alarm rate | Alerts that resolved without any owner or bot action, or were recorded as a known false positive in the runbook ("誤検知" cases such as a scanner DB bulk update) | Prometheus `ALERTS` / `ALERTS_FOR_STATE` history (retention 15d), Alertmanager `GET /api/v2/alerts`, Orca item outcome |

Gaps for this block:
- `early-warning.json` is overwritten on each run. Cross-run status changes need a retained history. The dated `reports/*.json` exist for scans; for watch there is no retained per-run case history in the shared dir. **Gap: case-status history.** The baseline (§8) starts by snapshotting it read-only.
- Prometheus retention is 15 days, so alert history older than that is not available. **Gap: long-term alert history.**
- There is no ground-truth label store. "Real" is decided by the labelling method in §7 (open).

### 1.2 Did the report make the owner act?

| Score | Definition | Data source |
|---|---|---|
| Action rate | Orca items (`Needs you`) and critical alerts that led to an owner decision or change (approved plan, PR merged, silence with reason, rule change), over all raised | Orca item state and answers, Linear AOI links, merged PRs referencing the item |
| Ignored / deferred / auto-closed | Items left open past the SLA, answered "not now", closed without action, or superseded by a later item | Orca item state and answers; `hardshell-alert-triage` `seen.json` / `pending.json` for what was raised |
| Time to acknowledge | Fire time (`activeAt`) to the first ack (Orca/Linear comment or 👀) versus the SLA: critical 2 h (08:00–23:00 JST) or 10:00 JST for night fires; resolve within 24 h; warnings reviewed daily 09:00 JST; chronic warning at 72 h | Prometheus `activeAt`, Orca item timestamps, Linear AOI comment timestamps |
| Chronic alert count | Alerts firing more than 24 h and more than 72 h | `GET /api/v1/alerts` (same query as `weekly-ops.md` §5) |
| Noise per owner decision | Number of alerts, items and Discord notifications per owner-visible decision | Alertmanager, Orca items, Discord (not readable by the bot; see gap) |

Gaps:
- The bot does not read Discord (`runbook-alerts.md` §4). Discord reactions used as ack are **not observable**; only Orca/Linear acks count until the owner decides otherwise.
- Orca item answers are not stored in this repo. The bot may only read the items it can reach. **Gap: a durable export of item outcomes.**
- Ack time for warnings is a daily review, not an event; it is scored as "reviewed that day: yes/no".

### 1.3 Scan health

| Score | Definition | Data source |
|---|---|---|
| Scan success | Runs with `status=="complete"` over runs due, per `mode` (daily, weekly) | `reports/<mode>-*.json` `status`, `scanner_status` |
| Scanner silent failure | A scanner reporting `ok` with 0 findings where evidence says it could not work (the grype case: failed DB or stale DB returning 0). Count of `scanner_status=="failed"` with `scanner_evidence.failure`, plus cross-checks (a scanner that is 0 for N consecutive runs while others are not) | `scanner_status`, `scanner_evidence[*].failure`, `hardshell_scanner_findings_total{scanner}` |
| Staleness | `time() - hardshell_scan_timestamp` and `hardshell_watch_last_run_timestamp`; count of `HardshellScanStale` / `HardshellWatchStale` fires | Pushgateway, Prometheus |
| Delay | Planned vs actual start (daily 06:00, weekly Sunday 07:00) and `elapsed_seconds` | report `timestamp`, `scanner_evidence["trivy-image"].elapsed_seconds` |
| Coverage | `hardshell_trivy_image_images{state=total\|scanned\|skipped\|failed}`, `skipped` reasons (`budget_exhausted`, timeout), `coverage_gaps` by `reason`, `blocks_status` count, `feed_gaps` | metrics.sh metrics, `early-warning.json` |
| AI-analysis readiness and budget | Share of runs with `ai_readiness` ready vs unavailable, by `reason`; budget-exhausted or `watch --ai` exit 3 counts; whether detection continued (it must) | `early-warning.json` `ai_readiness`, `build/state/ai/` (read only), exit codes in `version.json` `watch` |

Gaps:
- The monitor has no metric for AI budget state; it exists only in `ai_readiness` and the exit code. **Gap: no Prometheus series for ai_readiness.** Stage 0 reads the JSON; adding a metric is a later, owner-approved change.
- `grype` is not run in periodic scans (2026-11-29), so a grype-type silent failure can only be scored where a scanner is actually run; the cross-check above is the general form.

### 1.4 Purpose fit

The scores above say how good detection and reporting are. This part asks whether they protect the VPS and whether the bot's work served that. The bot's daily self-evaluation runs at 07:30 JST for the previous JST day; its procedure is in the bot home, `memory/rsi-daily.md`. It now also records the two checks below. They are review records, not §1 scores: judgements in them are side values (§0), `score_report.py` does not compute them, and a source that cannot be read makes the result `unknown`.

**(1) Defense-pipeline fit**, checked against the previous day's real data (Prometheus `ALERTS`, `/var/lib/hardshell-shared/`):

| Item | What is recorded |
|---|---|
| Stage gaps | For each stage — detect, prioritize, notify, remediate, report-done — the gap, with one piece of evidence |
| Outcome of alerts and criticals | Every alert that fired and every new critical finding, classified as remediated automatically, awaiting approval, under investigation, or left unhandled. Unhandled counts as a failure |
| Chronic alerts | Alerts firing for 72 h or more, or 3 or more times in 7 days. A root-cause investigation must be started the same day |
| Next actions | A next action for each gap (worker, PR, item or approval request). Earlier actions are checked for whether they changed the outcome numbers |
| Missed by the bot | Anything the owner pointed out first counts as `missed_proactive`, and the check list is extended so that it is caught next time |

**(2) Activity purpose fit:**
- the main activities that served the bot's role (`SOUL.md`: HardShell health, findings and code drift; checks of merged changes for leaked secrets and risky code) and the owner's goal (protect this VPS from cyber threats);
- the activities that drifted from it (unrequested work, out of role, the means becoming the end), with a count;
- the next-day fix for each drift.

**Self-evaluation fields:** `purpose_aligned`, `purpose_drift`, `drift_fix`, `concept_gaps`, `chronic_alerts`, `actions_started`.

**Weekly (Monday) review** adds: the weekly trend stage by stage and whether the VPS is better protected than the previous week; a rough share of the week's activity that fit the purpose; whether the role itself needs revisiting.

A next action grants no new permission: it stays within §6 and the delegation policy.

Origin: owner direction 2026-12-13 (relayed by bot あらもと). First output: 2026-12-14 07:30 JST.

### 1.5 Upstream feedback (review records)

Does what operations teach reach the product? Six **review records**, kept next to §1.4 and in the same way: they are not §1 scores, `score_report.py` does not compute them, they change no threshold and no stage, and a source that cannot be read makes the record `unknown`. Moving any of them into the §1 scores needs a separate owner-approved PR (§6 item 7, §9).

| Record | Definition | Source |
|---|---|---|
| `ops_issues_filed` | Issues filed from the feedback queue, total and in the last 7 days, by repository (Community, business); also duplicates found and rows still waiting | feedback queue rows with status `filed` / `duplicate` ([`../feedback-loop.md`](../feedback-loop.md) §2–3) |
| `upstream_fixes_shipped` | Of the Community ops issues, those closed by pull requests whose merge commits are in the latest release tag (in a tag, not merely merged) | `gh issue view` (`closedByPullRequestsReferences`), `gh pr view` (`mergeCommit`), `git merge-base --is-ancestor` |
| `signal_to_release_days` | First observation of the signal (`first_seen`) → the first tag that contains its fix; median and max | queue `first_seen`, tag dates |
| `unreleased_fix_age_days` | Age of the oldest `fix:` commit on `origin/main` that no release tag contains; with the number of such fixes | `git log <latest tag>..origin/main` |
| `biz_requirements_raised` | Requirements filed in `hardshell-business`, and how many of them were decided (closed) | queue rows, `gh issue view` |
| `evidence_pack_coverage` | Share of the six evidence-pack measures that are not `unknown`, from the latest pack | `evidence-pack-YYYY-MM.json` ([`../feedback-loop.md`](../feedback-loop.md) §4) |

`scripts/rsi/upstream_metrics.py` prints them as one `hardshell.rsi-upstream/v0` record (read-only; `gh` is used for `view` calls only). The bot adds the record to the Monday review, next to the §1.4 checks. Values when this section was added (2026-12-15): `ops_issues_filed` 0, `biz_requirements_raised` 0, `unreleased_fix_age_days` about 16 (v0.1.0 of 2026-11-29 is the only release).

Origin: owner decision 2026-12-15, full automation of the feedback loop. Ledger: `rsi-20261215-002`.

## 2. Improvement ledger

Append-only. Entries are never edited or deleted; a state change is a new line that references the entry id.

- **Where:** `docs/rsi/ledger.jsonl` in this repo (one JSON object per line), created by the first ledger PR, not by this spec. A human-readable view may be generated from it. Changes arrive only by PR, so git history is the audit trail.
- **Why a file in the repo and not a runtime store:** review and approval are the PR; the bot has no write path outside PRs for this (Tier 0).

Entry format:

| Field | Meaning |
|---|---|
| `id` | `rsi-YYYYMMDD-NNN` |
| `date` | ISO date (JST) |
| `event` | `proposed` / `approved` / `rejected` / `adopted` / `rolled_back` / `abandoned` (each a separate line for the same `id`) |
| `change` | What changed, in one sentence, and the class from §3 (`rules`, `reporting`, `scan`) |
| `targets_score` | Which score from §1 it is meant to move, and the direction |
| `baseline` | Value, window, sample size and source of that score before the change. `unknown` is allowed only at stage 0 |
| `evidence` | Reports, case ids, alert names and time ranges that motivate it (references, no raw secrets or hostnames beyond what the repo already carries) |
| `guard_scores` | Scores that must not get worse, and the worsening condition that triggers rollback |
| `risk_class` | `low` / `medium` / `high` (§4) |
| `reduces_detection` | `true` / `false` (§6; `true` always needs explicit owner approval) |
| `status` | Current state derived from the latest `event` |
| `approver` | Owner identity and the approval reference (PR approval or Orca item). Empty until approved. At stage 2 auto-adoption: `auto:stage2` plus the rule that qualified it |
| `rollback` | The exact reversal (usually `git revert <sha>` plus `reload-alerts` or `sync-hardshell`) and who runs it |
| `links` | `pr`, `commit`, `linear` (AOI issue), `orca_item` |

Linking: each entry names its PR and AOI issue; each such PR body names the ledger id. A PR that changes rules but has no ledger entry is not an RSI change and gets no RSI treatment.

## 3. What may be improved

Everything changes through a PR to this repo and the existing delivery path (`sync-hardshell`, `reload-alerts`). The bot never edits the production tree directly.

**(a) Decision rules**
- early-warning classification (`actionable`, `potentially_affected`, `needs_evidence`, `not_affected`) and `reason` logic;
- severity weights and priority (P-levels), alert thresholds in `rules/*.yml` (for example the `HardshellNewCriticalFindings` margin of 10), `for:` durations;
- exclusion rules, each with a required `reason` (such as `php_probe_exclude`).

**(b) Narrowing reports**
- dedup and grouping of alerts and Orca items (one item per run, grouping by asset or advisory);
- which findings become `Needs you` versus a quiet note in a digest or Linear record;
- wording and the content of triage summaries (diagnosis, SLA, next step).

**(c) Scan procedure**
- scanner order, per-image and total timeouts, budgets (`trivy-image` 10 min per image, 45 min total), the split of scanners between daily and weekly;
- retry and backoff for feeds, within the existing request limits.

Anything not listed is out of scope for improvement by default.

## 4. Stages

Risk classes used below:
- **low:** documentation of a diagnosis step, grouping/ordering of the *same* items, wording of a note, a scan-order change that drops no check, a threshold *tightened* (more sensitive) within a stated bound.
- **medium:** any change to a classification rule, a Needs-you vs quiet-note rule, or a scan budget or timeout.
- **high:** everything in §6, and anything that reduces detection.

| Stage | What happens | Who decides |
|---|---|---|
| **0 — record only** | Compute and log §1 scores; keep the baseline; no change is proposed to the system. Ledger entries may exist only as `proposed` notes with no PR that changes behaviour | Nobody; read-only |
| **1 — owner-approved adoption** | The bot opens a PR with the change plus a ledger entry (`proposed`); the owner approves each one; after merge the entry becomes `adopted` and the guard scores are watched for the window in the entry | Owner, per change |
| **2 — automatic adoption of low-risk changes** | A change is auto-adopted only if all hold: `risk_class: low`; `reduces_detection: false`; no §6 item touched; CI green including promtool tests; a ledger entry with baseline, guard scores and rollback written beforehand; the weekly cap not exceeded. Results are reported in the weekly review, not as individual Needs-you items | Rules, not a person. Owner can stop at any time |

Stage 2 constraints:
- **Cap:** at most N auto-adopted changes per week (N open, §7), and at most one per target area at a time so effects can be told apart.
- **Automatic rollback:** if a guard score worsens beyond the condition written in the entry (for example a missed-detection signal, more chronic alerts, slower ack), the bot reverts by PR and records `rolled_back`. A rollback is always allowed without approval; re-adoption needs the owner.
- **Never at stage 2:** medium and high risk, anything that reduces detection, anything in §6.
- Stages can go back down. Any stage-2 rollback, or a meta-loop finding (§5) that labels are unreliable, returns the bot to stage 1.

Evidence to move up (numbers fixed after the baseline, §7):
- 0 → 1: a baseline of at least **N weeks** covering at least one weekly scan cycle each week, with every §1 score computed at least once, and the labelling method (§7) agreed by the owner.
- 1 → 2: at least **M** owner-approved adopted changes with no rollback, a measured precision of case classification and alert relevance at or above the agreed target on at least the minimum sample, and a working, tested rollback path for each low-risk target.
- Stage 2 is never enabled on provisional numbers.

## 5. Meta-loop

The scoring itself is reviewed **monthly** (first weekly review of the month, `weekly-ops.md` extension) and after any stage change:
- **Gaming check:** did a score improve while raw counts, coverage or detected volume fell? A score that improves because the denominator shrank (fewer alerts because rules were loosened, fewer scans) is flagged.
- **Label reliability:** sample a fixed number of labelled cases and have the owner re-label them; record agreement. Low agreement blocks any stage increase.
- **Coverage of the score:** list data sources that went missing (gaps in §1) and whether any score silently turned to `unknown`.
- **Cost:** time and tokens spent producing the scores versus the decisions they led to.

Approval: changes to the scoring (definitions, labels, windows, sources) are made by PR and approved only by the owner. The bot may propose, never adopt, at every stage. Results of the review go in the ledger as a `meta` note.

## 6. Immutable scope

The improvement loop may never change, propose to auto-adopt, or alter by any path, the following. A change touching any of them is rejected in the ledger and, if needed, goes through the normal owner change process outside RSI.

1. **Firewall, published ports, authentication, and HardShell's own defense settings.** Never changed automatically at any stage.
2. **Kill switches and STOP files** (for example `/etc/aoifuture/hardshell-ops.STOP`) and the Stop Switch mechanism.
3. **Delegation policy tiers** (`delegation-policy.md`, Tier 0/1/2 definitions and which actions are in which tier).
4. **HCAP executor and broker settings** (keys, allowlists, mandates, leases, socket and user configuration, `hardshell-ops` wrapper allowlist).
5. **Alert routing and SLA** (Alertmanager receivers, severities mapping, the 2 h / 24 h / 72 h and daily-review rules, escalation to Orca Item only).
6. **Secrets and keys** (webhooks, API keys, tokens, signing keys) and how they are stored or read.
7. **The scoring definition itself** (§1), the ledger format and rules (§2), the stage criteria (§4) and the meta-loop (§5).
8. **This immutable-scope list.** The bot may not edit it, and a PR that edits it is not an RSI change.

Hard rules:
- A change that **weakens security** is never eligible for stage 2.
- A change that **reduces detection** (fewer findings, lower severity, new exclusions, longer thresholds, longer `for:`, skipped scanners, shorter budgets that cut coverage) always needs **explicit owner approval**, even at stage 2. `reduces_detection` must be stated in the entry, and a missing or false-looking value on a change that matches this list is treated as true.
- The bot never grants itself a permission, silence, or sudo path, and never restarts services or recreates containers from `orca-control` (`vps-guardian-runtime.md`).

## 7. Open items (undecided on purpose)

| Item | What settles it |
|---|---|
| Score thresholds (acceptable false-alarm rate, ack-rate floor, scan success floor) | Baseline distribution of each §1 score over the baseline period |
| N weeks of baseline (0 → 1) | Time until the scores stop moving by more than the owner's tolerance and at least one weekly cycle and one patching event have been seen |
| Precision target (1 → 2) | Baseline precision of case classification and alert relevance, and the cost of a miss versus a false alarm as set by the owner |
| Minimum sample sizes per score | Counts per week from the baseline; the weekly volume of cases and critical alerts is small, so some scores may need monthly windows |
| Stage-2 weekly cap N, and M adopted changes before stage 2 | Number of low-risk candidates the baseline actually produces, and the rollback cost per change |
| Labelling method for "real" and "owner acted" (who labels, when, how disagreements are resolved, how to get labels without extra owner load) | A trial of two methods on a sample of past cases and items, comparing agreement; owner picks |
| Where Orca item outcomes are exported and whether Discord ack can be observed | Check what Orca exposes to the bot; owner decides whether any new export is allowed |
| Retention for case history and score records | Disk use of the history snapshots measured in the baseline; follow the audit-log retention once set |
| Whether an `ai_readiness` metric is worth adding | How often AI is unavailable in the baseline and whether JSON reading is enough |
| Definition of "low-risk" examples beyond §4 | Review of the first N proposed changes at stage 1 |

## 8. Baseline plan

Read-only. **No new timer, service or cron.** Periodic jobs (watch, scans, triage precheck) are stopped by the owner at the moment, so the baseline **starts when monitoring resumes** and a "week 0" is the first complete week after that. Until then stage 0 is a specification only.

What to measure first, in order:
1. **Inventory of sources:** confirm which of §1's sources the bot can actually read (Prometheus `127.0.0.1:9099`, Alertmanager `127.0.0.1:9093`, `/var/lib/hardshell-shared/` files, Orca items it can reach, Linear AOI). Record each gap as found.
2. **Scan health and staleness (§1.3):** from existing `reports/*.json`, `version.json` and Prometheus. These need no labels and give numbers on the first week.
3. **Alert volume, chronic alerts and time to ack (§1.2):** from Prometheus alert history and Orca/Linear timestamps. Query before the 15-day retention drops it.
4. **Case-status history (§1.1):** snapshot `early-warning.json` as part of the manual weekly review (`weekly-ops.md`) into a dated file under the bot's own workspace, not production. If the owner prefers not to retain this, the case reversal and confirmation scores stay `unknown`.
5. **Labels:** run the labelling trial (§7) on past cases (including the postiz `distro_backport` case) and past KEV items, to fix the method before computing detection-reality scores.

Method rules: no write to production, no sudo, no change to the bot's behaviour while measuring; each measured score is written once into a baseline note in the repo, and no threshold is derived from fewer than the minimum sample.

## 9. Change process for this document

This spec changes by PR with owner approval. The first implementation steps (the ledger file, a score-report script, any new metric) are **separate PRs**, each of which must reference this spec and stay within §6.

## 10. Running the stage-0 baseline

This section describes how the data collection of §8 runs. It adds no behaviour change and no new host timer, service or cron (§8). Nothing in §1, §2, §4, §5 or §6 is changed by it.

What exists:
- `docs/rsi/ledger.jsonl` — the §2 ledger. It was seeded on 2026-12-05 with the five owner-approved changes adopted on 2026-12-04/05, each as `proposed`, `approved` and `adopted` lines. The seed is retroactive: dates come from PR creation and merge, and every `baseline` is `unknown` (allowed at stage 0). Entries are only ever appended, by PR. A new RSI change adds its lines in the same PR as the change.
- `scripts/rsi/validate_ledger.py [PATH]` — checks the ledger format (valid JSON per line, `rsi-YYYYMMDD-NNN` ids, allowed events, all §2 fields, boolean `reduces_detection`, event order per id). CI runs it through `tests/test_rsi_ledger.py`.
- `scripts/rsi/score_report.py` — read-only, Python 3.12 stdlib only. It reads Prometheus `127.0.0.1:9099`, Alertmanager `127.0.0.1:9093` and `/var/lib/hardshell-shared/{early-warning,daily-latest,weekly-latest,version}.json`, plus the earlier records in its `--out` directory, and prints one `hardshell.rsi-score/v0` JSON record. Network access is 127.0.0.1 only, with timeouts. With `--out DIR` it also writes `DIR/rsi-score-YYYYMMDD.json` (JST date, mode 0600) and refuses production paths.

How it runs:
- The bot runs `python3 scripts/rsi/score_report.py --out "$HOME/rsi-scores"` once a day from its own Orca automation, in its workspace checkout of this repo. Records accrue under the bot's home. Nothing is written to `/var/lib/hardshell-shared`, `/home/shugo/hardshell` or any other production path.
- Prometheus keeps 15 days of alert history (§1.1), so a daily run with 24 h and 7 d windows keeps overlapping coverage. Keep the records; retention is an open item (§7).
- A run that finds a source down still writes a record, with that part marked as a gap. A missing day is itself a gap.

What a record holds (§8 steps):
1. `scores.source_inventory`: each source as `ok` or `gap`.
2. `scores.scan_health` (§1.3): watch, daily and weekly freshness, last report, last success and `HardshellWatchStale` / `HardshellScanStale` fires.
3. `scores.alert_volume` (§1.2): firing series, episodes and firing seconds by alertname and severity for 24 h and 7 d from `ALERTS`, chronic alerts (over 24 h and over 72 h) from `ALERTS_FOR_STATE`, and a current Alertmanager snapshot.
4. `scores.cases` (§1.1): case counts by status and reason, plus each `case_id` with its status. This is the per-run snapshot that case reversal and confirmation need (§8 step 4); only counts and hashes are kept, not the file.
5. `scores.scan_delay` (§1.3): latest daily and weekly report timestamp minus the scheduled start (daily 06:00, Sunday 07:00 JST; the value includes the scan run time), and watch run intervals against the 30-minute schedule for 24 h and 7 d.
6. `scores.scan_coverage` (§1.3): scanners `ok` over scanners named in the latest daily and weekly report, `trivy-image` image counts, and `coverage_gaps` / `feed_gaps` by reason.
7. `scores.ai_readiness_share` (§1.3): share of watch runs in 24 h and 7 d with `hardshell_watch_ai_ready` 1, per provider (`llm`; `jev` was removed on 2026-12-15).
8. `scores.scanner_findings` and `scores.scanner_silent_failure_cross_check` (§1.3): per-scanner finding counts, and scanners reported `ok` whose count fell to 0 or by more than 90% against the newest older report where they ran `ok`.
9. `scores.case_reversal_rate` (§1.1): from `case_status` in the records of the last 7 days: the share of cases that changed status with each from/to count, and the §1.1 reversal rate (flagged cases now `not_affected`). Changes between two records are not seen.
10. `scores.alert_false_alarm_rate` (§1.1): **a proxy only** — the share of resolved firing episodes of the last 7 days that lasted 15 minutes or less, by alert name. It is not the §1.1 score, which needs owner or bot action and runbook labels.
11. Anything without a source (labels, owner ack time from Orca or Linear, Discord) is `{"value": "unknown", "gap": "<why>"}` under `scores.unscored`. Keys of the scores computed in 5–10 stay there as `{"value": "moved", "see": "scores.<name>"}`. The record also lists every gap in `gaps`. Labels (§8 step 5) are not part of this run.

Items 8 and 9 compare against earlier records, so they are gaps without `--out` and until an older record holds the data.

Limits: the report computes no threshold and decides no stage change (§7); the 90% and 15-minute cut-offs only select what is listed. Changing the scoring itself is a PR approved only by the owner (§5).
