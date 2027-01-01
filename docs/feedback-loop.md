# Operations feedback loop

What operating HardShell on a real host teaches us goes back into the product: as GitHub issues
for Community, as requirements for Solo Guardian, as releases, and as a machine-readable evidence
pack. The owner chose full automation (decision 2026-12-15). Every step runs on
redacted data only, and every step that writes outside the host honours the stop switch.

Boundary (see [`autonomous-defense-roadmap.md` §4](autonomous-defense-roadmap.md#4-community-vs-solo-guardian-boundary)):
the redaction, the queue, the filer, the evidence-pack generator and its schema are Community.
Signing the pack and publishing it on the Trust Page are Solo Guardian.

## 1. Redacting export

Module: `src/hardshell/feedback/redact.py` (stdlib only). It is the only path by which
feedback data leaves the host.

It works like `model_state()` in `analysis/triage.py`: nothing is copied. Each exported record
is rebuilt from the fields named in a spec, and each value must pass the validator for its kind.
A key that is not in the spec, a value of the wrong kind or a failed validator raises
`RedactionError`, and the caller drops the whole record (fail closed).

What may leave:

| Kind | Validator | Rule |
|---|---|---|
| Counts | `count` | integer 0..10^9, booleans rejected |
| Rates | `rate` | finite number 0..1 |
| Durations | `seconds`, `days` | finite, non-negative, bounded |
| Money | `usd` | finite, non-negative |
| Dates and times | `iso_date`, `iso_time` | `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ` |
| Public advisory IDs | `cve` | `CVE-YYYY-NNNN…` only |
| Products and versions | `product`, `version` | product from a fixed list; version at most three dotted parts plus an optional Debian/Ubuntu revision, so it can never look like an IPv4 address |
| HardShell's own names | `alert_name`, `metric_name`, `reason_code` | must already be defined in a file committed at `HEAD` of this public repository (alert rules, `hardshell_*` metrics, early-warning reason codes), read with `git ls-tree`/`git show`. An uncommitted or untracked edit in the working tree adds nothing. Without git or a checkout the set is empty and these fields are rejected |
| Scanner, AI provider, commit scope | `scanner`, `ai_provider`, `scope` | fixed lists |
| Issue / PR numbers | `issue_number` | positive integers of the public repository |
| Unknown | `unknown_or(v, gaps)` | `{"value": "unknown", "gap": <code>}` with a gap code from a fixed list. Unknown is never turned into zero or into a good value, and the source's error text never passes |

What never leaves: hostnames, IP addresses, container names, image digests, `/home` and other
host paths, Coolify IDs, organisation IDs, key fingerprints, tokens, and any text or URL from
Orca, Linear or Discord. None of these has a validator, so there is no way to export them.

Free text never passes. Issue titles and bodies are rendered with `render()` from fixed templates
in this repository, filled with validated values. The rendered text then goes through
`check_text()`, a deny-pattern safety net: IPv4 and IPv6 addresses, URLs, host paths, digests,
fingerprints, UUIDs, long mixed tokens (Coolify ids, API keys), any `@` (e-mail addresses and
mentions), dotted and machine-like host names (`*.local`, `*.internal`, `ip-10-0-0-1`, `srv01`),
Orca / Linear / Discord / `AOI-` references, and this host's own name, fully qualified name and
user. The check runs on the NFKC form of the text (full-width or compatibility characters cannot
hide a match), rejects invisible format characters, and also looks at the words after splitting
at CamelCase boundaries, case-insensitively: `OrcaServerOOMKill` fails like `orca server`.
`is_public_safe()` adds the words that name the operator's own stack (Coolify, Postiz,
Paperclip, OOM, n8n, pm2, chat services …); text holding one may go to the private business
repository but never to the public one. Extra local
names (apps, containers, organisations) can be listed one per line in a deny-terms file
(`--deny-terms`, default `~/.config/hardshell-feedback/deny-terms.txt`); that file stays on the
host.

Tests: `tests/test_feedback_redact.py` (adversarial values for every kind, nested and unknown
fields, leaks in text).

## 2. Feedback queue

Module: `src/hardshell/feedback/feedback_queue.py`, run as `scripts/feedback/feedback_queue.py`
(stdlib only, works under `python3 -I`). It reads local records only and sends nothing.

```sh
python3 -I scripts/feedback/feedback_queue.py \
  --queue    "$HOME/feedback/feedback-queue.jsonl" \
  --scores   "$HOME/rsi/scores" \
  --selfeval "$HOME/rsi/selfeval.jsonl" \
  --merged-prs gh  # or a file: gh pr list --state merged --json number,title,mergedAt,mergeCommit
# optional: --alerts FILE (Prometheus query_range JSON for ALERTS{alertstate="firing"})
#           --dry-run (print the rows, write nothing)
```

One JSONL row per signal (`hardshell.feedback-queue/v0`):

| Field | Meaning |
|---|---|
| `dedupe_key` | 12 hex characters, a hash of the signal and its subject (alert, reason, scanner, provider, month, scope and week, PR) |
| `signal` | see the table below |
| `first_seen`, `last_seen` | JST dates of the first and latest record that showed the signal |
| `proposed_destination` | `community-issue`, `business-issue`, `release-notes`, `weekly-review` |
| `labels` | from `ops-origin`, `missed-detection`, `install-friction` |
| `title`, `redacted_summary` | rendered from fixed templates with validated values, then text-checked |
| `status` | `proposed` (filable), `held` (not filed), `filing` (the filer is creating the issue), `filed`, `duplicate`, `rejected`, `released` |
| `evidence` | the validated values behind the summary |
| `issue`, `filed_at` | set by the filer: `{"repo": "community"\|"business", "number": N}` |

| Signal | Source | When | Destination |
|---|---|---|---|
| `chronic_alert` | rsi-score `alert_volume.last_7d`, or `--alerts` (samples of the last 7 days only) | 3 or more episodes or 72 h firing in 7 days (spec §1.4) | business, `ops-origin` |
| `case_reversal` | rsi-score `case_reversal_rate.reversed_by_reason` | a flagged case moved to `not_affected` | community, `ops-origin` |
| `scanner_silent_failure` | rsi-score `scanner_silent_failure_cross_check` | a scanner `ok` with 0 or >90% fewer findings | business, `ops-origin`, `missed-detection` |
| `ai_unavailable` | rsi-score `ai_readiness_share.last_7d` | a provider ready in under half of the runs | business, `ops-origin` |
| `owner_burden` | selfeval `manual`, `asks`, `asks_unneeded`, `owner_roundtrips_3plus` | per finished month with any burden | business (`0xshugo/hardshell-business`) |
| `install_friction` | merged PRs | 3 or more `fix(<scope>)` PRs in 14 days for install, opsd, opsq, share, monitoring, executor or broker | community, `ops-origin`, `install-friction` |
| `missed_proactive` | selfeval `missed_proactive` | any in the last 7 days | weekly review only: what was missed is free text and stays on the host |
| `unreleased_fix` | merged `fix:` PRs and the latest `v*` tag | merged after the tag | release notes; becomes `released` when a tag contains it |

Routing is fixed in code (`ROUTES`): the destination and labels follow from the signal, never
from the row. Anything that shows the host's live security posture (a chronic alert, a silent
scanner failure, an unavailable AI provider, owner burden) and any signal whose evidence names
the operator's stack (`is_public_safe()` fails) goes only to the private business repository.
The public repository gets generic product defects only: rule logic (case reversals) and install
friction (repeated merged fixes). `check_row()` refuses a row whose destination, labels or status
differ from its route, so editing the queue cannot point a row at the public repository; the
generator puts unfiled rows back on their route.

Rules:
- A value that fails redaction drops that one row; the run prints `rejected` counts by signal and
  reason on stderr. Alert names that are no longer in the rules (for example the removed
  `HighCPUUsage`) are rejected this way.
- An existing row keeps its `status`, `issue` and `first_seen`. `proposed` and `held` rows take
  the newest evidence (also when a count grows on the same day), and their title and summary are
  always re-rendered from the evidence, never kept as stored; a filed row keeps the text that was
  filed. A signal is filed once per dedupe key.
- Every existing row is validated again on each run. If one fails (an unknown field, a value of
  the wrong kind, a leak), the run stops with exit 3 and does not rewrite the file.
- A fix PR counts as released when its merge commit is an ancestor of the latest `v*` tag
  (`git merge-base --is-ancestor`); only when the merge commit is unknown is the merge time
  compared with the tag's commit time.
- The queue is written atomically with mode 0600 and never under production paths.

Exit status: 0 written (gaps and rejected rows included), 2 bad input or path, 3 the existing
queue failed validation.

## 3. Issue filer

Module: `src/hardshell/feedback/filer.py`, run as `scripts/feedback/filer.py`. It reads the
queue and turns `proposed` rows with a `community-issue` or `business-issue` destination into
GitHub issues with `gh` (the operator's existing login). Nothing else is created: no labels, no
releases, no comments.

```sh
# dry run (the default): checks its own issues for duplicates, prints what it would file
python3 -I scripts/feedback/filer.py --queue "$HOME/feedback/feedback-queue.jsonl"
# real run
python3 -I scripts/feedback/filer.py --queue "$HOME/feedback/feedback-queue.jsonl" --apply
```

| Rule | Value |
|---|---|
| Stop switch | the shared ops stop file (`STOP_FILE` in `filer.py`, the same file the broker, executor and ops queue check), always checked; `--stop-file` or `HARDSHELL_OPS_STOP_FILE` can only add another file to check. While it exists the filer exits 4 before reading the queue or calling GitHub, and writes a `halted` line to its log. It is checked again before every issue |
| Per-run cap | `--max`, default **5** new issues (1–20). Duplicates do not count |
| Daily cap | `--daily-max`, default **5** new issues per JST day across both repositories, counting rows already `filing` or `filed` that day |
| Dry run | the default; `--apply` files for real |
| Routing | the repository and labels come from the signal's fixed route (`feedback_queue.ROUTES`), never from the row. A row whose destination, labels or status differ is skipped as `route_not_from_signal` / `status_not_for_destination` |
| Text | only the row's `title` and `redacted_summary`, plus a fixed footer and the marker `<!-- hardshell-feedback:<dedupe_key> -->`. The queue is re-validated; a row is sent only if its title and summary are exactly the template rendering of its validated evidence (otherwise it is skipped as `text_not_from_template`), and the body is text-checked again; a queue that fails validation stops the run (exit 3) |
| Write-ahead | the row is saved as `filing` before `gh issue create`. A later run looks for its marker: found → `filed`; not found on the same day → left alone (`filing_unconfirmed`); not found a day later → back to `proposed`. A save that fails after the issue was created therefore never files it twice |
| Dedupe | an issue opened by this account (`--author @me`, open or closed) whose body holds the marker → the row becomes `duplicate` with that issue number. A marker in someone else's issue does not count. A filed row is never filed again |
| Community | `0xshugo/hardshell`, labels from the route (`ops-origin`, `missed-detection`, `install-friction`). Only text that passes `is_public_safe()`, and only from 7 days after `first_seen` (`public_delay` until then) unless the signal is made of merged fixes (`install_friction`). The labels must exist; the owner creates them. A failed call stops the run (exit 1) so a missing label does not fail every row |
| Business | `0xshugo/hardshell-business`, no labels. Filed only if `gh repo view` reports the repository `PRIVATE` |
| Order | oldest `first_seen` first |
| Log | one JSON line per run in `--log` (default `~/feedback/filer.log`, 0600): planned, filed issue numbers, reconciled, duplicates, skipped, errors, halted |

Exit status: 0 done, 1 a GitHub call failed, 2 bad arguments or paths, 3 the queue failed
validation, 4 halted by the stop switch.

## 4. Evidence pack (`hardshell.evidence-pack/v0`)

Module: `src/hardshell/feedback/evidence_pack.py`, run as `scripts/feedback/evidence_pack.py`.
Schema: [`schemas/evidence-pack.v0.schema.json`](../schemas/evidence-pack.v0.schema.json).

```sh
python3 -I scripts/feedback/evidence_pack.py \
  --scores "$HOME/rsi/scores" --selfeval "$HOME/rsi/selfeval.jsonl" \
  [--receipts DIR] [--labels FILE] [--month YYYY-MM] \
  --out "$HOME/feedback/evidence"      # writes evidence-pack-YYYY-MM.json (0600)
# --canonical-out FILE writes the exact bytes a signer signs
```

The default month is the current JST month to date (the AI budget counters are monthly and
reset at the start of a month, so a month's cost can only be read during that month). The
generator reads local files only, writes nothing outside `--out`, and exits 4 without doing
anything while the shared ops stop file exists (always checked, as for the filer; `--stop-file`
adds another file to check).

The six measures (definitions follow the business roadmap §9):

| Measure | Definition | Source | Fields |
|---|---|---|---|
| `verified_defense_outcomes` | remediation receipts `completed` with `verified_at` / all receipts `completed` or `failed` in the month | `--receipts DIR` (`hardshell.remediation_receipt.v1`) | `value` (ratio), `verified`, `total` |
| `mttd_hours` | case's first appearance in the score history − advisory publication, median and max over cases first seen in the month, in whole hours; unknown (`sample_below_3`) below three cases | rsi-score `cases.case_status`, early-warning `cases[].advisory_published_at` | `value` (median h), `max` (h), `sample` |
| `mttr_hours` | first appearance of the case → `verified_at` of a completed receipt for the same advisory and asset | score history, early-warning cases, receipts | as above |
| `false_positive_rate` | labels `not_real` / (`real` + `not_real`); `real_unreachable` and `unknown` are left out of both (label method of 2026-12-14) | `--labels FILE`, JSONL of `{date, label}` | `value`, `not_real`, `labelled` |
| `cost_per_case_usd` | AI spend reserved this month (all providers) / cases a provider actually answered (a provider entry that is deferred, skipped or failed does not count). The budget ledger counts by UTC month, so the value is used only when the report's UTC and JST months are both the pack's month | early-warning `ai_budget_usage[].monthly.nano_usd_reserved`, `cases[].ai_review` | `value`, `usd_reserved`, `cases` |
| `owner_burden_per_week` | owner manual steps + decision requests, per 7 recorded days; needs at least 7 days | selfeval `manual`, `asks` | `value`, `exceptions`, `days_recorded` |

A measure without a source, or with nothing in the month, is `{"value": "unknown", "gap": <code>}`
with a code from a fixed list (for example `no_receipt_source`, `no_advisory_publication_time`,
`sample_below_3`, `fewer_than_7_days_recorded`). It is never zero and never shown as good. `coverage` is the
number and share of measures that are not unknown; it feeds `evidence_pack_coverage` (§6).

A remediated case drops out of the next early-warning report, so the generator keeps a local
case index (`--case-index`, default `case-index.json` next to the packs (`--out`), else `~/feedback/case-index.json`; 0600): case id → advisory id,
asset id and publication time, merged on every run. It is only used to join receipts and the
score history to their cases; it is never part of a pack.

What the pack never holds: case, asset, advisory or image identifiers, host names, digests, or
any text. Identifiers are used on the host only to join sources; the pack is rebuilt by
`PACK_SPEC` before it is written, so an extra field fails closed (exit 3).

Gaps today: early-warning cases carry no advisory publication time yet (MTTD unknown); receipts
and labels need a local export for the generator to read (verified outcomes, MTTR and false
positives unknown until then).

**Signing hook (Solo Guardian).** Community never signs: `signing.status` is always `unsigned`.
`canonical_bytes(pack)` (sorted keys, no whitespace, UTF-8) is the exact byte string to sign,
and `--canonical-out` writes it. Solo Guardian signs those bytes with Ed25519, keeps the key, and
publishes the pack with its detached signature on the public Trust Page. The pack format
does not change when it is signed.

## 5. Monthly Community release

Script: `scripts/release/prepare_release.py` (stdlib only). It prepares the release of the next
minor version; it never tags, never creates a GitHub release and never merges.

```sh
python3 -I scripts/release/prepare_release.py             # dry run: version, PR list, section
python3 -I scripts/release/prepare_release.py --write     # edit the files in this checkout
python3 -I scripts/release/prepare_release.py --open-pr   # branch release/vX.Y.0 from origin/main,
                                                          # commit, push, open the release PR
```

- Next version: the next minor after the latest `vX.Y.Z` tag (`v0.1.0` → `v0.2.0`).
- `CHANGELOG.md`: the `## [Unreleased]` content becomes `## [X.Y.0] - <JST date>` under a new
  empty `## [Unreleased]`, and a `[X.Y.0]: …/releases/tag/vX.Y.0` link is added. An empty
  Unreleased section means nothing to release (exit 0).
- The version is bumped in `pyproject.toml`, `src/hardshell/__init__.py` and the `hardshell`
  entry of `uv.lock` (CI runs `uv sync --locked`); each must hold the old version exactly once.
- The PR body lists the merged PRs since the previous tag and the changelog section, and the
  commands the owner runs after merging (`git tag -s`, `gh release create`).
- `--open-pr` commits as the signed-in `gh` account with its GitHub noreply address (no git
  `user.name`/`user.email` needed), and stops before creating the branch if `gh api user` gives
  none. A later failure restores the checkout (detached at `origin/main`, local release branch
  deleted); a branch already pushed stays on the remote.
- `--open-pr` needs a clean checkout and does nothing while the shared ops stop file
  exists (always checked; `--stop-file` adds another file to check) (exit 4).
- `--write` and `--open-pr` refuse to run in a checkout under a production path (the same list
  the feedback tools use, including the production tree) (exit 2); a dry run only reads.

Cadence: the bot runs `--open-pr` from its workspace checkout on the first weekday of each
month. Fixes then reach a release within a month, which is what `upstream_fixes_shipped`,
`signal_to_release_days` and `unreleased_fix_age_days` (§6) measure.

## 6. Upstream review records

`scripts/rsi/upstream_metrics.py` prints the six upstream records defined in
[`rsi/security-check-vps.md` §1.5](rsi/security-check-vps.md#15-upstream-feedback-review-records)
(`ops_issues_filed`, `upstream_fixes_shipped`, `signal_to_release_days`,
`unreleased_fix_age_days`, `biz_requirements_raised`, `evidence_pack_coverage`). They are review
records next to §1.4, not §1 scores. Ledger entry: `rsi-20261215-002`.

```sh
python3 -I scripts/rsi/upstream_metrics.py \
  --queue "$HOME/feedback/feedback-queue.jsonl" --evidence "$HOME/feedback/evidence" \
  --out "$HOME/rsi-upstream"
```

## 7. Running the loop (bot)

Once the job timers are enabled (`operations/install-hardshell-events.sh --enable`,
[`ops/event-core.md`](ops/event-core.md) §6), these run from `hardshell-job-<task>.timer` on the host
with the same command lines, and the bot automation below is no longer needed. Until then the bot
runs them as listed.

| When | Command |
|---|---|
| Daily, after `score_report.py` | `feedback_queue.py --scores … --selfeval … --merged-prs gh` |
| Daily, after the queue | `filer.py --apply` (at most 5 new issues; nothing while the Stop Switch exists) |
| Last day of the month | `evidence_pack.py … --out "$HOME/feedback/evidence"` |
| First weekday of the month | `scripts/release/prepare_release.py --open-pr` |
| Monday review | `scripts/rsi/upstream_metrics.py …` next to the §1.4 checks |

Before the first real run the owner creates the labels `ops-origin`, `missed-detection` and
`install-friction` in `0xshugo/hardshell`; until then a filer run with a labelled row stops at the
first issue (exit 1) and files nothing more.
