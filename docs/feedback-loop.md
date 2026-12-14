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
