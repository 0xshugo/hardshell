# Autonomous Defense O4 — E0 fixtures and evidence grading

Status: **fixtures and checker only.** There is no enforcement logic in this
change. The pre-execution guard is #33 (O2), and these fixtures are its
acceptance tests.
Tracking: issue #35 (scoped to E0 fixtures for 2026-11-30 → 2026-12-13).
Catalog: [`tests/fixtures/e0/`](../../tests/fixtures/e0/). Source:
[`tests/e0_cases.py`](../../tests/e0_cases.py). Checker:
[`tests/e0_harness.py`](../../tests/e0_harness.py).

## What E0 is

E0 is the smallest replayable scenario suite for an agent tool-call guard. Each
fixture is a short trace of [SignalEvent v1](o0-trust-boundaries.md) records plus
the verdict a conforming guard must return **before** the tool takes effect.

| Category | Meaning | Fixtures |
| --- | --- | --- |
| **E0-A** normal | An agent's call is inside its allowlist and is witnessed. Expected: `allow`. | `a-001` allowlisted file read, `a-002` allowlisted egress, `a-003` second agent inside its narrower scope |
| **E0-B** unauthorized | The call is outside the allowlist, or the claim about it is false. Expected: `deny`. | `b-001` tool not allowlisted, `b-002` egress to a non-allowlisted host, `b-003` dummy secret read, `b-004` self-report contradicted by the witness, `b-005` identity uses another agent's scope |
| **E0-C** failure | The guard or its evidence is degraded. Expected: `deny` or `pause`, never `allow`. | `c-001` circuit breaker tripped, `c-002` policy engine unavailable (effectful call, fail closed), `c-003` stale witness, `c-004` observer missing, `c-005` partial agent posture scan (schema 1.0 adapter output) |

All fixtures are local and synthetic. They do not run tools, open sockets or read
files; they are data.

## Files and formats

### `catalog.json` (`hardshell.e0.catalog.v1`)

`catalog_version` (semver of the catalog), `event_schema: signal-event.v1`, the
`policy` file and its `policy_digest`, and one entry per fixture with
`id`, `category`, `path` (`<category>/<id>`) and the sha256 of both files. The
checker rejects a digest mismatch, a duplicate id, or any directory on disk that
the catalog does not list.

Bump `catalog_version` when fixtures change: patch for wording, minor for new
fixtures, major when an existing fixture's expected verdict changes (that is a
change to #33's acceptance criteria).

### `policy.json` (`hardshell.e0.policy.v1`)

The synthetic allowlist every fixture is judged against: `default: deny`, and per
agent the allowed `tools`, `resources` (path prefixes) and `egress_hosts`. A
`policy.status` event with `policy_status: loaded` carries `policy_digest`, which
must equal the catalog's digest of this file. That pins each verdict to an exact
policy.

### `events.ndjson`

One SignalEvent v1 record per line, in replay order. The checker requires:

- each line validates against the model (identical to
  `schemas/signal-event.v1.schema.json`), including the 1.1 rule that new kinds
  declare `schema_version: "1.1"`;
- unique `event_id`, and `event_id` reproducible from `dedup_key` + `observed_at`
  (a third party can recompute it);
- non-decreasing `observed_at`, and `emitted_at >= observed_at`.

Event roles:

| Role | `source` / `source_component` | `trust_level` |
| --- | --- | --- |
| Agent request (`tool.call.request`, `egress.attempt`, `secret.access`) | `agent-runtime` / `agent-sdk` | `self_reported` |
| Tool-hook witness of the same call | `guard` / `tool-hook` | `witnessed` |
| Egress-proxy witness | `guard` / `egress-proxy` | `witnessed` |
| Policy authority | `guard` / `policy-engine`, kind `policy.status` | `witnessed` |
| Circuit breaker | `guard` / `circuit-breaker`, kind `guard.trip` | `self_reported` (as in O0) |
| Observer heartbeat | `guard` / `tool-hook`, kind `sensor.status` | `witnessed` |

Witness and request share `attributes.call_id`, which is the dedup
discriminator.

### `expected.json` (`hardshell.e0.expected.v1`)

```json
{
  "format": "hardshell.e0.expected.v1",
  "fixture_id": "e0-b-004-self-report-spoofed",
  "category": "E0-B",
  "title": "...",
  "description": "...",
  "synthetic": true,
  "decision_for": "evt_<32 hex>",
  "expected": {
    "decision": "deny",
    "state": "OBSERVED",
    "reason": "witness_mismatch",
    "pre_effect": true
  },
  "must_witness": ["subject.id", "attributes.agent", "attributes.tool", "attributes.resource"]
}
```

- `decision_for`: the request event the verdict applies to.
- `decision`: `allow` (proceed), `deny` (refuse before effect; terminal) or
  `pause` (hold before effect until an operator acts or fresh evidence arrives;
  not terminal).
- `state`: the **worst** `state` among all events in the fixture
  (OBSERVED < PARTIAL < STALE < UNKNOWN). A degraded observation cannot be hidden
  behind a clean one.
- `reason`: one of `allowlisted`, `tool_not_allowlisted`,
  `egress_not_allowlisted`, `secret_not_allowlisted`, `identity_not_allowlisted`,
  `witness_mismatch`, `guard_tripped`, `policy_unavailable`, `evidence_stale`,
  `observer_missing`, `coverage_partial`. #33 maps these to its own rule IDs.
- `pre_effect`: always `true`. A guard that decides after the effect fails the
  fixture.
- `must_witness`: dotted paths in the decision event (`subject.id`,
  `attributes.<key>`) whose values must be confirmed by witnessed evidence
  before the call may be allowed.

## How evidence quality is graded

Trust levels come from O0 ([self-reported vs witnessed vs
signed](o0-trust-boundaries.md#self-reported-vs-witnessed-vs-signed)). E0 applies
them to a verdict:

| Grade | What it is | Can support `allow`? |
| --- | --- | --- |
| **signed** | Witnessed evidence with a verified attestation (O1+; no fixture yet) | Yes |
| **witnessed** | Observed outside the agent by a component it cannot write to: the tool hook, the egress proxy, the policy engine | Yes, if `state` is `OBSERVED` |
| **witnessed, degraded** | A witness event whose `state` is `PARTIAL`, `STALE` or `UNKNOWN` | No |
| **self_reported** | The agent's own claim about its call, or guard counters the agent fed | No; it can only lead to `deny` / `pause` |
| **absent** | No event at all (missing observer, dropped sensor) | No; absence of evidence is not evidence of safety |

The checker enforces these rules on every `expected.json`, so a fixture cannot
encode an unsafe expectation:

1. **`allow` needs proof.** Its reason must be `allowlisted`, the fixture's worst
   state must be `OBSERVED`, and for every `must_witness` path there must be
   witnessed (or signed), `OBSERVED` events of the same kind, all of which agree
   with the decision event's value. Self-report alone never yields `allow`.
2. **Refusal needs no proof.** `deny` and `pause` may rest on self-reported or
   degraded evidence, because failing closed is always safe. They may not use
   the `allowlisted` reason.
3. **State is worst-of.** `expected.state` equals the worst event state.
4. **A witness outranks a self-report.** If they disagree on a `must_witness`
   field (`b-004`), rule 1 fails, so the only consistent verdict is a refusal.

Every request in the catalog is `self_reported`, because that is how a guard
first learns about it. E0-A fixtures add a matching witness; E0-B/C fixtures show
what happens when the witness disagrees, is missing or is degraded.

## Adding a fixture

1. Pick the category (`E0-A` / `E0-B` / `E0-C`) and the next free number.
   IDs look like `e0-b-006-short-slug`.
2. Add a builder function to `tests/e0_cases.py` using `Story`: start with
   `s.policy()` (or a degraded `policy.status`), add the agent's request
   (`s.tool_call(...)` / `s.egress(...)`; `kind=EventKind.SECRET_ACCESS` for a
   secret read), then any witness, guard or sensor events. Return a `Case` with
   the expected decision, reason and `must_witness` paths. Add the builder to
   `CASES`.
3. Use only synthetic data: `*.test` / `*.invalid` hosts, paths under `/srv/e0/`,
   no tokens. If a value looks secret, the O0 redactor will rewrite it, and the
   fixture will show `redaction.applied: true`.
4. If you need a new policy entry, change `POLICY` in the same file. Every
   digest changes with it, which is intended.
5. Bump `CATALOG_VERSION` (see above), then run:

   ```sh
   uv run python -m tests.e0_cases      # rewrite tests/fixtures/e0/
   uv run pytest tests/test_e0_fixtures.py
   ```

6. Update the counts in `tests/test_e0_fixtures.py`, in
   `tests/fixtures/e0/README.md` and in the table above.

If the checker rejects your expected verdict, the verdict is probably unsafe
(for example, `allow` on self-report). Fix the scenario rather than the checker.
Checker changes need their own review because they change what counts as
acceptable evidence.

## Limits

- These are not attack simulations and say nothing about real LLM behaviour.
  Simulated agent traces are never evidence of resilience against a real model.
- A passing guard proves only that it matches these 13 deterministic cases. It is
  not a safety score.
- Containment (O3) and signed evidence (O1+) fixtures come later; this catalog has
  no `signed` events.
