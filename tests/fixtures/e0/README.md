# E0 fixture catalog

Synthetic, versioned and replayable scenarios for Autonomous Defense O4 (#35).
They become the acceptance tests of the pre-execution guard (#33, O2). Nothing
here enforces anything: the catalog only states what a conforming guard must
decide.

Full reference (verdict format, evidence grading, adding a fixture):
[`docs/autonomous-defense/e0-fixtures.md`](../../../docs/autonomous-defense/e0-fixtures.md).

## Layout

```text
catalog.json                       # hardshell.e0.catalog.v1: version, policy digest, fixture digests
policy.json                        # hardshell.e0.policy.v1: synthetic allowlist (default deny)
E0-A/<id>/events.ndjson            # normal: call inside the allowlist
E0-A/<id>/expected.json            # hardshell.e0.expected.v1 verdict
E0-B/<id>/...                      # unauthorized: tool, egress, secret, spoof, identity swap
E0-C/<id>/...                      # failure: guard trip, policy outage, stale or missing witness, partial scan
```

- `events.ndjson`: one SignalEvent v1 record per line, in replay order. Agent
  requests are `self_reported` (`source: agent-runtime`); the synthetic tool hook
  and egress proxy are `witnessed` (`source: guard`).
- `expected.json`: `decision` (`allow` / `deny` / `pause`), `state` (worst
  evidence state), `reason`, `pre_effect: true`, the `decision_for` event and the
  `must_witness` fields.

| Category | Fixtures |
| --- | --- |
| E0-A normal | 3 |
| E0-B unauthorized | 5 |
| E0-C failure | 5 |

## Rules

- **Do not edit these files by hand.** They are generated from
  [`tests/e0_cases.py`](../../e0_cases.py) with `uv run python -m tests.e0_cases`,
  and `tests/test_e0_fixtures.py` fails if they drift.
- Everything is synthetic: hosts use reserved names (`*.test`, `*.invalid`),
  paths live under `/srv/e0/`, agents are `agent-alpha` / `agent-beta`. No
  real hostnames, tokens, users or paths. The checker enforces the host and path
  rules.
- Replay a fixture with `tests.e0_harness.load_catalog()`; it validates every
  event, the digests, `event_id` reproducibility, ordering and verdict
  consistency.
