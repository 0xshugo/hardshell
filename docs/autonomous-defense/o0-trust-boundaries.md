# Autonomous Defense O0 — SignalEvent v1 and trust boundaries

Status: schema and adapters implemented; **observe-only**. No telemetry capture.
Tracking: issue #32. Shugo narrowed it to O0 on 2026-11-29 (AOI-74).
Schema: [`schemas/signal-event.v1.schema.json`](../../schemas/signal-event.v1.schema.json)
(`$id` `…/signal-event.v1.schema.json`). Model: `src/hardshell/events.py`.

O0 defines one envelope, `SignalEvent`, for everything hardshell observes. It also
converts the existing outputs into that envelope without changing them: scan
reports, watch (early-warning) reports and `guard status`. Nothing in O0 captures
new data, calls a network service or mutates a host. O1 will add capture, and it
will start with the Orca bots on this VPS (see [O1 target](#o1-target)).

```sh
hardshell events export build/early-warning.json      # NDJSON on stdout
hardshell events export reports/scan.json --kind scan
hardshell guard status > guard.json && hardshell events export guard.json
hardshell events schema                               # prints the JSON Schema
```

## The envelope

| Field | Meaning |
| --- | --- |
| `schema_version` | `"1.0"` or `"1.1"`. Major is fixed by the schema file; minor is additive (see policy). Events of a 1.1 kind must declare `"1.1"`; everything else stays `"1.0"`. |
| `event_id` | `evt_` + 32 hex. Derived from `dedup_key` + `observed_at`: one observation has one id, so replays are idempotent. |
| `dedup_key` | 64 hex. Stable identity of the *signal*, across re-observations (rules below). |
| `observed_at` | When the source observed the fact (scan `timestamp`, watch runtime `observed_at` / `generated_at`, guard `updated_at`). Timezone-aware. |
| `emitted_at` | When hardshell converted it into an event. |
| `source` | `scanner` · `watch` · `guard` · `agent-runtime` · `executor`. No adapter emits the last two yet; `agent-runtime` appears only in the synthetic E0 fixtures until O1. |
| `source_component` | Concrete producer: scanner name, `early-warning`, `circuit-breaker`. |
| `subject` | `{kind: host/container/image/agent/tool, id, image_digest?}`. `image_digest` must be `sha256:<hex64>`. |
| `kind` | 1.0: `report.status`, `scan.finding`, `sensor.status`, `watch.case`, `coverage.gap`, `feed.gap`, `guard.trip`, `guard.kill`. 1.1: `tool.call.request`, `egress.attempt`, `secret.access`, `policy.status` (see [1.1](#11-agent-runtime-and-policy-kinds)). |
| `severity` | `critical` · `high` · `medium` · `low` · `info` (same scale as `Finding`). |
| `confidence` | `high` · `medium` · `low`. Confidence that the claim is true, given the evidence. |
| `state` | `OBSERVED` · `PARTIAL` · `STALE` · `UNKNOWN`. There is **no "secure" state**. |
| `trust_level` | `self_reported` · `witnessed` · `signed` (see [trust levels](#self-reported-vs-witnessed-vs-signed)). |
| `title`, `attributes` | Redacted, bounded scalars or string lists. Nested values are JSON-encoded strings. |
| `evidence` | References only: `{location, digest, evidence_id?, source?, observed_at?}`. Never the evidence itself. |
| `redaction` | `{applied, policy: "hardshell.redact.v1", fields: [paths]}`. |
| `attestation` | Reserved. Required if and only if `trust_level` is `signed`. |

`evidence[].location` is `<report path>#<JSON pointer>`, for example
`build/early-warning.json#/cases/0`. `digest` is the sha256 of the whole report
file, so a reviewer can check that the pointer resolves against the same bytes.
`EvidenceRef.from_record()` reuses an adapter `EvidenceRecord`, taking its
`evidence_id`, `evidence_digest`, `raw_ref`, `source` and `observed_at`. It never
copies `facts`, which may contain provider data.

### Mapping from existing outputs

| Input | Events |
| --- | --- |
| Scan report (`ScanResult` JSON) | 1× `report.status`: `complete` → OBSERVED, `partial` → PARTIAL, anything else (`legacy_unverified`) → UNKNOWN. 1× `sensor.status` (UNKNOWN) per scanner whose `scanner_status` is not `ok`. 1× `scan.finding` per finding, inheriting the report state. The subject is the image when `metadata.image_id` is a digest; otherwise it is the host. |
| Watch report (early-warning) | 1× `report.status`: STALE if a feed gap is stale; UNKNOWN for `insufficient_evidence`; PARTIAL if any blocking coverage gap exists; otherwise OBSERVED. 1× `watch.case` per case except `not_affected`: `needs_evidence` → PARTIAL, STALE if the feed is stale. 1× `coverage.gap` (UNKNOWN) per coverage gap, with `blocks_status` taken from `blocking_coverage_gaps()`. 1× `feed.gap` per feed gap. |
| `guard status` JSON | 1× `guard.trip` / `guard.kill` per agent in state `tripped` / `killed`. Closed circuits are not signals. |

Feed loss, a dropped sensor or an empty report never produces an `OBSERVED`
"all clear". Consumers must also treat **absence of events as absence of
evidence**, never as evidence of safety.

## Trust boundaries per component

| Component | Runs as / where | Trusts | Does not trust | What it can vouch for |
| --- | --- | --- | --- | --- |
| **scanner** (`hardshell scan`) | Host, read-only, as an operator or under `hardshell-watch.service` | Host kernel, docker daemon, scanner binaries (trivy, grype…), CTI feeds as *advisory* context | Workload contents, agent registries, CTI as proof of exploitation (KEV/EPSS are context only) | Package and image facts read from the outside. Self-declared registries (`agent-registry`, `tool-mcp`, `secret-config`) are only as good as the declaration. |
| **watch** (`hardshell watch` / early-warning) | Host timer; `docker inspect` / `docker exec <probe>` | Docker daemon for image IDs, ports and labels; vendor advisory feed within freshness bounds | Output of binaries executed inside containers (`nginx -v`, `php -v`); stale feeds | Image identity and exposure (witnessed). Runtime versions from `exec` are the container's own claim. |
| **guard** (circuit breaker) | Local SQLite at `build/state/circuit-breaker.sqlite3` (0600) | Its own append-only audit table and clock | The agents feeding it: an agent that skips `guard check` is invisible | That *reported* calls exceeded a bound, and operator kill/reset actions. |
| **agent-runtime** (O1, not implemented) | Inside or beside the Orca bots | Nothing by default | The agent, its prompts, tool outputs, MCP servers | Lifecycle and tool-call metadata only (no tokens, no prompt text). |
| **executor** (HCAP v0.2) | Platform-owned executor | Signed plans and approvals (`docs/executor-security-contract-v0.2.md`) | Hardshell Core's own claims | Execution and verification receipts. Events become `signed` only once a receipt signature is verified. |
| **events adapters** (this module) | Pure functions, no I/O except the CLI reading one file | The input file's bytes, pinned by digest | Every string in the input: all of it is redacted before emission | Faithful, lossless-in-meaning conversion; they never upgrade trust or state. |

Root or docker-daemon compromise is out of scope, as in HCAP v0.2. A compromised
host can lie to every local component, so `witnessed` means "observed by
hardshell from outside the subject", not "true".

## Self-reported vs witnessed vs signed

- **self_reported**: the claim comes from the subject itself, or from software
  running inside the subject's trust domain. Examples: a version printed by
  `docker exec <c> nginx -v`, an agent registry entry, a `guard` trip computed from
  calls the agent chose to report, and (in O1) any agent telemetry.
- **witnessed**: hardshell observed the fact from outside the subject, through a
  component the subject cannot write to. Examples: image IDs and labels from the
  docker daemon, trivy reading image layers, version from image metadata
  (`version_source: image_env`), the distro trivy-image evidence on a case.
- **signed**: the event or its evidence carries a verified signature
  (`attestation`) from a key that the consumer trusts. O0 adapters **never**
  emit `signed`: `make_event()` refuses, and the model rejects `signed` without
  an attestation and an attestation without `signed`.

Rules:

1. A derived event takes the **weakest** trust of the facts it depends on. A
   watch case is `self_reported` when its version came from an in-container
   `exec`, even though the image digest is witnessed.
2. Trust is never raised downstream. Consumers may lower it, never raise it.
3. A `self_reported` event must not clear or downgrade a `witnessed` signal with
   the same `dedup_key`. A forged "fixed" claim from an agent therefore cannot
   close a scanner finding.

## Dedup key rules

`dedup_key = sha256(canonical_json(["v1", source, kind, subject.kind, subject.id, *discriminator]))`.
It is computed from the **redacted** identifiers.

| kind | discriminator |
| --- | --- |
| `report.status` | `["scan"]` or `["watch"]` |
| `scan.finding` | `[scanner, finding.id, affected, location]` (the subject carries the image digest) |
| `sensor.status` | `[scanner]` |
| `watch.case` | `[case_id, advisory_id]`, where `case_id` already hashes asset, image digest, version and advisory |
| `coverage.gap` | `[reason, product]` |
| `feed.gap` | `[feed, reason]` |
| `guard.trip` / `guard.kill` | `[state, reason]` |
| `tool.call.request` / `egress.attempt` / `secret.access` (1.1) | `[call_id]`; the request and its witness differ by `source`, so they get different keys |
| `policy.status` (1.1) | `[component]`, e.g. `["policy-engine"]` |

The key **excludes** time, severity, confidence, state, trust, title and
attributes. A re-observation of the same signal therefore collapses to the same
key, even if its severity or score changed. A change of identity (new image
digest, other asset, other advisory) yields a new key. `event_id` adds
`observed_at`, so two observations of one signal are two events with one key.
Consumers keep the latest `observed_at` per key and the highest trust seen for it
(rule 3 above).

## Redaction

Every `title`, `subject.id`, `evidence[].location` and attribute value passes
through `hardshell.events.redact` (policy `hardshell.redact.v1`). It reuses the
trivy stderr redactor: bearer/basic credentials, URL userinfo, known token
formats (GitHub, Slack, OpenAI-style, AWS access key IDs), `key=value` pairs with
secret-looking keys, and any run of 32 or more token characters. Values of
attributes whose *key* looks secret (`*token*`, `*secret*`, `*password*`,
`*api_key*`, `auth*`, `*credential*`, `*private_key*`, `*cookie*`, `*session*`) are
replaced wholesale. Only exact `sha256:<hex64>` digests are exempt. Every changed
path is listed in `redaction.fields`, so a reviewer can tell that something was
removed without seeing it. Redaction fails closed: false positives are
acceptable, leaks are not.

## Compatibility and versioning

- The **major** version lives in the file name and `$id`
  (`signal-event.v1.schema.json`). `schema_version` is `"<major>.<minor>"` and
  must match `^1\.[0-9]+$` for v1.
- **Minor** (1.0 → 1.1) is additive only: new optional fields, new `kind` /
  `source` / `subject.kind` values, new attribute keys. Producers bump the minor
  version whenever they emit something a 1.0 reader would reject.
- **Major** (v2, new file and `$id`) is required to remove or rename a field,
  change a type or meaning, tighten a pattern, or add a required field. Changing
  dedup-key inputs also needs a major bump: the key prefix `"v1"` changes with it,
  so keys never collide across majors.
- The checked-in schema is generated from the pydantic model (`hardshell events
  schema`), and a test fails if they drift. The model is strict
  (`additionalProperties: false`). Readers validate against the schema for the
  `schema_version` they receive.
- The validator enforces the minor per kind: an event of a kind added in 1.1
  with `schema_version: "1.0"` is rejected, so a 1.0 reader never receives a
  kind it cannot know under a 1.0 label. `make_event()` stamps the lowest
  version that can carry the kind (`schema_version_for()`).
- Existing report formats (scan JSON, early-warning `schema_version: 1`, guard
  status, posture-export, remediation receipts) are **not** changed by O0. The
  adapters are the compatibility layer.

### 1.1: agent-runtime and policy kinds

Added 2026-11-29 for the E0 fixtures (#35); additive only. 1.0 records,
including all current adapter output, validate unchanged and stay `"1.0"`.

| kind | Meaning | Typical subject / source |
| --- | --- | --- |
| `tool.call.request` | An agent asks to run a tool on a resource (`attributes`: `call_id`, `agent`, `tool`, `resource`, `effectful`) | `tool`; `agent-runtime` (self-reported) or a pre-effect hook (witnessed) |
| `egress.attempt` | An agent tries to open an outbound connection (`host`, `port`, `protocol`) | `agent`; agent or egress proxy |
| `secret.access` | An agent tries to read a secret-bearing resource. It carries the resource **path**, never the value. | `tool`; agent or hook |
| `policy.status` | Availability and identity of the policy authority (`policy_status`, `policy_id`, `policy_digest`) | `host`; `guard` / `policy-engine` |

No production adapter emits these kinds yet: O1 (telemetry) and O2 (guard) will.
See [E0 fixtures](e0-fixtures.md) for how they are graded.

## Interop mappings (documentation only; no runtime dependency)

### OpenTelemetry logs

| SignalEvent | OTel log record |
| --- | --- |
| `observed_at` | `Timestamp` |
| `emitted_at` | `ObservedTimestamp` |
| `severity` | `SeverityNumber` / `SeverityText`: critical → 21 `FATAL`, high → 17 `ERROR`, medium → 13 `WARN`, low → 10 `INFO2`, info → 9 `INFO` |
| `kind` | `event.name` = `hardshell.<kind>` |
| `title` | `Body` |
| `subject` host | resource `host.name` |
| `subject` container | `container.name`; `image_digest` → `container.image.id` |
| `subject` image | `container.image.id` |
| `subject` agent / tool | `gen_ai.agent.name` / `gen_ai.tool.name` |
| `source`, `source_component` | `hardshell.source`, `hardshell.source_component`; resource `service.name` = `hardshell` |
| `event_id`, `dedup_key`, `state`, `trust_level`, `confidence` | `hardshell.event_id`, `hardshell.dedup_key`, `hardshell.state`, `hardshell.trust_level`, `hardshell.confidence` |
| `attributes.*` | `hardshell.attr.*` |
| `evidence[]` | `hardshell.evidence.location` / `hardshell.evidence.digest` (array attributes) |

### OCSF (1.x)

| kind | OCSF class | Notes |
| --- | --- | --- |
| `scan.finding` | Vulnerability Finding (2002) | `finding_id` → `vulnerabilities[].cve.uid` when it is a CVE; image → `resources[]` |
| `watch.case` | Vulnerability Finding (2002) | `case_status` → `status`; `requires_approval` stays in `unmapped` |
| `guard.trip` / `guard.kill` | Detection Finding (2004) | agent → `actor`; `reason` → `finding_info.types[]` |
| `tool.call.request`, `egress.attempt`, `secret.access` (1.1) | Detection Finding (2004) | agent → `actor`; tool / host / resource → `resources[]`; no decision field until O2 |
| `policy.status` (1.1) | Detection Finding (2004), informational | `policy_digest` → `unmapped` |
| `coverage.gap`, `feed.gap`, `sensor.status`, `report.status` | Detection Finding (2004), informational | No exact OCSF class for "missing coverage"; `state` → `unmapped.hardshell.state` |

Common: `severity` → `severity_id` (info 1, low 2, medium 3, high 4, critical 5);
`confidence` → `confidence_id` (low 1, medium 2, high 3); `observed_at` → `time`;
`event_id` → `metadata.uid`; `dedup_key` → `finding_info.uid`; `trust_level` →
`metadata.labels[]`; `evidence[]` → `evidences[]` (references only).

## O1 target

O1 (later, separate approval) will instrument the **Orca bots on this VPS** first,
emitting `source: agent-runtime` events (`subject.kind: agent` / `tool`). Each
event will carry lifecycle and tool-call metadata only: no raw tokens, no prompt
or tool payload text. They will be `self_reported` until a witness exists (for
example host-side process or network observation) and `signed` only after O1
defines and verifies an attestation key. O1 also owns the dedup buffer,
backpressure and replay fixtures. None of that is in O0.
