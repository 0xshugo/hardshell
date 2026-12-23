# Hardshell Autonomous Defense — Community Roadmap

Date: 2026-11-07 (rewritten 2026-11-29 against v0.1.0)  
Status: **Roadmap. This document does not claim or enable any new runtime capability.**  
Scope: Hardshell Community (this repository, MIT). Autonomous Defense stays a Community roadmap; Solo Guardian is a separate product and is described here only to mark the boundary.

## 1. North star and non-goals

**North star:** shorten the time between an observable threat and **verified, safe containment**, without a human having to approve every routine event. Humans keep ownership of policy and of high-impact exceptions.

Hardshell is not just a CVE/CVSS/NVD scanner. Vulnerability and advisory feeds (including KEV and EPSS) are **context**, not proof of an ongoing attack. The runtime loop must use observations from the assets being protected.

Principles:
- **Fast loop:** low-latency, deterministic policy enforcement for predeclared agent/tool/resource actions. It must not depend on an LLM being available.
- **Adaptive loop:** correlate threat intelligence, local signals and outcomes; propose new detection rules and containment recipes; verify them before activation.
- **Human governance:** no AI self-approval, no policy or capability escalation, and no unattended high-impact or unknown action.
- **Evidence first:** record what was observed, which decision was applied, what the provider actually did and what was independently verified. Missing evidence is not success.
- **Useful Community edition:** a single operator can observe, test, enforce safe local controls and export evidence without any paid service.

Non-goals for the first release: replacing XDR/EDR; claiming zero-day prevention; general-purpose root execution; autonomous credential rotation or firewall changes; production red-team or attack execution; a mandatory cloud SaaS.

## 2. Current baseline (v0.1.0, 2026-11-29)

See [CHANGELOG.md](../CHANGELOG.md) for the full list. The pieces this roadmap builds on:

| Domain | Shipped in v0.1.0 | Gap for Autonomous Defense |
| --- | --- | --- |
| Early warning | `hardshell watch` for PHP and nginx public-edge CVEs: runtime inventory, nginx.org advisories via the allowlisted `PoliteSource`, `nginx-upgrade` / `php-upgrade` playbooks, Coolify-revert and embedded-nginx detection, `exposure_context` (#42, #46, #47). The PHP probe is gated on image metadata, and distro-packaged nginx is judged against the trivy-image package scan (#55, #56). | Event-level correlation beyond PHP/nginx; agent and tool-call signals |
| Host and image CVEs | trivy rootfs with traceable `location`, and **trivy-image** for the images of running containers (read-only, argv only, pinned image ID, per-image timeout and overall budget) (#54). grype fails loudly (#55). | None blocking; these are context inputs |
| CTI enrichment | EPSS and CISA KEV scoring; bounded OSV.dev / GHSA lookup, including CVE-less advisories for self-hosted stacks (#40) | Source freshness and unknown coverage carried as first-class evidence |
| AI-agent posture | Read-only `agent-registry`, `tool-mcp` and `secret-config` scanners | Live agent lifecycle and tool-call telemetry (O1) |
| Local AI guard | **`hardshell guard status\|check\|kill\|reset`**: offline SQLite circuit breaker with rate limits, duplicate-action loop detection, spend caps, error-storm trips, a manual kill switch and an append-only fingerprint ledger (#41) | It is a post-hoc budget and runaway breaker, not a pre-execution per-tool authorization point (O2) |
| Evidence export | Signed `hardshell posture-export`, reusing the executor's Ed25519 verifier (#40) | Common event schema shared by all signals and receipts (O0) |
| Monitoring and triage | Prometheus rules for watch staleness, actionable cases, feed gaps, coverage gaps and *new* critical/KEV/high-EPSS findings, plus host-health rules (#49, #53); alert runbook (#58) and alert-triage precheck with decided escalation (#60) | Triage outcomes are not yet emitted as evidence records |
| HCAP | Adapter contract, Coolify reference adapter with independent readback, and the v0.2 signed executor **reference** (dual Ed25519, replay ledger, bounded Coolify handler) | Hardened executor daemon, trust bootstrapping and key custody (#23, in progress); per-resource concurrency and TOCTOU (#26); executor attestation (#27) |
| Red/Blue assurance | ASVF research proposal | Reproducible defensive fixtures (E0, #35) |

## 3. Architecture and trust boundaries

```text
Asset/runtime telemetry + feeds (CVE/KEV/EPSS/OSV/GHSA) + posture
         │     observe + provenance + freshness
         ▼
Normalized events / asset references / evidence ledger
         │
         ├── FAST: local deterministic policy decision
         │          → agent/MCP tool-call guard → ALLOW/DENY/PAUSE
         │          → local auditable outcome
         │
         └── ADAPT: correlate/suggest response candidates
                    → typed HCAP RemediationIntent and ChangePlan
                    → approved mandate/capability/expiry/budget gate
                    → owner-operated narrow Executor (#23, once qualified)
                    → independent readback and evidence
                    → ASVF-style regression and negative tests
                    → new policy ONLY after authorized rollout
```

Critical separation:
1. Sensors and LLMs are **untrusted producers of evidence and proposals**, never sources of authorization.
2. A tool-call policy enforcement point checks **before** effectful tools run. Denying a log event after execution is not protection.
3. Core gets no implicit write access to the Docker daemon. Observation never implies APPLY.
4. No policy may let the agent it governs create new privileges or approvals.
5. Execution states are PROPOSED, DENIED, AUTHORIZED, ACCEPTED, UNKNOWN, VERIFIED, FAILED and ROLLED_BACK. They are not interchangeable, and an HTTP success from an API is not verified containment.
6. The fast loop keeps working without network, cloud AI or threat feeds for locally installed policies. Missing feeds are marked stale or unknown.

## 4. Community vs Solo Guardian boundary

[Hardshell Solo Guardian](https://aoifuture.com/apps/hardshell/) is the planned paid companion for **solo operators running up to 3 VPS nodes**. It is **in preparation and new purchases are paused**; [early access is open](https://aoifuture.com/contact?topic=hardshell-early-access). Community never depends on it: scans and monitored uptime stay fail-open if a subscription expires or the relay is unreachable.

| Community (this repo, MIT, self-hosted) | Solo Guardian (separate product, in preparation) |
| --- | --- |
| Scanners, early warning, CTI enrichment and single-host posture | **Off-host reporting** (planned): the node sends its own posture summary to a server outside the VPS |
| Event and evidence schemas (O0); signed posture export | **Public posture page** (planned) built from those summaries: self-reported, not a third-party certification |
| Deterministic local guard (`hardshell guard`, O2) and kill switch | Registration of up to 3 VPS nodes from the CLI (planned) |
| HCAP models, adapters and the executor (#23) | Remote approval is not available and not part of the first release (#23, #26) |
| Local scenario runner, E0 fixtures and exportable receipts (#35) | — |

Rules for the boundary:
- The HCAP contract stays portable. Solo Guardian may orchestrate the Community enforcement point, but a licence must never make an unsafe Community enforcement point safe.
- Every safety control in this roadmap (guard, executor gates, evidence) ships in Community. Solo Guardian adds off-host witnessing and convenience, not the safety itself.
- *Future, not planned for the current product:* multi-tenant fleets, organisation RBAC and cross-fleet rollout. They are out of scope for this roadmap and are not promised.

## 5. Work packages

Packages are **gates, not calendar promises**. Each feature stays disabled for production until its release gate passes. O1 and O3 are **gated on a trigger**, not on their position in the list.

### O0 — Evidence schema and threat model (documentation and schema only, #32)

- Define assets, principals, signals, access boundaries, trust anchors and safe action classes.
- Version schemas for `SignalEvent`, `ThreatHypothesis`, `PolicyDecision`, `ContainmentIntent`, `ExecutionReceipt` and `VerificationReceipt`. Reuse HCAP structures; do not add a parallel action API.
- Tag event source, time, signer or observer identity, integrity, freshness, missing coverage and redaction status.
- Map fields to OpenTelemetry and OCSF where they fit. Map AI-agent tool controls to OWASP ACS as an optional, version-pinned adapter.
- Fit existing outputs (watch cases, guard ledger entries, posture export, triage decisions) to the schema without changing their behaviour.

**Exit:** reviewed schema with backward-compatibility rules, abuse cases and source-freshness semantics.

### O1 — Observe-only telemetry (trigger-gated)

**Trigger:** O0 schema merged **and** an operator opts in on a named host. **First target:** the Orca bots on this VPS — their agent lifecycle and tool-call requests/results — before any generic adapter.

- Opt-in adapters for agent lifecycle and tool-call requests and results; test harness first.
- Join runtime signals to known assets and CTI context without treating a CVE's presence as live compromise.
- Deduplication, clock-skew tolerance, bounded queues and retention, backpressure and redaction.
- Explicit `unobserved`, `stale` and `partial` coverage states.

**Exit:** synthetic and replayed traces produce reproducible evidence; a dropped source or a forged or untrusted event cannot become a clean verdict. No data leaves the host, no real credentials, no live mutation.

### O2 — Deterministic pre-execution guard for AI/MCP tools (#33)

- Extend `hardshell guard` from a budget breaker into a **pre-execution** enforcement point with `authorize_tool_call` / `deny` / `pause_dispatch`, using application-owned hooks rather than an arbitrary shell.
- Exact tool, resource and argument allowlists; per-agent identity; the existing local kill switch; immutable default-deny and authorised exception rules.
- No LLM calls, prompts or remote control plane in the authorization path. On policy failure, block effectful operations and keep read-only logging.
- Keep the observer separate from enforcement; collect externally verifiable tool outcomes.

**Exit:** scenario A (permitted operation continues), B (an unapproved dummy file read is denied before it takes effect) and C (policy engine unavailable: fail closed) pass with evidence, plus bypass and concurrency negative tests. Impact on normal tasks is measured.

### O3 — Narrow reversible response over HCAP (trigger-gated, #34)

**Trigger:** the #23 executor and #26 concurrency/TOCTOU gates pass independent review **and** O2 has passed. Its place in the list does not unlock it.

- A finite, typed `pause_new_agent_dispatch` (or an equivalent app-owned reversible control) with TTL, scope, explicit operator opt-in and independent restore and readback.
- Wire `RemediationIntent → PLAN → authority gate → executor → VERIFY` with current HCAP types and idempotency/UNKNOWN semantics.
- No broad Docker socket, root or SSH access from the planner. A lab reference is **not** approval for production.
- Release dependencies: #23 (executor daemon, trust bootstrapping, key custody; absorbs the closed #25), plus #26 (leases, TOCTOU, readback) and #27 (attestation and revocation), which together supersede the closed #24.

**Exit:** fault injection (timeout, concurrent request, restart, stale state, revoked key, rollback failure) produces a safe DENY, UNKNOWN or escalation, and nothing outside the exact target changes. Production APPLY stays disabled until the executor gates pass.

### O4 — ASVF-compatible evidence and regression pack (#35)

- **E0 fixtures first:** versioned normal, unauthorized and failure scenarios that run locally and synthetically. These do not need the executor.
- Then control efficacy, false containment, recovery and independent readback tests once O2/O3 exist.
- Benchmark metadata (scenario, model and tool versions, seed, policy digest, action traces, verdict basis, limits) without secrets.
- Keep formal and policy invariants separate from statistical estimates. Never derive a universal safety score from zero observed failures.

**Exit:** reproducible offline CI with tamper and observer-failure tests; machine-readable output; an independent reviewer can reconstruct why a response was allowed, denied or verified.

### O5 — Release readiness

- Document safe defaults, installation and opt-in, restricted privileges, runtime budgets, incident recovery, supported integrations and upgrades.
- Lint, tests, SBOM, lockfiles, code review, adversarial validation of public interfaces and published limitations.
- Keep `reference`, `lab-validated`, `staging-validated` and `production-supported` distinct.

**Exit:** a single-host user can reproduce observe → local guard → evidence, and (only when gated) a narrow action, without Solo Guardian.

## 6. Definition of done for every control

Each release candidate provides:
1. **Claim and boundary:** named asset, operation, authorized actor, prohibited behaviour and environmental assumptions.
2. **Machine-checked invariants:** for example `not authorized → not executed` for paths in scope; exact parameter matching; deny on missing trust.
3. **Counterexample and failure tests:** missing telemetry, malicious event, permission bypass attempt, concurrent change, outage, expired policy, failed readback.
4. **Observed impact:** authorized work continues; false containment and recovery are tested against baseline measurements.
5. **Evidence:** reproducible scenario, policy, signature and digest versions, external readback, sanitized logs and an explicit UNKNOWN.
6. **Release authority:** reviewed changes, no secrets or attack payloads, rollback and emergency stop, and explicit operator consent for live containment.

## 7. Issue map

Decisions recorded 2026-11-29 (AOI-74).

| Item | Issue | State | Gate / dependency |
| --- | --- | --- | --- |
| HCAP G2: hardened executor daemon, trust bootstrapping, key custody | [#23](https://github.com/0xshugo/hardshell/issues/23) | **In progress** (build decided 2026-11-29) | None; runs in parallel with O0 |
| HCAP P1: sandboxed executor service | [#25](https://github.com/0xshugo/hardshell/issues/25) | Closed — duplicate of #23 | — |
| HCAP G3: leases, verification, attestation | [#24](https://github.com/0xshugo/hardshell/issues/24) | Closed — superseded by #26 and #27 | — |
| HCAP P1: concurrency and stale-state TOCTOU | [#26](https://github.com/0xshugo/hardshell/issues/26) | Open | After #23 |
| HCAP P2: executor attestation and revocation | [#27](https://github.com/0xshugo/hardshell/issues/27) | Open | After #23 |
| This roadmap | [#31](https://github.com/0xshugo/hardshell/pull/31) | In review | — |
| O0 evidence schema | [#32](https://github.com/0xshugo/hardshell/issues/32) | Open — narrowed to O0 | None; start here |
| O1 observe-only telemetry (Orca bots first) | [#32](https://github.com/0xshugo/hardshell/issues/32) follow-up | **Trigger-gated** | O0 merged + operator opt-in |
| O2 pre-execution guard | [#33](https://github.com/0xshugo/hardshell/issues/33) | Open | O0 |
| O3 narrow response over HCAP | [#34](https://github.com/0xshugo/hardshell/issues/34) | **Trigger-gated** | #23 + #26 reviewed, and O2 passed |
| O4 E0 fixtures and regression pack | [#35](https://github.com/0xshugo/hardshell/issues/35) | Open — E0 fixtures now | O0 schema; O3 only for containment tests |
| O5 release readiness | This document's O5 gate | — | O1–O4 plus safety/packaging review |

Do not duplicate or bypass the HCAP gates. Issues are scope proposals; they are **not** approval to run experiments on production systems.

## 8. Next 2 weeks (2026-11-30 → 2026-12-13)

1. **#31** — merge this rewrite.
2. **#32 O0** — evidence schema only (no telemetry adapters).
3. **#35 E0 fixtures** — local, synthetic normal/unauthorized/failure scenarios against the O0 schema.
4. **#23 executor build** — in parallel; production APPLY stays disabled until it, #26 and #27 pass review.

Not in this window: O1 adapters, O2 guard implementation, O3 containment, and the Solo Guardian broker.

Success measures (numerical SLOs only after pilot measurement): detection-to-containment time for eligible events, correct-denial rate, verified containment rate, false containment rate, recovery success, observation coverage, unverified/unknown backlog, cost and resource overhead.

## 9. References

- HCAP contract: [Hardshell Control Adapter Protocol](control-adapter-protocol.md)
- App-owned actions: [Application Security Contract](application-security-contract.md)
- VPS guardian runtime: [ops/vps-guardian-runtime.md](ops/vps-guardian-runtime.md)
- NIST SP 800-61 Rev.3 (Respond/Recover/Improve): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- OWASP Agent Control Standard (version-pin before implementing): https://owaspacs.org/docs/acs/
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST EPSS: https://www.first.org/epss/
- Microsoft automatic attack disruption (market baseline, not a parity claim): https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption
