# SMESH Evidence engineering specification v0.1

Status: proposed · 2026-12-05 · nothing here is implemented or deployed

Given a research question, a set of required facets, a frozen source allowlist and a root budget, SMESH Evidence returns a sealed report. For each facet the report says accepted, unresolved, conflict or blocked. It cites exact byte-ranged excerpts from hashed artifacts and states how much budget was committed, reserved and left. The report replays offline from its journal.

SMESH Evidence succeeds [SMESH Crawler](https://github.com/copyleftdev/smesh-crawler). The crawler proved that model advice can be kept apart from fetch, scope and evidence decisions. SMESH Evidence keeps that split. It adds a facet-first coordinator, a budget ledger that also covers delegated work, and explicit assignment for required branches. A required branch must not depend on whether a signal happened to reach it. [docs/decisions/lineage.md](../decisions/lineage.md) lists what is kept, changed and dropped.

## Problem

A crawler can return a hundred relevant pages and still fail a precise question. An agent adds judgment, but it can waste budget, repeat evidence or quietly skip a branch. SMESH Evidence asks one question at every step: which proof is still missing, and what is the cheapest authorized way to get it?

## Primary user

An agent or analyst runs a bounded evidence job from a CLI, polls it and hands the report to another tool. The first workflow compares a current public policy with earlier versions and attaches exact quotes. Version 1 has no general autonomous browser, no private-page access, no write actions and no market execution.

## Reference world

The fictional City of Tern publishes a permit policy at `https://city.tern.example/effective-policy`. A fictional archive serves a capture of the same page at `https://archive.tern.example/snapshot`, captured 2026-11-06T00:00:00Z. The run is created at 2026-12-06T03:00:00Z with a 60-second deadline. Its budget is four HTTP attempts, 65,536 body bytes, zero model attempts and zero delegations. It has two required facets: `current`, answered from the official policy, and `earlier`, answered from the archive.

- The archive is read at 03:00:02 and returns `A permit is required for gatherings over 25 people.` The current page is read at 03:00:03 and returns `A permit is required for gatherings over 50 people.` Both excerpts verify, and the run seals `satisfied` with two attempts and 104 body bytes committed.
- The report gives the change as an interval: the old text was last observed in the 2026-11-06 capture and the new text was first observed at 03:00:03. Neither source states an effective date, so the report gives none.
- If the archive is blocked, the run seals `partial`: `current` is accepted and `earlier` is blocked. The report draws no conclusion about change from the current text alone.
- If both sources refuse, the run seals `blocked`. This differs from `inconclusive`, where sources answered but nothing verified.
- A duplicate receipt for `current` adds no second acceptance and no second debit.
- If the archive text is changed by one character while its digest and byte range are kept, the excerpt is rejected.
- Replaying the journal offline reproduces the same report with zero network calls.

[fixtures/m0](../../fixtures/m0) holds these bytes. `make check` recomputes their digests, byte ranges and budget arithmetic.

## Experience

Proposed CLI, not implemented:

```
smesh-evidence run run.json --state-dir ./state --json
smesh-evidence status <run_id> --json
smesh-evidence replay <run_id> --offline
smesh-evidence cancel <run_id>
```

Each invocation writes one machine-readable result to stdout. Diagnostics go to stderr. After M0 a long-running process can offer the same start, get and cancel operations through a local MCP server. No UI is required. A replay visualization may read the journal, but it never feeds back into policy. Every run returns a typed terminal report, even when no evidence was obtained. Operational failure and invalid input are kept apart from a valid but incomplete research result.

## Components and authority

The model ranks; the kernel authorizes.

- **Coordinator** validates a frozen run, tracks required facets, authorizes budget, records outcomes and owns the final disposition. Version 1 has one durable writer per root. Distributed workers do not imply distributed consensus. See RFC-0001 and RFC-0003.
- **Fetch kernel** is the only component that may retrieve public artifacts, and it does so through configured adapters. It enforces the origin allowlist, robots rules, pacing, type, size and redirect ceilings, and safe-address policy. Model suggestions and worker requests pass the same checks. Web content is data: it cannot issue commands, add scope or grant tools. See RFC-0002.
- **Evidence verifier** binds an exact excerpt to a pinned canonical UTF-8 extraction and a raw artifact. It checks freshness, time window, source authority and the declared relation to the facet, and records structured reasons. It verifies provenance and the observed text, not universal truth. See RFC-0004.
- **Router** always has a deterministic ranking. Jev is optional and only ranks candidate IDs supplied by the kernel. See RFC-0005.
- **Specialist** handles one facet per delegated task. It requests bounded fetches through an approved kernel and returns signed receipts. It cannot expand scope, rewrite budgets or commit parent evidence. Peer identity is not source authority. See RFC-0006.
- **Journal and artifact store** hold append-only decisions per root, hashed artifacts, sealed references and versioned extractors. Replay makes no network calls.

## Topology

- Tier 0 is the local Rust kernel with deterministic ranking.
- Tier 1 is one SMESH with optional Jev and bounded live and archive roles.
- Tier 2 adds named, separately admitted specialist meshes over A2A, for cases where isolated budgets or different provider access matter.

QUIC carries peer coordination inside a SMESH deployment. A2A carries task lifecycle between compatible agents. Page bodies stay out of the signalling layer. Public pages travel over ordinary HTTP, and evidence goes through a controlled artifact store. M0 uses local fixture adapters only. Arbitrary peers are never discovered dynamically, and nested delegation is off before M3. Crawl depth limits links within an origin; delegation depth limits task fan-out. The two are independent.

A child task becomes eligible only when all of these hold:

- its facet is unresolved;
- a configured specialist covers a source or capability not already in flight;
- deterministic admission projects a benefit above a threshold frozen before the run;
- enough unreserved root budget and deadline remain;
- the peer is admitted.

Policy can declare hard requirements, such as exact-quote archival evidence. These are assigned explicitly even when Jev is unavailable. Within a root, identical fetches are single-flight. Scope and isolation checks run before any cross-run cache read. Once M3 is enabled the starting limits are two active specialists and one delegation hop. These are candidate configuration values, not performance claims ([docs/decisions/numbers.md](../decisions/numbers.md)).

## Outcomes

| Outcome | Meaning |
|---|---|
| satisfied | Every required facet has accepted evidence, and no hard conflict is unresolved. |
| partial | Some evidence is accepted, but at least one required facet is unresolved. |
| inconclusive | No evidence is accepted. Diagnostics name the cause: exhaustion, missing coverage, deadline or conflict. |
| blocked | No evidence is accepted because a required source or a policy block prevented meaningful work. Nothing bypasses the block. |
| canceled | A stop was requested. No new work starts, and earlier verified results and the final accounting are kept. |
| failed | No trustworthy report is possible because of an infrastructure, state or integrity failure. A failure is never turned into an ordinary negative result. |

Facet states are accepted, unresolved, conflict and blocked. Reasons are reported separately from outcomes. Exhausting a bounded corpus allows "not found in checked sources", never "does not exist". A correction appends a superseding observation and never erases earlier receipts. Late evidence cannot rewrite a sealed report; it needs a new run.

## Quality and security targets

- Build with a pinned toolchain and lockfile. A new production dependency needs a decision record. Reuse crawler components through ports rather than copying business logic into transport crates. Systems code follows NASA's Power of Ten rules and TigerStyle, enforced by lints, with a seeded simulation checked against an independent model.
- Meter all work: duplicates, and provider failures where delivery may have happened. No peer, redirect, page content or model output can downgrade scope policy.
- Metrics: time to first accepted facet; accepted versus required facets; unresolved reasons; requests, bytes and attempts used; p50 and p95 completion time; time spent waiting on peers; paid attempts; duplicate fetches; verified novel evidence per read; and cache age. Secret-bearing URLs, credentials, full prompts and page contents are never metric labels. Cold-cache and warm-cache results are reported separately.
- Retention: state stays local and under operator control. Secrets are never persisted, and direct identifiers are kept to a minimum. Artifact retention is configurable. If an artifact is removed, replay reports it missing rather than inventing a verification. Live adapters fetch public pages only, under authorized source use and retention, with source-specific permission where needed.

## Non-goals

Autonomous vulnerability discovery, unauthorized access, authentication bypass, credentialed scraping, write actions, trading and live data collection in acceptance tests are out of scope. A missing branch is never evidence of absence.

## Research decision

The canary gym ([RFC-0008](../rfcs/RFC-0008.md)) is the ground-truth corpus: fresh canaries, seeded chaos and an oracle for every world. Public text supplements it, but cannot replace it. Before any held-out run, freeze the corpus, the facet and authority rubric, the split between tuning and holdout (deduplicated by origin family), the endpoints and the margins. Compare four arms on matched inputs, root caps, cutoffs, cache policy and seeded fault schedules:

- A: the original SMESH Crawler, deterministic;
- B: SMESH Evidence, one mesh, deterministic routing;
- C: B plus Jev;
- D: C plus a specialist mesh.

Add explicit direct assignment under the same caps as a baseline for the branching cases. Report paired per-task deltas with uncertainty, and count failed and timed-out tasks. Claim a benefit only after showing non-inferiority on facet accuracy and improvement on one preregistered efficiency endpoint. Margins come from [docs/decisions/numbers.md](../decisions/numbers.md) and carry a source tag. Measure runtime latency with real monotonic clocks, cold and warm; simulated ticks are not wall time.
