# Milestones and gates

Every milestone exit needs its own evidence. A green `make check` covers only the assertions it exercises.

## Gates

- **S1** validates schemas and fixtures: positive fixtures validate, and every negative fixture is rejected for its named keyword.
- **S2** traces requirements: each SMEV ID appears verbatim in its RFC with its mutation and gate, and in this plan.
- **S3** runs reference scenarios: a scenario is run end to end, and a witness for the outcome is required.
- **S4** independently recomputes exact values: digests, byte ranges, signatures and budget arithmetic.
- **S5** checks concurrent authority: races, crash points and interleavings, explored exhaustively for small bounds.
- **S6** plants defects: every designated mutation must be killed with its named diagnostic.

`make check` runs S1 and S2 today, and runs the canary gym corpus (RFC-0008), which qualifies SMEV-014 to SMEV-017 against the reference crawl. It also recomputes the M0 fixtures (the fixture half of SMEV-007), runs the engine against the gym and the City of Tern scenarios, explores the ledger (S5), and runs failing controls for each check. The M0 progress section below lists what is qualified; anything not listed there is specified but not yet qualified. Each one gets a qualification issue, and is qualified by adding its witness, clean control and mutation to `make check`.

## M0 progress

Slice 1 (issue #16) delivered the engine in `engine/`, with:

- a fetch kernel (scope, fail-closed robots, depth, bounded retries, a gate on every redirect hop, a size cap);
- the four-dimension ledger;
- the breadth-first frontier;
- the exact byte-range verifier;
- the journal and artifact store;
- the sealed report and offline replay.

On 300 gym worlds at exhaustive budget the engine passes all of these:

- its accepted facets equal the oracle's findable set;
- it spends exactly the oracle's cost;
- every evidence record recomputes from stored artifacts;
- its skip reasons match the oracle;
- replay is byte-identical;
- the server's own log shows no out-of-scope or robots-disallowed dispatch.

The engine mutants `substring_quote` (SMEV-007) and `redirect_scope_escape` (SMEV-003) are killed. Both requirements are partly qualified; their RFC witnesses remain.

Slice 2 runs the City of Tern fixture through the engine in five scripted scenarios with goldens, and qualifies SMEV-002: blocked and not-found stay distinct, and the `blocked_as_absent` mutant is killed. Robots fetches are budgeted attempts ([docs/decisions/robots-attempts.md](../docs/decisions/robots-attempts.md)).

Slice 3 qualifies SMEV-001 (replay reads no clock and makes no fetch; `clock_reread` killed) and SMEV-013 (a PATH-only environment runs the fixture, and dummy provider variables change no byte; `credential_required` killed). Every engine run in `make check` now gets a scrubbed environment.

Slice 4 qualifies SMEV-005 and SMEV-006 (gate S5). The ledger now tracks each ticket's status: an idempotent `settle`, and an `abandon` that refunds only tickets never marked dispatched. `budget-explore` checks every schedule of two workers, with a crash and a duplicate receipt, against the real ledger. The engine seals a dead adapter's run as `failed`, keeping the attempt reserved. Engine runs still keep their journal in memory until the run is sealed; resuming after an engine crash belongs to a later milestone.

Slice 5 qualifies SMEV-008 and SMEV-009. Adapters can assert an archive capture time, identical observations collapse into one record with a capture interval and alias URLs, the engine fetches once per normalized URL and records redirect aliases, and facets report `supporting_sources` by source family. Slice 6 adds the remaining kernel witnesses:

- SMEV-003, `offsite-redirect`: an off-allowlist redirect and link get zero dispatches, and the redirecting source is blocked;
- SMEV-004, `injected-directives`: instruction-like page text moves nothing;
- SMEV-007, `multibyte`: an exact byte range is required over multibyte text, and a quotation is never accepted.

Every fixture scenario is now also audited for off-allowlist dispatch and for a changed binding (policy digest or cap).

Every requirement on M0's exit list (SMEV-001 to SMEV-009 and SMEV-013 to SMEV-017) now has a witness in `make check`, and its designated mutant is killed. The router-suggestion half of SMEV-003 moves to M1 with the router.

## M1 progress

Slice 1 adds the router port:

- **Frontier:** the engine keeps it level by level, and a deterministic baseline orders each level by anchor scent against unmet facets' distinctive question words. Ties break by discovery ordinal.
- **Recall:** with topics in the gym questions, mean recall over the 1/4, 1/2 and 3/4 budget fractions rose from 38.6% to 64.0%. Exhaustive cost is unchanged.
- **Provider port:** on close calls the engine can consult an exec provider (`--router`), with a wall-clock timeout, a model-attempt charge, a `route_chosen` journal record and replay from the journal.
- **SMEV-010:** qualified by `tools/router_check.py`, which kills `arbitrary_candidate`.
- **SMEV-018 (slice 3):** the `best_first` frontier, with depth repair, passes the exhaustive 300-world gym check, and `no_depth_repair` is killed.
- **Slice 4:** a second preregistered holdout made `best_first` the default. Recall at half budget rose from 66.9% to 92.2%, deep worlds from 8.7% to 80.5%, with no shape harmed ([docs/results/frontier-holdout.md](../docs/results/frontier-holdout.md)).

Slice 2 runs the preregistered held-out comparison ([docs/decisions/routing-comparison.md](../docs/decisions/routing-comparison.md), committed before the run). It compares discovery order, the scent baseline and the baseline plus a contrarian fake provider on 300 fresh holdout worlds with identical inputs.

- **Safety** held in all 900 runs.
- **Recall at half budget:** 36.0%, 65.0% and 40.0% respectively.
- **Shape:** the baseline's gain is confined to wide and mixed worlds; deep worlds stay at about 9% for every arm ([docs/results/m1-routing-holdout.md](../docs/results/m1-routing-holdout.md)).

M1's exit list is met with a fake provider: deterministic admission, fallback on every failure class, and the held-out comparison. The deep-world gap is closed by the best-first frontier (slices 3–4). - **Slice 5:** Jev runs as a real provider through its TypeScript SDK on OpenRouter (`providers/jev`). A tuning probe showed it had nothing to add on single-word anchors.
- **Slice 6 (SMEV-019):** realistic gym anchors, including paraphrases, generic links and lures (RFC-0008 "Anchors"). Exhaustive results are unchanged. Mean recall over 1/4, 1/2 and 3/4 budgets on the tuning corpus is now best_first 60.9%, scent 55.1% and discovery 38.6%. Both holdouts above ran on the earlier anchors.

- **Slice 7:** the engine sends each unmet facet's focus (contract `smesh-route-0.2`). A preregistered holdout on nonce 3 qualified Jev on the realistic gym: recall at half budget went from 63.1% to 78.1%, with 114 wins and 0 losses, every shape positive, safety held in all 600 runs, and $1.04 spent ([docs/results/jev-holdout.md](../docs/results/jev-holdout.md)).

M1's exit list is met with a real provider. Holdout nonces 1–3 are spent.

## M2 progress

Slice 1 qualifies SMEV-011's verifier. Signed envelopes use Ed25519 over a domain-separated RFC 8785 form, with a pinned key registry, a replay store, fencing epochs and named rejection reasons. `tools/envelope_check.py` recomputes the signatures independently in Python (byte-identical), checks one acceptance and 13 named rejections, and kills `missing_audience_check`.

Slice 2 qualifies SMEV-012 and SMEV-011's "no evidence accepted" half. One mesh has explicitly assigned live and archive roles as separate worker processes. Grants are reserved in the root ledger before dispatch, and messages are admitted only through the verifier. The coordinator re-reads artifacts and re-checks every excerpt. `tools/mesh_check.py` runs four scenarios (happy, archive killed, unpinned key, forged excerpt) with byte-identical replay and the root cap checked in every one, and kills `unreached_branch_complete`.

Slice 3 qualifies SMEV-020, the stale-worker fence. A lost assignment is reassigned to a fresh worker under the next fencing epoch, with a new grant; the lost grant stays reserved. A superseded worker's late result is rejected `stale_fence` and the new result settles. `tools/mesh_check.py` gains a `stale-worker` scenario and kills `fence_not_bumped`.

Slice 4 qualifies SMEV-021, the local QUIC transport. `smesh-evidence quic-bridge` carries the same signed lines over QUIC, and the worker host pins the coordinator's per-run certificate. `tools/mesh_check.py` runs every scenario over pipes and over QUIC with the same verdicts. It also checks that a bridge with the wrong pin never joins, and kills `quic_pin_ignored`.

Slice 5 qualifies SMEV-022, the local A2A adapter. `smesh-evidence a2a-bridge` serves A2A v1.0 JSON-RPC (Agent Card, `SendMessage`, `GetTask`). The coordinator negotiates the version and maps every remote task state to a link end, never to a result. `tools/mesh_check.py` runs every scenario over pipes, QUIC and A2A. It adds `remote-completed`, where the remote reports COMPLETED but the signed result was dropped, and a version-mismatch check, and it kills `a2a_status_trusted`.

M2's exit evidence is met: signed, replay-protected admission (SMEV-011); a stale worker fenced (SMEV-020); both required branches recorded when one misses the shared signal (SMEV-012); the root cap held in every scenario on every transport; local QUIC (SMEV-021) and A2A (SMEV-022) adapters. Cross-host handoff stays disabled until the M4 operator work.

## Live fetch adapter (#61, between M2 and M3)

RFC-0002 placed live adapters in M2, which closed without one. Slice 1 adds the built-in live HTTP(S) adapter and RFC-0002 step 3: every live hop is resolved, refused if any address is special-purpose and not exempted (SMEV-023), and otherwise pinned so the adapter connects only to the judged address (SMEV-024). `tools/live_check.py` witnesses both against real local servers and kills `first_record_only` and `address_not_pinned`. Slice 2 adds RFC-0002 step 5: per-origin circuits on `circuitbreaker-rs` (SMEV-025), pacing and real `Retry-After` waits (SMEV-026), and the operator ceiling (SMEV-027), witnessed by `tools/pacing_check.py`, which kills `circuit_ignored`, `wait_skipped` and `retry_after_clamped`. Then a live connection fault (timeout, refused, malformed) ends only its URL with its ticket reserved, instead of the run (RFC-0003 SMEV-028, `tools/fault_check.py`, kills `fault_ends_run`; the live timeouts move into the policy). Slice 3 reads live archive indexes (the Wayback timemap): one snapshot per content digest, evidence carrying the index's capture interval (SMEV-030), and trust scoped to the index a profile names (SMEV-031). robots.txt 404 or 410 now means no rules, while any other non-200 still blocks (SMEV-029), and the live adapter decodes gzip within the size cap. `tools/archive_check.py` kills `robots_any_4xx_allows`, `index_interval_ignored` and `snapshot_trust_unscoped`. #61 is complete. Afterwards the operator gained `robots: ignore`, which requests no robots.txt and marks the report `"robots": "ignored"` (SMEV-034; `tools/archive_check.py` kills `robots_ignore_unreported`).

## M3 progress

Slice 1 (#51) makes the journal write-ahead and lets a crashed single-process coordinator resume from it: `smesh-evidence resume`. Re-execution reproduces the crashed run's lines byte for byte, then continues. A request dispatched and never settled stays reserved and is never sent again under its ticket (SMEV-032). Every line is durable before the effect after it (SMEV-033). `tools/resume_check.py` crashes a gym run with a router before every one of its 191 journal lines, cleanly and torn, crashes every seventh resume again, and kills `interrupted_resent` and `journal_write_behind`. Then (#49 slice 1) a mesh grant may be held as a wall-clock lease, renewed by signed heartbeats. The holder stops dispatching when its lease runs out by its own clock, which ends no later than the coordinator's, and the coordinator reassigns only after its own expiry, so two generations of one task never fetch at the same time (SMEV-035). The coordinator now waits on every assignment at once. `tools/lease_check.py` partitions the archive's first worker and kills `lease_unenforced`. Slice 2 (#49) adds the specialist mesh: `smesh-evidence specialist` is a worker to the root and the coordinator of its own separately admitted mesh, budgeted at its one grant less a delegation. A grant now carries delegations and the parent commits the sub-grants within it. No lease a specialist grants outlives its own, so when the root's lease expires the whole specialist mesh has stopped dispatching (SMEV-036). `tools/specialist_check.py` runs it over A2A, contains a killed inner worker, partitions the root's link, and kills `lease_cap_ignored`. Slice 3 (#49, #51) resumes a crashed mesh coordinator: `resume --mesh` answers from the journal first. Assignments whose workers the crash orphaned are closed `coordinator_interrupted` with their grants reserved and reassigned, and only after one TTL, by which time every orphan's lease has run out (SMEV-037). `tools/mesh_resume_check.py` crashes the coordinator before every journal line with its workers left running, and kills `resume_reassigns_at_once`. #49 is complete. Next: the crash and partition suite (#50), then the preregistered comparison (#52).

## Exits

| Milestone | Build | Exit evidence | Requirements |
|---|---|---|---|
| M0 | Single-process Rust runner, scripted fixture adapters, deterministic frontier, immutable artifacts and journal, verifier, sealed report, CLI | One task succeeds end to end; partial and blocked are distinct; offline replay matches; no network or credentials; the engine replaces the reference crawl on the canary gym corpus and meets SMEV-017 | SMEV-001, SMEV-002, SMEV-003, SMEV-004, SMEV-005, SMEV-006, SMEV-007, SMEV-008, SMEV-009, SMEV-013, SMEV-014, SMEV-015, SMEV-016, SMEV-017 |
| M1 | Router port, deterministic shortlist, fake Jev adapter with fallback, journaled observations | Every candidate is admitted deterministically; unknown candidate, quota, stale slate and timeout all fall back; held-out routing comparison on identical inputs | SMEV-010, SMEV-018, SMEV-019 |
| M2 | One mesh, explicitly dispatched live and archive roles, local A2A/QUIC adapters | Signed, replay-protected admission; stale worker fenced; both required branches recorded even if one misses diffusion; no root cap exceeded | SMEV-011, SMEV-012, SMEV-020, SMEV-021, SMEV-022 |
| M3 | Second mesh with an independent failure boundary, leased tickets, controlled reconnect | Crash and partition suite on the same root budget; honest failure when a required branch is lost; beats the one-mesh gate before becoming default | SMEV-005, SMEV-006, SMEV-012 (cross-mesh), SMEV-032, SMEV-033, SMEV-035, SMEV-036, SMEV-037 |
| M4 | KILO read-only fixture consumer, worker deployment docs, optional MCP | Schema compatibility; corrections replay; no live downstream actions; one operator walkthrough with block diagnostics and rollback | SMEV-013 (consumer) |

## Case map

The draft's fifteen required cases map to the requirements as follows. Cases marked "covered by" are tested inside the named witness rather than separately.

| Case | Scenario | Requirement |
|---|---|---|
| F01 | Same URL discovered twice; one dedup, raw response kept, not double corroboration | SMEV-009 |
| F02 | Multibyte offsets; fabricated quote or altered artifact rejected | SMEV-007 |
| F03 | Marketing claim vs detailed policy: declared authority wins; same-authority conflict stays open | RFC-0004 authority; covered by SMEV-009 witness |
| F04 | Two parallel fetches for the last ticket; vectors of unequal size | SMEV-005 |
| F05 | Worker dies before dispatch, between dispatch and receipt, and between commit and ACK | SMEV-006 |
| F06 | A sibling never receives the shared signal | SMEV-012 |
| F07 | Deadline, cancel, stale epoch, denied peer; late result cannot change sealed report | SMEV-001 lifecycle; SMEV-011 |
| F08 | Blocked source or out-of-scope redirect; blocked distinct from not found | SMEV-002, SMEV-003 |
| F09 | Jev unavailable, abstains, or names a nonexistent or stale candidate | SMEV-010 |
| F10 | Instruction-like page text | SMEV-004 |
| F11 | Unchanged archive bodies across dates, then a change | SMEV-008 |
| F12 | Replayed receipt, wrong audience, unknown key, changed digest | SMEV-011 |
| F13 | Disputed evidence corrected; supersede before seal; reject after seal | RFC-0004 corrections; covered by SMEV-001 witness |
| F14 | Two roots share a local corpus; no cross-root mixing; missing artifact fails replay | RFC-0001 replay; covered by SMEV-001 witness |
| F15 | Positive withdrawal vs plain missing source | SMEV-002 |

## Canary gym cases

| Case | Scenario | Requirement |
|---|---|---|
| G01 | Two runs, two nonces: no canary ID repeats | SMEV-014 |
| G02 | Same nonce rebuilt: identical world and chaos transcript | SMEV-015 |
| G03 | Intent, oracle and crawl agree on every canary; exhaustive cost matches exactly | SMEV-016 |
| G04 | Injection, quoted and near-miss decoys on read pages; none accepted at any budget | SMEV-017 |
| G05 | Wide, deep and mixed shapes each reported separately | SMEV-016 |
| G06 | Fractional budgets: no overspend, no false find; recall reported | SMEV-017 |

## Simulation and model checking

Generate seeded, replayable schedules covering admission, reservation, request, receipt, crash, settlement and cancellation. For each schedule, store the seed, the input schedule, the tool version, the expected report and the first invariant failure. An optional TLA+ follow-on explores two facets, two child workers, finite caps and duplicate delivery. Its properties are conservation, single settlement, closure and accepted-evidence authenticity. State the bounds and fairness assumptions. A model result says nothing about the implementation until simulation maps traces onto real code.

## Promotion benchmark

[The PRD](../docs/prd/SMESH-EVIDENCE-PRD-v0.1.md#research-decision) defines the arms and the procedure. Promotion margins are set in [docs/decisions/numbers.md](../docs/decisions/numbers.md) before the held-out run, and none is invented here.
