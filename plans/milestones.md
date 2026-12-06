# Milestones and gates

Every milestone exit needs its own evidence. A green `make check` covers only the assertions it exercises.

## Gates

- **S1** validates schemas and fixtures: positive fixtures validate, and every negative fixture is rejected for its named keyword.
- **S2** traces requirements: each SPORE ID appears verbatim in its RFC with its mutation and gate, and in this plan.
- **S3** runs reference scenarios: a scenario is run end to end, and a witness for the outcome is required.
- **S4** independently recomputes exact values: digests, byte ranges, signatures and budget arithmetic.
- **S5** checks concurrent authority: races, crash points and interleavings, explored exhaustively for small bounds.
- **S6** plants defects: every designated mutation must be killed with its named diagnostic.

`make check` runs S1 and S2 today. It also recomputes the M0 fixtures (the fixture half of SPORE-007) and runs failing controls for each check. Every other requirement is specified but not yet qualified. Each one gets a qualification issue, and is qualified by adding its witness, clean control and mutation to `make check`.

## Exits

| Milestone | Build | Exit evidence | Requirements |
|---|---|---|---|
| M0 | Single-process Rust runner, scripted fixture adapters, deterministic frontier, immutable artifacts and journal, verifier, sealed report, CLI | One task succeeds end to end; partial and blocked are distinct; offline replay matches; no network or credentials | SPORE-001, SPORE-002, SPORE-003, SPORE-004, SPORE-005, SPORE-006, SPORE-007, SPORE-008, SPORE-009, SPORE-013 |
| M1 | Router port, deterministic shortlist, fake Jev adapter with fallback, journaled observations | Every candidate is admitted deterministically; unknown candidate, quota, stale slate and timeout all fall back; held-out routing comparison on identical inputs | SPORE-010 |
| M2 | One mesh, explicitly dispatched live and archive roles, local A2A/QUIC adapters | Signed, replay-protected admission; stale worker fenced; both required branches recorded even if one misses diffusion; no root cap exceeded | SPORE-011, SPORE-012 |
| M3 | Second mesh with an independent failure boundary, leased tickets, controlled reconnect | Crash and partition suite on the same root budget; honest failure when a required branch is lost; beats the one-mesh gate before becoming default | SPORE-005, SPORE-006, SPORE-012 (cross-mesh) |
| M4 | KILO read-only fixture consumer, worker deployment docs, optional MCP | Schema compatibility; corrections replay; no live downstream actions; one operator walkthrough with block diagnostics and rollback | SPORE-013 (consumer) |

## Case map

The draft's fifteen required cases map to the requirements as follows. Cases marked "covered by" are tested inside the named witness rather than separately.

| Case | Scenario | Requirement |
|---|---|---|
| F01 | Same URL discovered twice; one dedup, raw response kept, not double corroboration | SPORE-009 |
| F02 | Multibyte offsets; fabricated quote or altered artifact rejected | SPORE-007 |
| F03 | Marketing claim vs detailed policy: declared authority wins; same-authority conflict stays open | RFC-0004 authority; covered by SPORE-009 witness |
| F04 | Two parallel fetches for the last ticket; vectors of unequal size | SPORE-005 |
| F05 | Worker dies before dispatch, between dispatch and receipt, and between commit and ACK | SPORE-006 |
| F06 | A sibling never receives the shared signal | SPORE-012 |
| F07 | Deadline, cancel, stale epoch, denied peer; late result cannot change sealed report | SPORE-001 lifecycle; SPORE-011 |
| F08 | Blocked source or out-of-scope redirect; blocked distinct from not found | SPORE-002, SPORE-003 |
| F09 | Jev unavailable, abstains, or names a nonexistent or stale candidate | SPORE-010 |
| F10 | Instruction-like page text | SPORE-004 |
| F11 | Unchanged archive bodies across dates, then a change | SPORE-008 |
| F12 | Replayed receipt, wrong audience, unknown key, changed digest | SPORE-011 |
| F13 | Disputed evidence corrected; supersede before seal; reject after seal | RFC-0004 corrections; covered by SPORE-001 witness |
| F14 | Two roots share a local corpus; no cross-root mixing; missing artifact fails replay | RFC-0001 replay; covered by SPORE-001 witness |
| F15 | Positive withdrawal vs plain missing source | SPORE-002 |

## Simulation and model checking

Generate seeded, replayable schedules covering admission, reservation, request, receipt, crash, settlement and cancellation. For each schedule, store the seed, the input schedule, the tool version, the expected report and the first invariant failure. An optional TLA+ follow-on explores two facets, two child workers, finite caps and duplicate delivery. Its properties are conservation, single settlement, closure and accepted-evidence authenticity. State the bounds and fairness assumptions. A model result says nothing about the implementation until simulation maps traces onto real code.

## Promotion benchmark

[The PRD](../docs/prd/SPORELINE-PRD-v0.1.md#research-decision) defines the arms and the procedure. Promotion margins are set in [docs/decisions/numbers.md](../docs/decisions/numbers.md) before the held-out run, and none is invented here.
