# Numbers and their sources

Status: proposed 2026-12-05.

Every threshold carries a source tag:

- **[T]** theory, computed with agent-calc;
- **[P]** production prior art, with a citation;
- **[M]** measured on our own harness;
- **[B]** an evaluation budget, such as a sample size or α;
- **[C]** a candidate: configuration with no claim attached, to be swept or fitted on held-out data before any gate depends on it.

If a number has no source, the gate is made binary, the parameter is swept, or the gate waits.

| Value | Where | Tag | Note |
|---|---|---|---|
| 2 MiB response ceiling | RFC-0002 default | [P] | SMESH Crawler `b2a5b97` default |
| 5 redirect hops | RFC-0002 default | [P] | SMESH Crawler `b2a5b97` default |
| 2 active specialists, 1 delegation hop | PRD topology | [C] | Starting configuration once M3 is enabled; not a performance claim |
| Lease `ttl_ms` and `renew_ms` | RFC-0003 SMEV-035, `mesh.lease` | [C] | Operator settings with no default; `renew_ms < ttl_ms` is the only rule |
| Lease witness: TTL 600 ms, renewal every 150 ms, partitioned first fetch held 2500 ms, live fetches held 400 ms | `tools/lease_check.py` | [C] | Chosen so each ordering the witness asserts holds with wide margins; no claim about real settings |
| Delegation depth at most 2 (the root's mesh, then one specialist mesh) | `engine/src/request.rs` `MAX_DELEGATION_DEPTH`, RFC-0006 SMEV-036 | [C] | A candidate limit, one more than the PRD's one-hop starting topology: the specialist mesh is the second hop, used only when a run asks for it |
| Specialist witness: root budget 8 delegations (grants of 2), TTL 600 ms, renewal 150 ms, partitioned first fetch held 2500 ms | `tools/specialist_check.py` | [C] | Chosen so each asserted ordering holds with wide margins |
| Mesh resume witness: every fetch held 500 ms (under the 600 ms TTL); at least 9 in 10 crash points reached | `tools/mesh_resume_check.py` | [C] | So an orphan is still dispatching inside its lease when an eager replacement would start; runs vary by a line or two in length |
| 4096 renewals per assignment, 4096 unacknowledged renewals per holder | `engine/src/coordinator.rs`, `engine/src/lease.rs` | [C] | Loop and memory bounds, not tuned |
| Schema ceilings (for example `crawl_depth ≤ 64`, `delegation_depth ≤ 8`) | schemas/v1 | [C] | Input bounds for safety, one explicit limit on every input; not tuned |
| Router consultation margin, 0 (consult only on a tied top score) | RFC-0005, `router.margin` | [C] | Frozen per run in the policy digest; to be swept on the tuning split |
| Router shortlist, 8 candidates | RFC-0005, `router.shortlist` | [C] | Bounds what a provider sees; to be swept |
| Jev confidence floor, 0.5 | RFC-0005, `router.confidence_floor` | [C] | Frozen per run; raw confidence is not assumed calibrated |
| Router timeout, 200 ms | RFC-0005, `router.timeout_ms` | [C] | Wall-clock wait per consultation in the witness; an operator setting for live providers |
| Router witness, 12 gym worlds | `tools/router_check.py` | [B] | A wall-clock budget; the witness also requires every failure class to occur at least once |
| Minimum scent token length, 3 characters | `engine/src/router.rs` | [C] | Drops most function words; baseline feature, not a gate |
| Gym anchor styles, uniform: scent 1/4 each over exact, compound, paraphrase, generic; plain 1/3 each over lure, unrelated, generic | RFC-0008 "Anchors", `tools/gym/anchors.py` | [C] | No claim about real-web proportions; the gate is that every style occurs in every shape |
| Gym anchor phrase lists (6 compound templates, 6 paraphrases and 3 lures per topic, 16 unrelated, 12 generic) | `tools/gym/anchors.py` | [C] | Hand-written; their word contract is checked on every corpus world (SMEV-019) |
| Mesh reply timeout, 10 000 ms | RFC-0006, `mesh.reply_timeout_ms` | [C] | Wall-clock wait for any one worker message in the witness; an operator setting |
| 16 messages per assignment, 16 while a worker awaits an offer | `engine/src/coordinator.rs`, `engine/src/worker.rs` | [C] | Bounds every message loop; not tuned |
| Mesh reassign limit, 1 in the witness (schema maximum 4) | RFC-0006, `mesh.reassign_limit` | [C] | One retry per task; an operator setting, not tuned |
| Mesh witness reply timeout, 2 000 ms | `fixtures/m2/policy.json` | [C] | Bounds witness wall time; the stale scenario's ordering uses marker files, not this timeout |
| Archives: at most 4 per policy, 64 snapshots per index, 10 000 index rows read | `engine/src/archive.rs`, `engine/src/policy.rs` | [C] | Input bounds; `max_snapshots` itself is operator configuration |
| Resume witness: gym world 0; root budget = oracle cost + 2 HTTP attempts + 2 size caps; every 7th crash point crashed again 5 lines later; at most half the cases may fail honestly | `tools/resume_check.py` | [C] | Witness shape, not tuning: every crash point is swept |
| Step 5 pacing interval, `Retry-After` ceiling, circuit counts and cooldown; connect and read timeouts | each live policy (`network.pacing`, `network.circuit`, `network.timeouts`) | operator | No built-in default: a live run must state them, and they enter the policy digest. Bounds (60 s interval, 3600 s ceiling, 1 h cooldown, counts 1 to 1000, timeouts 1 ms to 10 min, at most 4096 origins with a breaker) are [C] input bounds. Witness values (400 ms, 2 s, 2 failures, 60 s, 300 ms read timeout) are test inputs, not recommendations |
| Live adapter: head at most 32 KiB, at most 65 536 chunks and 4 interim heads; at most 32 addresses judged per lookup, 16 exempted blocks, 256 hosts-file names | `engine/src/live.rs`, `engine/src/engine.rs`, `engine/src/address.rs` | [C] | Input bounds; not tuned |
| A2A poll interval 20 ms, at most 60 000 polls per link; bridge announce wait 10 s | `engine/src/a2a.rs`, `engine/src/mesh.rs` | [C] | Bounds and witness latency; not tuned |
| QUIC keep-alive 5 s, bridge drain wait 5 s | `engine/src/quic.rs` | [C] | Keep-alive stays below quinn's default idle timeout; the drain wait bounds shutdown. Neither is tuned |
| Even grant split across every first assignment and allowed reassignment | RFC-0006 "As built (M2 slices 2–3)" | [C] | A rule with no claim attached; any split keeps the root cap, which is what is gated |
| Artifact retention, 30 days | PRD | [C] | Operator setting |
| 300 gym worlds per nonce, two nonces | RFC-0008 gate | [B] [T] | Zero failures in 300 worlds bounds the per-world failure rate below 1% at 95% confidence: agent-calc evaluates (99/100)^300 exactly as 0.04904 < 0.05 |
| Gym shapes: wide 6–12 by depth 1–2, deep 1–2 by 5–8, mixed 2–4 by 3–4; 400 pages per origin | RFC-0008 generator | [C] | Generator knobs; they set coverage, not pass marks |
| Gym chaos rates: 30% cross-link, 15% recoverable chaos per page | RFC-0008 generator | [C] | Generator knobs |
| 3 attempts per URL | RFC-0008 policy | [C] | Recorded in the gym policy digest |
| Budget fractions 1/4, 1/2, 3/4 | RFC-0008 sweep | [C] | Swept and reported; no recall threshold is gated |

## Promotion margins (open)

The draft pack proposed 10% gains in time to verified evidence or in facets per paid attempt, with no more than 10% regression at p95. These numbers have no source, so no gate uses them. Before the M1 held-out run, a preregistration decision fixes:

1. non-inferiority on required-facet accuracy, as a paired one-sided test with an α tagged [B] and a margin taken from a measured run-to-run noise floor [M] on arm B;
2. one primary efficiency endpoint, chosen before data is seen, with the claim "the arm improves it" made only if a paired bootstrap interval excludes zero;
3. the sample size, from a power calculation [T] on the measured variance.

Until that record exists, multi-mesh and Jev stay opt-in.
