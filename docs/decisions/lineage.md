# Lineage: from SMESH Crawler to SMESH Evidence

Status: proposed 2026-12-05.

SMESH Crawler answers "which pages matter for this goal" and returns relevant pages plus verified excerpts. SMESH Evidence answers "which required proof is still missing" and returns a sealed, replayable account per facet. Its unit of work is the facet, not the page.

## Kept

- The model ranks; the kernel authorizes. Fetch, robots, scope, redirects, SSRF checks, byte limits, parsing, deduplication and artifacts stay deterministic.
- Robots rules fail closed. DNS is pinned on every redirect hop. Private and metadata addresses are blocked. Durable origin circuits honour `Retry-After` up to a ceiling.
- Exact-quote evidence, deterministic claim conflict resolution (detailed terms outrank summaries) and unresolved ties at equal authority.
- Wayback-style temporal timelines with digest collapse.
- Typed outcomes, with blocked kept distinct from absent.
- Rendering as a separately budgeted handoff, never inside the fetch loop.

## Changed

| SMESH Crawler | SMESH Evidence | Why |
|---|---|---|
| Campaign of URLs with goal facets | Frozen run of required facets with an origin allowlist | Completion is defined by proof, not by pages visited |
| BLAKE3 content addresses on the wire | SHA-256 wire digests; BLAKE3 allowed only as a storage index | Interoperable digests for external verifiers |
| Provider budget for semantic calls | One four-dimension ledger (`cap = available + committed + reserved`) covering HTTP, bytes, model and delegation | Every effect is metered under one conservation rule |
| Retries inside a crawl | Each retry is a new budgeted operation; unknown delivery is never refunded | No hidden spend |
| Signal-driven agent coordination | Explicit assignment with ACK and settlement for required facets | KILO pilot: shared signals can miss a sibling |
| Relevant pages in a terminal JSON report | Sealed report with a journal digest and offline replay | Reproducibility is checked, not just claimed |
| Excerpt match | Half-open UTF-8 byte range against pinned canonical text, with an extractor revision | Quotes are verifiable without trusting the verifier's build |
| Changepoint score | Observation intervals with separate event, effective, observation and capture times | No invented effective dates |
| OpenRouter semantic triage | Optional Jev ranking over kernel-supplied IDs, with deterministic fallback | Closed-set choice; out-of-set answers are rejected |
| Trust-on-first-use peers (development) | Pinned registry, signed RFC 8785 envelopes, audience and replay checks | Delegation across trust boundaries |

## Dropped from v1

Counterfactual policy evaluation and solver weights move to the M1 routing benchmark rather than the kernel. The observatory UI is not carried over; a replay viewer may read the journal later. Cross-campaign HTTP artifact reuse becomes single-flight within a root, with scope checks before any cross-run cache read.
