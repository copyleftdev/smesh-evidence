# Upstream pins

Status: recorded 2026-12-05. Recheck each pin before an implementation PR pulls code or fixtures from it.

## SMESH Crawler (predecessor)

- Repository: https://github.com/copyleftdev/smesh-crawler, MPL-2.0, public.
- Design origin: commit `a2d23eb717c6486f405e9ea3e05e4d5bfa626bbd`, [docs/RFC-0001.md](https://github.com/copyleftdev/smesh-crawler/blob/a2d23eb717c6486f405e9ea3e05e4d5bfa626bbd/docs/RFC-0001.md). It already kept model advice apart from fetch, scope and evidence decisions.
- Reuse candidate: commit `b2a5b97bafe5fc7bb7a4d0d1c4ef273f3ba28549`. `src/lib.rs` re-exports `Campaign`, `GoalFacet`, `Crawler`, `CrawlOutcome` and `CrawlReport`. Candidate modules include the robots matcher, fetch with per-hop DNS pinning, the redb frontier with leases, the circuit breaker, the Wayback CDX timeline, document aliasing and the claim resolver.
- Reused files stay MPL-2.0, with their notices kept. A port goes behind a SMESH Evidence trait; crawler types never leak into the wire schemas.
- The vendored SMESH tree needs a type-compatibility check against the smesh-rust pin below before the two are linked together.

## smesh-rust

- Snapshot `0c25bede841b711fca12ce32b10e12864aff39ef`: https://github.com/copyleftdev/smesh-rust/tree/0c25bede841b711fca12ce32b10e12864aff39ef
- The A2A gateway and the QUIC runtime are separate layers. The existing trust-on-first-use for development is not the cross-boundary trust model ([RFC-0006](../rfcs/RFC-0006.md)).

## KILO

KILO is a candidate first consumer, not a dependency. Its specification repository is private. Its synthetic news-mesh pilot found that one shared two-hop signal sometimes missed a sibling, and independent facet routes fixed it. That finding is restated in RFC-0006, so contributors to this public repository do not need access to KILO.

## Jev

- Documentation: https://docs.typesafe.ai/introduction (typed judgment: Choice and Score with distributions and confidence).
- Pin a supported SDK, model and query contract in an M1 decision record. A fake provider is enough for M0 and M1 qualification.

## Standards

- QUIC: [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)
- JSON canonicalization: [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
- Ed25519: [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
- A2A: https://a2a-protocol.org/latest/specification/ (verify the negotiated version in conformance tests; do not infer it from this link)
- JSON Schema: [Draft 2020-12](https://json-schema.org/draft/2020-12)
- Robots Exclusion Protocol: [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309)
