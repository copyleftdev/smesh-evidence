# Wire and semantic contracts

All schemas in [schemas/v1](../schemas/v1) are JSON Schema Draft 2020-12, reject unknown fields and carry `contract_version` `0.1`. They define application payloads, not A2A message schemas. A schema checks shape only. The verifier must also enforce relative limits, identities, allowed origins and paths, canonicalization, signatures and payload provenance.

Common rules:

- Digests are lowercase SHA-256 in 0.1. BLAKE3 may remain a storage index behind an explicit adapter, but never replaces the wire digest.
- Times are RFC 3339 UTC.
- Budgets and offsets are nonnegative integers.
- Millisecond timings used for metrics are independent of journal `seq`.
- IDs are opaque, scoped by root and by issuer where that applies.

## run-request

Facet IDs are unique. The deadline falls after creation. Time windows on each facet are ordered and inclusive. Origins are normalized to scheme, host and port, with no userinfo, query, path (other than empty or `/`) or fragment. A syntactically valid origin grants no permission by itself.

## delegation

- The scope is a subset of the parent's.
- Every cap is bounded by a durable parent reservation.
- Expiry falls within the root deadline.
- The delegation graph has no cycles.
- The worker and capability belong to an admitted peer.

`depth` counts task edges. `delegations` counts newly authorized logical child tasks against a cumulative cap. It is separate from concurrency limits. A retry of the same logical task is metered as new work, but does not take another slot.

## evidence

Evidence must meet all of these:

- exact UTF-8 byte equality over a positive half-open range;
- a digest and extractor binding;
- a trusted source profile;
- in scope and current within the run.

A relation is accepted only from validated evidence, or from an explicit deterministic alias or authority rule. Disagreement is not proof of withdrawal.

## signed-envelope

The signature is raw Ed25519, encoded as unpadded base64url, over these signing bytes:

```
UTF-8 "smesh-evidence.envelope.v0.1" || 0x00 || RFC8785(envelope without "signature")
```

Unsigned metadata never changes semantics. Independently verify:

- the actual payload SHA-256;
- the caller and the key;
- the expected audience;
- the message TTL;
- the root, task and fence binding;
- that the message is unique.

Logical settlement uses a separately tracked operation ID.

## journal-event

`record_digest` addresses the immutable canonical event detail, which holds the full input and output needed for replay; the envelope alone cannot replay an event. `seq` is contiguous and strictly increasing per root, and nothing is written after sealing. Authorization and its domain effects are persisted in one ACID transaction, or through equivalent journal-before-dispatch recovery. The final journal digest covers the canonical ordered list of pre-seal events. The seal refers to that digest and does not include itself.

## run-report

Every required facet appears exactly once. Every `accepted` evidence ID resolves to a verified, in-scope receipt. In each dimension, `cap = committed + reserved + available`. A nonzero `reserved` means allowance that may already have been spent and is not yet resolved. It is neither confirmed consumption nor reusable capacity. For replay comparison, terminal output is normalized against the recorded clock and ordered data. When a cited raw artifact is unavailable, verification fails with an explicit missing-artifact diagnostic, and the report is not treated as complete.
