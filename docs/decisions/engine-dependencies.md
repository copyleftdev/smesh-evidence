# Engine dependencies (M0)

Status: accepted 2026-12-05 with issue #16.

The PRD admits a new production dependency only with a decision record. The M0 engine has three, all pinned in `engine/Cargo.lock` and built with `--locked` using toolchain 1.99.0 (`engine/rust-toolchain.toml`).

| Crate | Why | Rejected alternative |
|---|---|---|
| `serde` (derive) | Typed, `deny_unknown_fields` parsing of run requests and policies, so unknown fields are rejected exactly as the JSON Schemas reject them | A hand-written parser: more code to verify, same behaviour |
| `serde_json` | Wire format for every contract, plus deterministic serialization: its default map type is sorted, which makes journal record digests stable | Canonical JSON (RFC 8785) is required for signed envelopes (RFC-0006), not for the M0 journal. A canonicalizer arrives with the envelope work in M2 |
| `sha2` | SHA-256 is the wire digest (docs/contracts.md) | BLAKE3, which stays a storage-index option only |

Deliberately not added:

- an HTTP client: M0 has no network, and adapters run as child processes;
- a URL crate: M0 adapters use a small, strict parser in `engine/src/url.rs` that rejects anything it cannot normalize; a WHATWG parser comes with live adapters (M2);
- a time crate: the engine has a logical UTC clock and never reads the wall clock;
- an async runtime: M0 is single-process and sequential.

## Engineering rules enforced by lint

`engine/Cargo.toml` and `engine/clippy.toml` enforce:

- no `unsafe`, `unwrap`, `expect` or `panic` outside tests;
- no unchecked arithmetic: `arithmetic_side_effects` is denied, and the two calendar helpers that opt out document their bounds;
- no lossy casts and no slice indexing;
- functions at most 70 lines;
- rustfmt at 100 columns.

`make check` runs `cargo fmt --check`, and runs `cargo clippy` with warnings as errors.

## Mutation features

`mutant-substring-quote` and `mutant-redirect-scope-escape` are failing controls for SMEV-007 and SMEV-003. They compile only into `engine/target-mutant`, through `tools/engine_gym.py --mutant`, and are never part of a release build.
