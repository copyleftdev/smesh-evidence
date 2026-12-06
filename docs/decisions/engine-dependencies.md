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

## M2 additions: signed envelopes

Status: accepted 2026-12-06 with the SMEV-011 issue.

| Crate | Why | Rejected alternative |
|---|---|---|
| `ed25519-dalek` 3.0.0 (default features: `fast`, `zeroize`) | RFC-0006 fixes raw Ed25519. Verification uses `verify_strict`, which rejects small-order keys and non-canonical signatures | `ring`: no strict verification API, and a C/assembly build |
| `base64` 0.23.1 (`std` only) | Unpadded base64url for signatures and pinned public keys | A hand-written codec: more code to verify for no gain |

Deliberately not added: an RFC 8785 crate. Every envelope value is an ASCII string limited by the schema's patterns, or an integer of at most 1,000,000. For that subset RFC 8785 is exactly compact JSON with keys sorted in byte order, which `serde_json` already writes. `envelope::check_shape` refuses anything outside the subset before signing bytes are computed. `tools/envelope_check.py` recomputes the bytes independently in Python and requires byte-identical signatures.

`cryptography` 50.0.1 is a Python check dependency only, used as the independent Ed25519 implementation for gate S4.

## M2 additions: QUIC transport

Status: accepted 2026-12-06 with the SMEV-021 issue (#48).

| Crate | Why | Rejected alternative |
|---|---|---|
| `quinn` 0.11.12 (`runtime-tokio`, `rustls-aws-lc-rs`) | RFC-0006 names QUIC for peer coordination; quinn is the maintained pure-Rust QUIC stack built on rustls | `quiche`: C build and its own event loop; `s2n-quic`: larger surface for one stream per worker |
| `rustls` 0.23.48 (`aws_lc_rs`, `std`) | TLS 1.3 for QUIC, with a custom verifier that pins one exact certificate | `ring` as the provider: deprecated in 0.23.48 because it has no post-quantum key exchange |
| `rcgen` 0.14.10 (`aws_lc_rs`, `crypto`) | A fresh self-signed certificate per run, so no key material is ever stored or committed | A committed test certificate: key material in a public repo |
| `tokio` 1.54.1 (`rt`, `net`, `io-util`, `time`, `process`, `sync`) | quinn's runtime. Only `quic.rs` touches it: the coordinator runs one current-thread runtime per worker generation behind std channels, and the bridge runs one. The rest of the engine stays synchronous | async-std: quinn's supported runtime is tokio |

These four bring 93 crates into `Cargo.lock` (40 to 133 packages), including `aws-lc-sys`, which builds C with `cmake`. `ring` remains in the lockfile as a transitive dependency of other crates but is not the TLS provider. `make check` builds everything offline from the local registry cache. Every crate is pinned exactly, and the lockfile is enforced with `--locked`.

## M2: A2A adapter, no new crates

Status: accepted 2026-12-06 with the SMEV-022 issue (#47).

The A2A adapter adds no dependency. `a2a-lf` 0.4.3, the Linux Foundation's A2A v1 types, was read as the reference for wire shapes but is not linked. The adapter needs five fields of the Task, Message, Part and Agent Card types, and a dependency for those would bring a second HTTP stack beside quinn's. HTTP is a minimal HTTP/1.1 subset over `std::net`, limited to loopback peers, with bounded heads and bodies. Cross-host A2A (TLS, authentication schemes from the Agent Card) needs a real HTTP stack and a new record here.

## Live adapter: webpki-roots, rustls `tls12`

Status: accepted 2026-12-06 with #61 slice 1.

- **`webpki-roots` =1.0.12** (no default features): the Mozilla CA set as rustls trust anchors, compiled in, so live HTTPS verifies certificates the same way on every host without reading the system store. It depends only on `rustls-pki-types`, already in the tree; the lockfile gains one package.
- **rustls `tls12`**: many public servers still offer only TLS 1.2. rustls's safe defaults choose TLS 1.3 when offered.

HTTP itself is a bounded HTTP/1.1 subset over `std::net` (`engine/src/live.rs`); a full HTTP client would bring a second stack for one GET per connection.

## Live adapter: circuitbreaker-rs

Status: accepted 2026-12-06 with #61 slice 2, at the owner's choice of crate.

- **`circuitbreaker-rs` =0.1.1** (MIT OR Apache-2.0, default features only): per-origin circuits for RFC-0002 step 5 (`engine/src/circuit.rs`). It pulls in `parking_lot`, `ahash`, `atomic`, `once_cell` and `smallvec`; the lockfile gains 13 packages (with `lock_api`, `parking_lot_core`, `scopeguard`, `bitflags`, `zerocopy`, and `redox_syscall`, which only builds on Redox).
- **Clock:** the crate reads `Instant::now()` directly and offers no clock to inject, so its open-to-half-open decision cannot be recomputed. The kernel journals every denial and replays decisions from the journal; nothing else in the engine depends on the wall clock. An injectable clock upstream would let replay recompute decisions, and let tests move time without sleeping.
- **Configuration used:** the default policy with the rate-based trip disabled (`min_throughput` = `u64::MAX`), so only `consecutive_failures` opens a circuit. `build_with_policy` (which panics without a policy) is not used.

## Live adapter: flate2 (gzip and deflate)

Status: accepted 2026-12-06 with #61 slice 3.

- **`flate2` =1.1.11** with only the `rust_backend` feature (`miniz_oxide`, pure Rust, no C library). It adds 5 lockfile packages: `flate2`, `miniz_oxide`, `adler2`, `crc32fast` and `simd-adler32`.
- **Why:** the Wayback Machine replays a capture's original `Content-Encoding`, gzip in most cases, even when the request asks for `identity`, so archived bytes cannot be read without decoding them.
- **Bound:** decoding reads at most the size cap plus one byte, and a larger body is a fault of that URL, so a compression bomb costs at most the cap. Brotli and other encodings are not decoded, and those bodies count as `fetch_protocol` faults.

