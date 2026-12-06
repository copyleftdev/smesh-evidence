# Fixtures

## m0: the City of Tern reference world

Both approved origins route to a local scripted adapter, so no DNS lookup happens. The bytes in each `.txt` body serve as both the raw response and the canonical UTF-8 text, under extractor revision `plain-text-v1`. `run.json` carries the policy digest, which is the SHA-256 of `policy.txt`.

- The run is created at 03:00:00Z.
- The archive is retrieved at 03:00:02Z. Its capture time is 2026-11-06T00:00:00Z, which is separate from the simulated retrieval.
- The current page is retrieved at 03:00:03Z.
- The run seals locally.

These times show only when each policy was observed; neither source states an effective date. Each excerpt is the whole line without its trailing newline. Each body is 52 bytes, so committed body bytes are 104.

| Script | Expected |
|---|---|
| Happy path | `satisfied`; `current` and `earlier` accepted; two HTTP attempts dispatched and settled; zero model attempts; zero delegations |
| Archive blocked | `partial`; `current` accepted; `earlier` blocked; no change date asserted |
| Both refused | `blocked` |
| Duplicate receipt for `current` | No second acceptance or debit |
| One character changed, same range | Rejected |

`report.shape-only.json` is not an executed result. Its all-zero journal digest is a sentinel, and `replayable` is false. `make check` rejects a sentinel report that claims to be replayable. A real M0 run must produce an actual journal and pass offline replay.

## invalid

These are negative shape cases. `expected.json` names the JSON Schema keyword each file must fail on.
