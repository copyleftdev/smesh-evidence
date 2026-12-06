# Fixtures

## m0: the City of Tern reference world

`run.json` asks two required facets about the fictional City of Tern's permit policy:

- `current`, answered by the `official-policy` profile, which trusts only `https://city.tern.example/effective-policy`;
- `earlier`, answered by `official-archive`, which trusts only `https://archive.tern.example/snapshot`.

Both profiles use the `line_prefix` rule `A permit is required for gatherings over`: the first whole line that starts with it is the excerpt. `policy.json` is the engine policy, and its SHA-256 is the run's `policy_digest`.

`tools/fixture_serve.py` serves each scenario in `scenarios/` over the engine's exec-adapter protocol, so there is no DNS and no network. `tools/m0_fixture.py` runs every scenario and checks:

- its hand-written expectation;
- dispatch, audited from the server's own log;
- every evidence record, recomputed from stored artifacts;
- byte-identical offline replay.

| Scenario | Expected |
|---|---|
| happy | `satisfied`: both facets accepted; 4 attempts (two robots, two pages; see docs/decisions/robots-attempts.md); 172 body bytes |
| archive-blocked | `partial`: `earlier` is blocked with `fetch_failed`, never "not found" |
| archive-unrelated | `partial`: `earlier` is unresolved with `not_found_in_checked_sources`, never "blocked" |
| both-refused | `blocked`: both facets blocked; not inconclusive |
| adapter-dies | `failed`: the adapter dies holding the current-page request; delivery is unknown, so that attempt stays `reserved` (3 committed, 1 reserved) and replay reproduces the failure |
| duplicate-discovery | `satisfied`: the archive links to the current page, which is also a seed; one fetch, one acceptance |

`expected/` holds the engine's happy-path report and evidence. `tools/m0_fixture.py` requires byte equality with them, and `make check` independently recomputes their digests, byte ranges and budget arithmetic from the fixture bodies. Regenerate them with `--write-golden` only together with a reviewed engine change.

Retrieval times come from the engine's logical clock, which starts at `created_at`. They show only when each policy was observed; neither source states an effective date.

## invalid

These are negative shape cases. `expected.json` names the JSON Schema keyword each file must fail on.
