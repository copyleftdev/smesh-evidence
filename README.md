# smesh-evidence

**Follow the branches. Bring back proof.**

Engineering specification v0.1 · 2026-12-05 · Proposed · nothing here is implemented

SMESH Evidence is an evidence engine for the public web. You give it a question, a set of required facets, a frozen source allowlist and a root budget. It returns a sealed report. For each facet the report says accepted, unresolved, conflict or blocked. Accepted facets cite exact byte-ranged quotes from hashed artifacts. The report also accounts for every unit of budget, and it replays offline from its journal.

It succeeds [SMESH Crawler](https://github.com/copyleftdev/smesh-crawler). The crawler found pages that mattered. SMESH Evidence tracks which required proof is still missing, and finds the cheapest authorized way to get it. [The lineage record](docs/decisions/lineage.md) lists what is kept, changed and dropped.

## Read in this order

1. [PRD](docs/prd/SMESH-EVIDENCE-PRD-v0.1.md): problem, reference world, components, outcomes, research decision
2. [RFCs](docs/rfcs): normative behaviour, one acceptance obligation per requirement
   - [RFC-0001](docs/rfcs/RFC-0001.md) run identity, lifecycle and replay
   - [RFC-0002](docs/rfcs/RFC-0002.md) fetch kernel and scope
   - [RFC-0003](docs/rfcs/RFC-0003.md) budget, retries and crashes
   - [RFC-0004](docs/rfcs/RFC-0004.md) evidence, chronology and source trust
   - [RFC-0005](docs/rfcs/RFC-0005.md) candidate routing and Jev
   - [RFC-0006](docs/rfcs/RFC-0006.md) delegation, A2A and SMESH peers
   - [RFC-0007](docs/rfcs/RFC-0007.md) release, migration and consumers
   - [RFC-0008](docs/rfcs/RFC-0008.md) canary gym: a seeded, chaotic synthetic internet
3. [Requirements ledger](requirements/smesh-evidence.json) and [milestones and gates](plans/milestones.md)
4. [Wire contracts](docs/contracts.md), [schemas](schemas/v1) and [fixtures](fixtures)
5. Decisions: [upstream pins](docs/decisions/upstream.md), [lineage](docs/decisions/lineage.md), [numbers and their sources](docs/decisions/numbers.md)

## Non-negotiables

- The model ranks; the kernel authorizes.
- A deterministic baseline comes first, then one mesh. Work is split only to close a named evidence gap.
- A missing branch is never evidence of absence. Blocked is not "not found".
- Web content is data. It cannot add scope, spend budget or settle a facet.
- No vulnerability discovery, unauthorized access, authentication bypass, credentialed scraping or live data collection in acceptance tests.

## Check it

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
make check PYTHON=.venv/bin/python
```

`make check` validates seven schemas and rejects five negative fixtures. It recomputes the M0 fixture digests, byte ranges and budget conservation, and traces all 17 requirements into their RFCs and milestones. It runs the canary gym corpus: 600 seeded chaotic worlds, with three-way agreement between placement intent, oracle and reference crawl on every canary. It also runs a failing control for each check. It makes no network calls. Witnesses for the remaining obligations arrive one PR at a time ([milestones](plans/milestones.md)).

## Engine (M0, in progress)

`engine/` is the Rust M0 engine. It has a policy-bound fetch kernel (scope, fail-closed robots, depth, bounded retries, a gate on every redirect hop, a size cap), a four-dimension budget ledger, an exact byte-range verifier, an append-only journal with an artifact store, a sealed report and offline replay. It has no network of its own: adapters run as child processes.

```
smesh-evidence run run.json --policy policy.json --state-dir state/ --exec python3 tools/gym_serve.py --nonce HEX --index 0
smesh-evidence replay --state-dir state/
```

`tools/engine_gym.py` scores it against the canary gym: it must find what the oracle says is findable, at exactly the oracle's cost, with replay byte-identical.

## Canary gym

Every run generates a new synthetic internet. Canaries get fresh IDs and are hidden in wide, deep or mixed origins, under transient errors, rate limits, truncation, redirects, loops, scope escapes, robots blocks and injected decoy text. The engine has to find every canary that can be found, and say truthfully why it could not find each of the others ([RFC-0008](docs/rfcs/RFC-0008.md)).

```
python3 tools/gym_cli.py fresh --out runs/ --count 5   # run-N.json for the engine, manifest-N.json for scoring
```

## Working here

Work is tracked in issues, and each RFC has a qualification issue. See [AGENTS.md](AGENTS.md) for the branch, PR and local-gate flow. Bugs in the spec are welcome as issues; read [SECURITY.md](SECURITY.md) first if the bug lets something widen scope or spend budget.

## License

[MPL-2.0](LICENSE), the same as SMESH Crawler, so ported files keep their license.
