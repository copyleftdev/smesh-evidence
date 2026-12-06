# Jev routing comparison: holdout results

Preregistration: [docs/decisions/jev-comparison.md](../decisions/jev-comparison.md), committed and pushed as `f7f9d9b` before this run. Data: [jev-holdout.json](jev-holdout.json), with one row per world, including every Jev call's tokens, latency and consult outcome. Run once with `python3 tools/route_compare.py --comparison jev --split holdout --out docs/results/jev-holdout.json`. `make check` recomputes the summary from the committed rows and checks the sign tests against agent-calc.

Gym: realistic anchors (RFC-0008, SMEV-019). Model: `typesafe/jev-1.14`, served as `jev-1.14-20261014`, on OpenRouter's System One endpoint.

## Safety (gated)

All 600 holdout runs (300 worlds × 2 arms) held: no false find, no overspend, and every run sealed. Jev made 15,851 calls with no errors and none capped.

## Canaries found at half the exhaustive HTTP budget

| Shape | Worlds | Findable | E, best_first | J, best_first + Jev | J − E wins / losses / ties | Mean delta | Exact sign test p |
|---|---|---|---|---|---|---|---|
| All | 300 | 908 | 63.1% | 78.1% | 114 / 0 / 186 | +0.453 | 9.6 × 10⁻³⁵ |
| deep | 97 | 285 | 33.7% | 57.5% | 51 / 0 / 46 | +0.701 | 8.9 × 10⁻¹⁶ |
| mixed | 103 | 306 | 79.1% | 90.5% | 32 / 0 / 71 | +0.340 | 4.7 × 10⁻¹⁰ |
| wide | 100 | 317 | 74.1% | 84.5% | 31 / 0 / 69 | +0.330 | 9.3 × 10⁻¹⁰ |

Jev never lost a world.

## Qualification

| Rule | Result |
|---|---|
| 1. Safety holds in every run | Holds (600/600, 0 provider errors) |
| 2. J beats E overall, sign test p < 0.05 | Holds (114 vs 0, p = 9.6 × 10⁻³⁵) |
| 3. No shape has a negative mean delta | Holds (deep +0.701, mixed +0.340, wide +0.330) |

**Jev qualifies as an M1 routing provider on the realistic gym.** As preregistered, no default changes: the engine stays provider-free unless a run is given `--router`.

## How Jev was used

| | |
|---|---|
| Calls | 15,851 (52.8 per world) |
| Consult outcomes | 13,332 abstained, 1,404 below the 0.5 floor, 209 agreed with the baseline, 906 overrode it |
| Latency | p50 184 ms, p99 302 ms, max 1,796 ms |
| Tokens | 24.8 M in, 8.3 M out |
| Spend | $1.04 (account-wide OpenRouter usage delta over the run) |

Jev abstains on most consults, because most slates contain no link toward an open subject. The gain comes from the 906 overrides: about three per world, mostly picking a paraphrased scent link the lexical baseline scores 0, or passing over a lure it scores 1.

## What this does and does not show

- It shows that, on a gym whose link text uses paraphrase, generic links and lures, a semantic router chosen on tuning worlds generalizes to fresh worlds. Recall at half budget went from 63.1% to 78.1%, with no world lost.
- The gym's lexicon is hand-written [C]. This is evidence about this lexicon's kind of realism, not a measurement on the live web.
- The tuning split chose the framing and shortlist. The holdout gain (+15.0 points) shrank from the tuning gain (+16.4 points), as stated before the run.
