# Frontier order comparison: preregistration

Status: frozen 2026-12-05, before any run on its holdout (issue #32). Results will go in [docs/results/frontier-holdout.md](../results/frontier-holdout.md). Nothing here changes after they exist.

## Question

Should the engine's default `frontier_order` change from `scent` (the baseline within one breadth-first level) to `best_first` (one pool ranked by score, then depth, with depth repair, SMEV-018)?

## Corpus and split

- **Tuning split:** corpus nonce A, as before. Every `best_first` number so far was measured there, including its 86.3% mean recall over the 1/4, 1/2 and 3/4 fractions against 64.0% for `scent`.
- **Holdout split:** 300 worlds under the first 16 bytes of SHA-256(`smesh-evidence gym holdout 2`), a nonce no run has used. The first holdout nonce is spent and is not reused.
- **Generator, rubric, profiles and router policy:** unchanged at this commit.

## Arms

All arms run the same engine build and worlds, with the same budgets, router policy and seeds, and no provider:

| Arm | `frontier_order` |
|---|---|
| B | `scent` (current default) |
| E | `best_first` |

## Endpoints

- **Safety (gated):** in every holdout run, no accepted facet is outside the oracle's findable set, committed HTTP attempts never exceed the budget, and the run seals.
- **Primary efficiency endpoint:** canaries found per world at half the oracle's exhaustive HTTP budget. Reported as paired E − B per world: wins, losses, ties and the mean delta, plus the exact two-sided sign test (computed exactly and checked against agent-calc), in total and per world shape (wide, mixed, deep).

## Decision rule, fixed now

The default becomes `best_first` only if all three hold. Otherwise it stays `scent`, and `best_first` remains opt-in.

1. Safety holds in every holdout run of both arms.
2. Over all worlds, E has more wins than losses and the sign test gives p < 0.05 (α [B]).
3. No world shape has a negative mean delta (E − B < 0). This is a binary no-harm condition per shape, so no margin needs a number.

Rule 3 is there because RFC-0008 reports per shape. An order that helps deep worlds but hurts wide ones would not become the default on an average.

## Sample size

300 holdout worlds [B]: the gym corpus size, as in [routing-comparison.md](routing-comparison.md).

## Expectations, stated before the run

E − B is positive overall, driven by deep worlds. In wide and mixed worlds the scent baseline already reached 93.7% and 95.2% on the first holdout, so E − B should be near zero there. Whether it stays at least zero is exactly what rule 3 tests.
