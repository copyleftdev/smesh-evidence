# Frontier order comparison: holdout results

Preregistration: [docs/decisions/frontier-comparison.md](../decisions/frontier-comparison.md), committed and pushed as `9b04031` before this run. Data: [frontier-holdout.json](frontier-holdout.json). Run once with `python3 tools/route_compare.py --comparison frontier --split holdout --out docs/results/frontier-holdout.json`. `make check` recomputes the summary from the committed rows and checks that the engine's default order matches the decision rule.

## Safety (gated)

All 600 holdout runs (300 worlds × 2 arms) held: no false find, no overspend, and every run sealed.

## Canaries found at half the exhaustive HTTP budget

| Shape | Worlds | Findable | B, `scent` | E, `best_first` | E − B wins / losses / ties | Mean delta | Exact sign test p |
|---|---|---|---|---|---|---|---|
| All | 300 | 901 | 66.9% | 92.2% | 105 / 5 / 190 | +0.760 | 2.0 × 10⁻²⁵ |
| deep | 104 | 298 | 8.7% | 80.5% | 92 / 4 / 8 | +2.058 | 8.8 × 10⁻²³ |
| mixed | 95 | 291 | 95.5% | 98.6% | 8 / 1 / 86 | +0.095 | 0.039 |
| wide | 101 | 312 | 95.8% | 97.4% | 5 / 0 / 96 | +0.050 | 0.062 |

## Decision

| Rule | Result |
|---|---|
| 1. Safety holds in every run | Holds (600/600) |
| 2. E beats B overall, sign test p < 0.05 | Holds (105 vs 5, p = 2.0 × 10⁻²⁵) |
| 3. No shape has a negative mean delta | Holds (deep +2.058, mixed +0.095, wide +0.050) |

All three hold, so **the default `frontier_order` is now `best_first`**. `scent` and `discovery` stay available as ablation arms, and `make check` still runs the exhaustive gym under `scent`.

## Reading

- The gain is where the first holdout pointed. Deep worlds went from 8.7% to 80.5%, because best-first follows a scented chain down instead of spending half the budget on shallow levels.
- Breadth-shaped worlds were not harmed and gained slightly: 9 worlds of 196 lost under `scent` gained, and one lost.
- Rule 3 was at risk. On the 60-world tuning check, wide worlds showed one loss and a mean of −0.045. The holdout came out non-negative, but with 5 wins in 101 wide worlds it is a small margin, not a robust advantage.
- Each per-shape sign test is reported, not gated. Only rules 1–3 were decided in advance.

## Later note (2026-12-05)

This holdout ran on the gym's first anchor scheme: every scent link carried the exact topic word, and every other link carried a random one. RFC-0008 now writes realistic anchors (SMEV-019), and these numbers do not carry over to it. The data above is unchanged.
