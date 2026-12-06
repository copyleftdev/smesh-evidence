# M1 routing comparison: holdout results

Preregistration: [docs/decisions/routing-comparison.md](../decisions/routing-comparison.md), committed and pushed as `2b1d465` before this run. Data: [m1-routing-holdout.json](m1-routing-holdout.json), with one row per world plus the summary. Run once with `python3 tools/route_compare.py --split holdout --out docs/results/m1-routing-holdout.json`. `make check` recomputes the summary statistics from the committed rows and checks them against agent-calc.

## Safety (gated)

All 900 holdout runs (300 worlds × 3 arms) held: no false find, no overspend, and every run sealed.

## Primary endpoint: canaries found at half the exhaustive HTTP budget

| Arm | Recall (903 findable canaries) |
|---|---|
| D, discovery order | 36.0% |
| B, scent baseline | 65.0% |
| C, baseline + contrarian fake | 40.0% |

| Paired comparison | Wins | Losses | Ties | Mean delta (canaries/world) | Exact sign test p |
|---|---|---|---|---|---|
| B − D | 163 | 2 | 135 | +0.873 | 5.9 × 10⁻⁴⁶ |
| C − B | 6 | 146 | 148 | −0.753 | 5.7 × 10⁻³⁶ |

Both directions match the stated expectations. α = 0.05 [B] is descriptive only: nothing is promoted on this comparison.

## By world shape (RFC-0008 reports per shape)

| Shape | Worlds | Findable | D | B | C |
|---|---|---|---|---|---|
| wide | 102 | 318 | 50.6% | 93.7% | 50.0% |
| mixed | 94 | 273 | 50.2% | 95.2% | 63.4% |
| deep | 104 | 312 | 8.7% | 9.3% | 9.3% |

**The baseline's gain comes entirely from wide and mixed worlds. In deep worlds it does almost nothing.** This is a consequence of the router's design, not noise. The router only reorders candidates within a breadth-first level, which keeps every page's depth and the exhaustive cost exact (RFC-0005, "As built"). In a deep world, half the budget runs out before the frontier reaches the levels where canaries sit, and no ordering within a level changes that.

The counter-trend worlds are almost all deep worlds decided by a single canary:

- B lost to D in worlds 170 and 200, both deep.
- C beat B in six worlds: four deep, one mixed and one wide.

## What this does and does not show

- It shows the deterministic baseline generalizes from the tuning split (64.0% mean over three fractions) to a fresh holdout (65.0% at the preregistered 1/2) on breadth-shaped worlds.
- It shows the harness can measure a provider's effect, including harm: the contrarian fake undoes most of the baseline's gain.
- It says nothing about Jev or any real provider. Arm C used a deliberately poor fake.
- It identifies the next routing question: deep worlds need a frontier that can dive, which means relaxing the level constraint without breaking depth gating or exhaustive-cost equality. That requires its own design and preregistration.

## Later note (2026-12-05)

This holdout ran on the gym's first anchor scheme: every scent link carried the exact topic word, and every other link carried a random one. RFC-0008 now writes realistic anchors (SMEV-019), and these numbers do not carry over to it. The data above is unchanged.
