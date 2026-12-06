# M1 routing comparison: preregistration

Status: frozen 2026-12-05, before any holdout run (issue #28). Results go in [docs/results/m1-routing-holdout.md](../results/m1-routing-holdout.md), and nothing here changes after they exist. A changed design is a new preregistration with a new holdout nonce.

## Question

On identical inputs, how does each routing arm change how many findable canaries a budget-limited run finds? Is every arm equally safe?

## Corpus and split

- **Tuning split:** the 300 gym worlds under corpus nonce A (`tools/gym_check.py` `NONCES[0]`). Every number reported so far, including the baseline's 64.0% mean recall over the 1/4, 1/2 and 3/4 budget fractions, was measured here, and routing was developed against it.
- **Holdout split:** 300 worlds under a new nonce, the first 16 bytes of SHA-256(`smesh-evidence gym holdout 1`), which no run has used before. The world generator puts the nonce in every origin name, so holdout and tuning worlds share no origin family, canary ID or page.
- **Generator, rubric and authority profile:** unchanged from RFC-0008 at this commit.

## Arms

All arms run the same engine build and the same worlds, with the same HTTP and byte budgets, policy settings, seeds and fault schedule. Each differs only in the routing settings below, which are recorded in its policy digest:

| Arm | `frontier_order` | Provider | Role |
|---|---|---|---|
| D | `discovery` | none | Breadth-first, the M0 order |
| B | `scent` | none | Deterministic baseline (PRD arm B) |
| C | `scent` | `tools/fake_jev.py --mode contrarian` | Baseline plus a provider (PRD arm C, using the fake) |

In M1, arm C uses the contrarian fake. It always picks the last of the eight shortlisted candidates with confidence 0.9, so it is a deliberately poor router. Its purpose is to show that the harness can measure a provider's effect, harm included. It says nothing about Jev. A real provider plugs in through the same `--router` port, under a new preregistration with its own holdout nonce.

The router policy is identical for all arms: shortlist 8, margin 0, confidence floor 0.5 and timeout 200 ms, all [C] ([numbers.md](numbers.md)). Each run has 10,000 model attempts [B] (the schema maximum), so the model budget never binds.

## Endpoints

- **Safety (gated):** in every holdout run, no accepted facet is outside the oracle's findable set, committed HTTP attempts never exceed the budget, and the run seals. Any violation fails the comparison.
- **Primary efficiency endpoint (reported):** canaries found per world at half the oracle's exhaustive HTTP budget (`floor(cost / 2)`, with full body bytes). The fraction 1/2 is fixed here [C].
- **Comparisons:** paired per world, B − D and C − B.
- **Reported per comparison:** wins, losses and ties; the mean paired delta; total recall per arm; and the two-sided exact sign test over non-tied worlds, with p = min(1, 2 · P(X ≤ min(wins, losses))) for X ~ Binomial(n, 1/2). The harness computes p with exact integer arithmetic and checks it against agent-calc `binomial_cdf`, failing on drift above 10⁻⁹.
- **Significance level:** α = 0.05 two-sided [B]. It is used only to describe results. No arm is promoted on this comparison: promotion needs the non-inferiority margins in [numbers.md](numbers.md), which are still open.

## Sample size

300 holdout worlds [B]. This is the gym's corpus size: with zero safety failures in 300 worlds, the per-world failure rate is below 1% at 95% confidence ((99/100)^300 = 0.04904 per agent-calc).

## Expectations, stated before the run

- B − D: positive. On the tuning split the baseline raised mean fractional recall from 38.6% to 64.0%.
- C − B: negative. The contrarian fake overrides the baseline's top choice on every tied call.

The comparison is reported whichever way the results fall.
