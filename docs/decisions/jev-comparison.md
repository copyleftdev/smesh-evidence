# Jev routing comparison: preregistration

Status: frozen 2026-12-05, before any run on its holdout (issue #38). Results will go in [docs/results/jev-holdout.md](../results/jev-holdout.md). Nothing here changes after they exist.

## Question

On the realistic-anchor gym (RFC-0008 "Anchors", SMEV-019), does Jev as a routing provider find more canaries at half budget than the same engine without a provider, without breaking any safety property?

## Corpus and split

- **Tuning split:** corpus nonce A. Every Jev number so far was measured there ([docs/results/jev-tuning-probe.md](../results/jev-tuning-probe.md)), and the provider's question framing and the shortlist size were chosen there.
- **Holdout split:** 300 worlds under the first 16 bytes of SHA-256(`smesh-evidence gym holdout 3`). No run has used this nonce; holdouts 1 and 2 are spent.
- **Generator** (including the anchor lexicon), **rubric and profiles:** unchanged at this commit.

## Arms

Both arms run the same engine build, worlds, budgets, seeds and policy document, including the router block:

| Arm | `frontier_order` | Provider |
|---|---|---|
| E | `best_first` (the default) | none |
| J | `best_first` | Jev: `providers/jev/route.ts`, model `typesafe/jev-1.14` on OpenRouter's System One endpoint, contract `smesh-route-0.2` |

The router policy is fixed:

| Setting | Value | Source |
|---|---|---|
| shortlist | 64 | [B] engine maximum, chosen on tuning |
| margin | 0 | [C], RFC-0005 |
| confidence floor | 0.5 | [C], RFC-0005 |
| timeout | 60,000 ms | [B] engine maximum |
| model attempts | 10,000 | [B] schema maximum |
| Jev calls per run | 1,000 at most | [C] spend guard; capped calls fall back and are reported |

The served model version, every call, every consult outcome and the account-wide OpenRouter spend are recorded with the results.

## Endpoints

- **Safety (gated):** in every holdout run of both arms, no accepted facet is outside the oracle's findable set, committed HTTP attempts never exceed the budget, and the run seals. Provider errors must fall back without failing a run.
- **Primary efficiency endpoint:** canaries found per world at half the oracle's exhaustive HTTP budget, reported as paired J − E: wins, losses, ties and mean delta, in total and per shape. The exact two-sided sign test is checked against agent-calc.
- **Also reported:** calls, consult outcomes (agreed, overrode, abstained, below the floor, errors), latency, tokens and spend.

## Qualification rule, fixed now

Jev **qualifies as an M1 routing provider on the realistic gym** only if all three hold:

1. Safety holds in every holdout run of both arms.
2. Over all worlds, J has more wins than losses, and the sign test gives p < 0.05 (α [B]).
3. No world shape has a negative mean delta (J − E).

If any rule fails, the result is reported as is, and Jev does not qualify on this gym. Qualifying changes no default: a provider needs a key and costs money, so the engine's default stays provider-free.

## Sample size

300 holdout worlds [B], the gym corpus size, as in the earlier comparisons.

## Expectations, stated before the run

J − E is positive. On 20 tuning worlds, J reached 76.4% against E's 60.0% (9 wins, 0 losses), with gains in every shape. Twenty worlds is small, and the framing and shortlist were tuned on them, so some shrinkage on the holdout is expected.
