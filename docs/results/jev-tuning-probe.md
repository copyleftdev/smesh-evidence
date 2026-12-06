# Jev routing provider: tuning probe

This is an exploratory run on 10 worlds of the **tuning split** (corpus nonce A), not a holdout and not a claim. No holdout has been run with Jev, and holdout nonce 3 is unused.

## Setup

- **Arms:** E (`best_first`, no provider) and J (`best_first` plus Jev through [providers/jev/route.ts](../../providers/jev/route.ts)), at half the exhaustive HTTP budget.
- **Model:** `typesafe/jev-1.14` (served as `jev-1.14-20261014`) on OpenRouter's System One endpoint.
- **Router policy:** shortlist 8, margin 0 and confidence floor 0.5 [C], with timeout 60 s [B].
- **Command:** `python3 tools/route_compare.py --comparison jev --split tuning --worlds 10`

## What happened

| | |
|---|---|
| Jev calls | 557 (55.7 per world), 0 errors, 0 capped |
| Latency | p50 181 ms, max 301 ms (none near the timeout) |
| Tokens | 375,811 in / 58,089 out |
| Consult outcomes | 394 abstained (`none`), 142 below the confidence floor, 10 agreed with the baseline, 11 overrode it |
| Recall at half budget | E 88.9%, J 88.9%, all 10 worlds tied |

## Why Jev changed nothing

With margin 0, Jev is asked only when the baseline's top candidates tie exactly. In this gym, every anchor is a single topic word or empty. A tie therefore means several links named, say, `permit`, `quarry` and `meadow`, while every one of those topics is still an open question, and Jev is not shown the URL. Nothing in the slate separates the candidates, so `none` is the correct answer, and Jev gave it in 71% of consults. Most of the rest were low-confidence.

This is a limit of the gym, not evidence about Jev. Its anchors carry exactly the signal the lexical baseline already reads, and nothing a semantic router could add. A preregistered holdout on this gym would measure close to zero by construction.

## What would test Jev

Jev's value needs worlds where anchor meaning matters but word overlap doesn't. Examples: paraphrased or synonym anchors ("orchard" vs "fruit-tree registry"), misleading anchors, or decoy anchors that share the topic word but point away. That is a gym change (RFC-0008) and needs its own decision before any Jev holdout.

## Round 2: realistic anchors (2026-12-05)

The gym now writes realistic anchors (SMEV-019). Everything below is still on the tuning split.

**First, the same framing.** On 20 worlds, at margin 0 or 1 and shortlist 8, 32 or 64, Jev still abstained on about 80% of consults and changed nothing. Two causes:

- **Shortlist 8 hid the scent.** The baseline scores every paraphrased or generic link 0, so a shortlist of 8 was filled by depth and ID order, usually with site furniture and lures. Abstaining was correct.
- **The framing buried the subject.** Shown 119 captured slates that did contain an on-topic paraphrase, Jev picked it in only 12.

**Framing, tested offline on those 148 captured slates:**

| State Jev sees | Picked the on-topic paraphrase (of 119) | Confident picks on slates without one (of 29) |
|---|---|---|
| The questions verbatim, "registration lines" framing (round 1) | 12 (3 at confidence ≥ 0.5) | 0 |
| The questions verbatim, "judge by meaning" framing | 7 (2) | 0 |
| Each question's distinctive words, "judge by meaning" framing | 99 (71) | 0 |

The question boilerplate drowns the subject. The engine now sends each unmet facet's distinctive words as `focus` (contract `smesh-route-0.2`): the same features its baseline scores with, so the provider stays gym-agnostic.

**End to end, 20 worlds, recall at half budget (E = best_first without a provider: 60.0%):**

| Margin | Shortlist | J | Wins / losses / ties | Consults: agreed / overrode / abstained / below floor |
|---|---|---|---|---|
| 0 | 8 | 65.5% | 3 / 0 / 17 | 13 / 69 / 778 / 68 |
| 0 | 64 | **76.4%** | 9 / 0 / 11 | 8 / 58 / 772 / 79 |
| 1 | 8 | 67.3% | 4 / 0 / 16 | 160 / 71 / 809 / 110 |
| 1 | 64 | 74.5% | 8 / 0 / 12 | 120 / 66 / 817 / 140 |

Margin 0 with shortlist 64 is frozen for the holdout in [docs/decisions/jev-comparison.md](../decisions/jev-comparison.md). Jev made about 46 calls per world, with no errors and p50 latency near 180 ms. All Jev calls this session, about 9,500, cost $0.42 in total.

