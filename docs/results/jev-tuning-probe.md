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
