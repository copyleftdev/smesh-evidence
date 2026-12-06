# Jev routing provider

`route.ts` runs Jev (TypeSafe System One, via the MIT-licensed `@typesafe-ai/sdk`) as an RFC-0005 routing provider. The engine spawns it with `--router`, and it speaks contract `smesh-route-0.2` on stdin and stdout.

Each request becomes one Jev **Choice** question. The labels are the shortlisted candidate IDs, each described by its anchor text, plus `none`. The state holds the subjects sought: each unmet facet's distinctive words, which the engine sends as `focus`. Jev never sees a URL, credential or tool. A `none` answer is sent as an abstention. Errors map to the protocol's error classes. Whatever Jev answers, the engine's validator decides.

Calls go to Jev on OpenRouter's System One endpoint (`https://openrouter.ai/api/v1/systemone`, model `typesafe/jev-1.14`), with your own OpenRouter key:

```sh
npm --prefix providers/jev ci
smesh-evidence run run.json --policy policy.json --state-dir state \
  --router "node providers/jev/route.ts --key-file ~/.creds/openrouter.env --max-calls 1000" \
  --exec ...
```

`--key-file` is read for its `OPENROUTER_API_KEY` lines, and the last one set wins. The key is never written anywhere. `--max-calls` is a hard spend guard: past it, every request gets the `quota` error and the engine falls back to its baseline. `--usage-log FILE` appends tokens, latency and confidence for each call.

`make check` never calls Jev and needs no key. `tools/route_compare.py --comparison jev` does both, so it spends real money.
