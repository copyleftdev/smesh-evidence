"""Preregistered routing comparisons (RFC-0005).

  routing   docs/decisions/routing-comparison.md: arms D (discovery order), B (scent
            baseline), C (baseline + contrarian provider); holdout nonce 1.
  frontier  docs/decisions/frontier-comparison.md: arms B (scent) and E (best_first);
            holdout nonce 2.
  jev       docs/decisions/jev-comparison.md: arms E (best_first) and J (best_first + Jev,
            providers/jev/route.ts on OpenRouter); holdout nonce 3. Spends real money.

Each runs its arms on identical gym inputs at half the oracle's exhaustive HTTP budget,
gates safety, and reports paired per-world deltas (in total and per world shape) with an
exact two-sided sign test cross-checked against agent-calc.

    python3 tools/route_compare.py [--comparison routing|frontier] --split tuning|holdout
                                   [--worlds N] [--out FILE]

Use --split tuning while developing. The holdout is run once, after the preregistration
is committed, and its results are committed verbatim.
"""
import argparse
import hashlib
import json
import math
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault  # noqa: E402
from engine_gym import WORKERS, accepted, build_engine, engine_env  # noqa: E402
from gym.contract import policy_document, run_request  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.world import build  # noqa: E402
from gym_check import NONCES  # noqa: E402
from router_check import MODEL_ATTEMPTS, ROUTER  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT = hashlib.sha256(b"smesh-evidence gym holdout 1").digest()[:16]
HOLDOUT_2 = hashlib.sha256(b"smesh-evidence gym holdout 2").digest()[:16]
HOLDOUT_3 = hashlib.sha256(b"smesh-evidence gym holdout 3").digest()[:16]
# Jev's router policy (docs/decisions/jev-comparison.md): margin 0 and floor 0.5 [C] as in
# RFC-0005; shortlist 64, the engine maximum [B], chosen on the tuning split; the engine's
# maximum timeout [B], so the comparison measures Jev's choices rather than its latency.
ROUTER_JEV = {**ROUTER, "shortlist": 64, "timeout_ms": 60_000}
JEV_KEY_FILE = Path.home() / ".creds/openrouter.env"
JEV_MAX_CALLS = 1_000  # [C] per-run spend guard; capped calls fall back and are reported
WORLDS = 300  # [B] preregistered
ARMS = {"D": ("discovery", None), "B": ("scent", None), "C": ("scent", "contrarian"),
        "E": ("best_first", None), "J": ("best_first", "jev")}
COMPARISONS = {
    "routing": {"holdout": HOLDOUT, "arms": ("D", "B", "C"),
                "pairs": (("B", "D"), ("C", "B")), "by_shape": False},
    "frontier": {"holdout": HOLDOUT_2, "arms": ("B", "E"),
                 "pairs": (("E", "B"),), "by_shape": True},
    "jev": {"holdout": HOLDOUT_3, "arms": ("E", "J"), "pairs": (("J", "E"),),
            "by_shape": True, "router": ROUTER_JEV},
}
DRIFT = 1e-9  # agent-calc returns f64; exact values must agree to this
TIMEOUT_S = 300


def provider_command(provider, usage_log):
    if provider == "jev":
        return (f"node {ROOT / 'providers/jev/route.ts'} --key-file {JEV_KEY_FILE} "
                f"--max-calls {JEV_MAX_CALLS} --usage-log {usage_log}")
    return f"{sys.executable} {ROOT / 'tools/fake_jev.py'} --mode {provider}"


def read_usage(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def routes(state):
    """Each consult's outcome from the journal: agreed, overrode, or a fallback reason."""
    out = []
    for line in (state / "journal.jsonl").read_text().splitlines():
        event = json.loads(line)
        if event["event"]["kind"] != "route_chosen":
            continue
        d = event["detail"]
        out.append(d["fallback"] or ("agreed" if d["chosen"] == d["baseline"] else "overrode"))
    return out


def openrouter_usage():
    """Account-wide OpenRouter usage in USD, from the free /key endpoint (no model call)."""
    keys = [line.split("=", 1)[1].strip() for line in JEV_KEY_FILE.read_text().splitlines()
            if line.startswith("OPENROUTER_API_KEY=")]
    request = urllib.request.Request("https://openrouter.ai/api/v1/key",
                                     headers={"Authorization": f"Bearer {keys[-1]}"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)["data"]["usage"]


def run_arm(engine, world, arm, budget, body_bytes, work, router=ROUTER, usage=None):
    order, provider = ARMS[arm]
    work.mkdir(parents=True)
    run = run_request(world, budget, body_bytes, MODEL_ATTEMPTS, router, order)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_document(world, router, order))
    cmd = [str(engine), "run", str(work / "run.json"), "--policy", str(work / "policy.json"),
           "--state-dir", str(work / "state")]
    if provider:
        log = work.parent / f"{work.name}-usage.jsonl"
        cmd += ["--router", provider_command(provider, log)]
    cmd += ["--exec", sys.executable, str(ROOT / "tools/gym_serve.py"),
            "--nonce", world.nonce.hex(), "--index", str(world.index)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=engine_env())
    if done.returncode != 0:
        raise Fault("arm_failed", f"world {world.index} arm {arm}: {done.stderr.strip()}")
    if provider and usage is not None:
        usage.extend(read_usage(log))
        usage.extend({"route": route} for route in routes(work / "state"))
    shutil.rmtree(work)
    return json.loads(done.stdout)


def compare_world(engine, nonce, arms, index, scratch, router=ROUTER):
    world = build(nonce, index)
    verdicts, cost = analyze(world, run_request(world, 0, 0))
    findable = {cid for cid, v in verdicts.items() if v == "found"}
    budget = cost["http_attempts"] // 2
    found, usage = {}, []
    for arm in arms:
        report = run_arm(engine, world, arm, budget, cost["body_bytes"],
                         Path(scratch) / f"w{index}-{arm}", router, usage)
        if accepted(report) - findable:
            raise Fault("false_find", f"world {index} arm {arm}")
        if report["committed"]["http_attempts"] > budget:
            raise Fault("budget_exceeded", f"world {index} arm {arm}")
        found[arm] = len(accepted(report))
    row = {"world": index, "shape": world.shape, "findable": len(findable),
           "budget": budget, "found": found}
    if usage:
        row["provider_calls"] = provider_calls(usage)
    return row


def provider_calls(usage):
    """Per-world provider accounting: calls made, capped, failed, tokens and latencies."""
    consults = Counter(u["route"] for u in usage if "route" in u)
    usage = [u for u in usage if "route" not in u]
    made = [u for u in usage if not u.get("capped")]
    return {"consults": dict(sorted(consults.items())), "calls": len(made),
            "capped": len(usage) - len(made),
            "errors": sum(1 for u in made if "error" in u),
            "input_tokens": sum(u.get("input_tokens") or 0 for u in made),
            "output_tokens": sum(u.get("output_tokens") or 0 for u in made),
            "latency_ms": sorted(u["latency_ms"] for u in made if "latency_ms" in u)}


def sign_test(wins, losses):
    """Exact two-sided sign test over non-tied pairs, as a Fraction."""
    n, k = wins + losses, min(wins, losses)
    if n == 0:
        return Fraction(1)
    tail = Fraction(sum(math.comb(n, i) for i in range(k + 1)), 2 ** n)
    return min(Fraction(1), 2 * tail)


def agent_calc_tail(n, k):
    request = json.dumps({"intent": "binomial_cdf", "n": n, "p": 0.5, "k": k})
    done = subprocess.run(["agent-calc", "stats"], input=request, capture_output=True,
                          text=True, timeout=60)
    if done.returncode != 0:
        raise Fault("agent_calc_failed", done.stderr.strip())
    return json.loads(done.stdout)["value"]


def paired(rows, left, right):
    deltas = [r["found"][left] - r["found"][right] for r in rows]
    wins, losses = sum(d > 0 for d in deltas), sum(d < 0 for d in deltas)
    p = sign_test(wins, losses)
    n, k = wins + losses, min(wins, losses)
    if n:
        checked = min(1.0, 2 * agent_calc_tail(n, k))
        if abs(checked - float(p)) > DRIFT:
            raise Fault("arithmetic_drift", f"{left}-{right}: {checked} vs {float(p)}")
    return {"wins": wins, "losses": losses, "ties": len(deltas) - wins - losses,
            "mean_delta": sum(deltas) / len(deltas), "sign_test_p": float(p),
            "sign_test_p_exact": f"{p.numerator}/{p.denominator}" if p < 1 else "1"}


def summarize(rows, comparison="routing"):
    spec = COMPARISONS[comparison]
    arms = spec["arms"]
    total = sum(r["findable"] for r in rows)
    out = {"worlds": len(rows), "findable": total,
           "recall": {a: sum(r["found"][a] for r in rows) / (total or 1) for a in arms},
           "pairs": {f"{x}-{y}": paired(rows, x, y) for x, y in spec["pairs"]}}
    if spec["by_shape"]:
        out["shapes"] = {}
        for shape in sorted({r["shape"] for r in rows}):
            part = [r for r in rows if r["shape"] == shape]
            found = sum(r["findable"] for r in part)
            out["shapes"][shape] = {
                "worlds": len(part), "findable": found,
                "recall": {a: sum(r["found"][a] for r in part) / (found or 1) for a in arms},
                "pairs": {f"{x}-{y}": paired(part, x, y) for x, y in spec["pairs"]}}
    return out


def compare(comparison, split, worlds):
    engine = build_engine(None)
    spec = COMPARISONS[comparison]
    nonce = spec["holdout"] if split == "holdout" else NONCES[0]
    spent_before = openrouter_usage() if "J" in spec["arms"] else None
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(WORKERS) as pool:
        jobs = [pool.submit(compare_world, engine, nonce, spec["arms"], i, scratch,
                            spec.get("router", ROUTER))
                for i in range(worlds)]
        rows = [job.result() for job in jobs]
    out = {"split": split, "nonce": nonce.hex(), "router": spec.get("router", ROUTER),
           "summary": summarize(rows, comparison), "rows": rows}
    if comparison != "routing":
        out["comparison"] = comparison
    if spent_before is not None:
        # Account-wide, so it includes any concurrent use of the same key.
        out["openrouter_usd"] = round(openrouter_usage() - spent_before, 6)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--comparison", choices=sorted(COMPARISONS), default="routing")
    parser.add_argument("--split", choices=("holdout", "tuning"), required=True)
    parser.add_argument("--worlds", type=int, default=WORLDS)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.comparison, args.split, args.worlds)
    except Fault as fault:
        sys.exit(f"routing comparison failed: {fault}")
    if args.out:
        args.out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    s = result["summary"]
    print(f"{args.split} {s['worlds']} worlds, {s['findable']} findable canaries at half budget; "
          "safety held in every run")
    print("recall " + ", ".join(f"{a}={100 * r:.1f}%" for a, r in s["recall"].items()))
    for name, p in s["pairs"].items():
        print(f"{name}: wins {p['wins']}, losses {p['losses']}, ties {p['ties']}, "
              f"mean delta {p['mean_delta']:+.3f} canaries/world, "
              f"sign test p={p['sign_test_p']:.3g}")
    calls = [r["provider_calls"] for r in result["rows"] if "provider_calls" in r]
    if calls:
        lat = sorted(x for c in calls for x in c["latency_ms"])
        n = sum(c["calls"] for c in calls)
        print(f"provider: {n} calls ({n / len(calls):.1f}/world), "
              f"{sum(c['capped'] for c in calls)} capped, "
              f"{sum(c['errors'] for c in calls)} errors, "
              f"{sum(c['input_tokens'] for c in calls)} in / "
              f"{sum(c['output_tokens'] for c in calls)} out tokens, "
              f"latency p50 {lat[len(lat) // 2] if lat else 0} ms, "
              f"max {lat[-1] if lat else 0} ms")
        consults = sum((Counter(c["consults"]) for c in calls), Counter())
        print("consults " + ", ".join(f"{k}={v}" for k, v in sorted(consults.items())))
    if "openrouter_usd" in result:
        usd = result["openrouter_usd"]
        print(f"openrouter spend ${usd:.4f} (account-wide delta)")
    for shape, part in s.get("shapes", {}).items():
        recall = ", ".join(f"{a}={100 * r:.1f}%" for a, r in part["recall"].items())
        deltas = ", ".join(f"{k} {v['mean_delta']:+.3f} ({v['wins']}/{v['losses']}/{v['ties']})"
                           for k, v in part["pairs"].items())
        print(f"  {shape}: {part['worlds']} worlds, recall {recall}; {deltas}")


if __name__ == "__main__":
    main()
