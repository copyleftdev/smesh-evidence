"""Preregistered M1 routing comparison (docs/decisions/routing-comparison.md; RFC-0005).

Runs arms D (discovery order), B (scent baseline) and C (baseline + provider) on
identical gym inputs at half the oracle's exhaustive HTTP budget, gates safety, and
reports paired per-world deltas with an exact two-sided sign test cross-checked against
agent-calc.

    python3 tools/route_compare.py --split tuning|holdout [--worlds N] [--out FILE]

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
SPLITS = {"tuning": NONCES[0], "holdout": HOLDOUT}
WORLDS = 300  # [B] preregistered
ARMS = {"D": ("discovery", None), "B": ("scent", None), "C": ("scent", "contrarian")}
PAIRS = (("B", "D"), ("C", "B"))
DRIFT = 1e-9  # agent-calc returns f64; exact values must agree to this
TIMEOUT_S = 300


def run_arm(engine, world, arm, budget, body_bytes, work):
    order, provider = ARMS[arm]
    work.mkdir(parents=True)
    run = run_request(world, budget, body_bytes, MODEL_ATTEMPTS, ROUTER, order)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_document(world, ROUTER, order))
    cmd = [str(engine), "run", str(work / "run.json"), "--policy", str(work / "policy.json"),
           "--state-dir", str(work / "state")]
    if provider:
        cmd += ["--router", f"{sys.executable} {ROOT / 'tools/fake_jev.py'} --mode {provider}"]
    cmd += ["--exec", sys.executable, str(ROOT / "tools/gym_serve.py"),
            "--nonce", world.nonce.hex(), "--index", str(world.index)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=engine_env())
    if done.returncode != 0:
        raise Fault("arm_failed", f"world {world.index} arm {arm}: {done.stderr.strip()}")
    shutil.rmtree(work)
    return json.loads(done.stdout)


def compare_world(engine, nonce, index, scratch):
    world = build(nonce, index)
    verdicts, cost = analyze(world, run_request(world, 0, 0))
    findable = {cid for cid, v in verdicts.items() if v == "found"}
    budget = cost["http_attempts"] // 2
    found = {}
    for arm in ARMS:
        report = run_arm(engine, world, arm, budget, cost["body_bytes"],
                         Path(scratch) / f"w{index}-{arm}")
        if accepted(report) - findable:
            raise Fault("false_find", f"world {index} arm {arm}")
        if report["committed"]["http_attempts"] > budget:
            raise Fault("budget_exceeded", f"world {index} arm {arm}")
        found[arm] = len(accepted(report))
    return {"world": index, "shape": world.shape, "findable": len(findable),
            "budget": budget, "found": found}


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


def summarize(rows):
    total = sum(r["findable"] for r in rows)
    out = {"worlds": len(rows), "findable": total,
           "recall": {a: sum(r["found"][a] for r in rows) / (total or 1) for a in ARMS},
           "pairs": {}}
    for left, right in PAIRS:
        deltas = [r["found"][left] - r["found"][right] for r in rows]
        wins, losses = sum(d > 0 for d in deltas), sum(d < 0 for d in deltas)
        p = sign_test(wins, losses)
        n, k = wins + losses, min(wins, losses)
        if n:
            checked = min(1.0, 2 * agent_calc_tail(n, k))
            if abs(checked - float(p)) > DRIFT:
                raise Fault("arithmetic_drift", f"{left}-{right}: {checked} vs {float(p)}")
        out["pairs"][f"{left}-{right}"] = {
            "wins": wins, "losses": losses, "ties": len(deltas) - wins - losses,
            "mean_delta": sum(deltas) / len(deltas), "sign_test_p": float(p),
            "sign_test_p_exact": f"{p.numerator}/{p.denominator}" if p < 1 else "1"}
    return out


def compare(split, worlds):
    engine = build_engine(None)
    nonce = SPLITS[split]
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(WORKERS) as pool:
        jobs = [pool.submit(compare_world, engine, nonce, i, scratch) for i in range(worlds)]
        rows = [job.result() for job in jobs]
    return {"split": split, "nonce": nonce.hex(), "router": ROUTER,
            "summary": summarize(rows), "rows": rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=sorted(SPLITS), required=True)
    parser.add_argument("--worlds", type=int, default=WORLDS)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.split, args.worlds)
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


if __name__ == "__main__":
    main()
