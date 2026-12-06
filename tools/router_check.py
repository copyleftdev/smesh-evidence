"""RFC-0005 witness (SMEV-010): provider answers never steer the kernel off its slate.

For each gym world, under one router policy:

  - baseline: no provider, half the exhaustive HTTP budget;
  - adversarial: tools/fake_jev.py answers every close call badly (outside the slate, an
    earlier slate, abstain, quota, refusal, low confidence, malformed, stale, timeout);
  - contrarian: the fake validly picks the last slate member, at exhaustive budget.

The adversarial run must dispatch exactly the baseline's sequence (from the gym server's
own log), reach the same facet states and spend the same HTTP budget, with every
consultation journaled as a fallback to the baseline's choice. The contrarian run must
have valid picks taken, and still find exactly the oracle's findable canaries at exactly
the oracle's cost. Both runs replay byte for byte. Across the corpus every failure class
must occur, so the witness cannot pass vacuously.

    python3 tools/router_check.py [--worlds N] [--mutant arbitrary_candidate]
"""
import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault  # noqa: E402
from engine_gym import WORKERS, accepted, build_engine, engine_env  # noqa: E402
from gym.contract import policy_document, run_request  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.world import build  # noqa: E402
from gym_check import NONCES  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
WORLDS = 12  # [B] wall-clock budget: each adversarial run sleeps through two timeouts
# [C] RFC-0005 knobs, candidates recorded in docs/decisions/numbers.md.
ROUTER = {"shortlist": 8, "margin": 0, "confidence_floor": 0.5, "timeout_ms": 200}
MODEL_ATTEMPTS = 10_000  # [B] schema maximum; never the binding constraint here
REASONS = {"outside_slate", "stale_slate", "abstained", "quota", "refused", "low_confidence",
           "malformed", "timeout"}
MUTANTS = {"arbitrary_candidate": "mutant-arbitrary-candidate"}
TIMEOUT_S = 300


def run_engine(engine, world, attempts, body_bytes, work, mode):
    work.mkdir(parents=True)
    run = run_request(world, attempts, body_bytes, MODEL_ATTEMPTS, ROUTER)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_document(world, ROUTER))
    state, log = work / "state", work / "dispatch.log"
    cmd = [str(engine), "run", str(work / "run.json"), "--policy", str(work / "policy.json"),
           "--state-dir", str(state)]
    if mode:
        cmd += ["--router", f"{sys.executable} {ROOT / 'tools/fake_jev.py'} --mode {mode}"]
    cmd += ["--exec", sys.executable, str(ROOT / "tools/gym_serve.py"),
            "--nonce", world.nonce.hex(), "--index", str(world.index), "--log", str(log)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", f"world {world.index} {mode}: {done.stderr.strip()}")
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
    report = json.loads(done.stdout)
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"world {world.index} {mode}: {replayed.stderr.strip()}")
    routes = [json.loads(line)["detail"]
              for line in (state / "journal.jsonl").read_text().splitlines()
              if json.loads(line)["event"]["kind"] == "route_chosen"]
    return report, log.read_text().splitlines(), routes


def outcome(report):
    return (report["outcome"], report["committed"]["http_attempts"],
            report["committed"]["body_bytes"],
            [(f["facet_id"], f["state"], f["reason_codes"]) for f in report["facets"]])


def check_world(engine, index, scratch):
    world = build(NONCES[0], index)
    verdicts, cost = analyze(world, run_request(world, 0, 0))
    work = Path(scratch) / f"w{index}"
    half = cost["http_attempts"] // 2
    base, base_log, _ = run_engine(engine, world, half, cost["body_bytes"], work / "b", None)
    bad, bad_log, routes = run_engine(engine, world, half, cost["body_bytes"],
                                      work / "a", "adversarial")
    if bad_log != base_log:
        at = next(i for i, (x, y) in enumerate(zip(bad_log + [""], base_log + [""])) if x != y)
        raise Fault("dispatch_target_wrong",
                    f"world {index} dispatch {at}: {bad_log[at:at + 1]} vs {base_log[at:at + 1]}")
    if outcome(bad) != outcome(base):
        raise Fault("fallback_changed_outcome", f"world {index}")
    for route in routes:
        if route["fallback"] is None or route["chosen"] != route["baseline"]:
            raise Fault("fallback_not_taken", f"world {index} {route['slate_id']}")
    good, _, picks = run_engine(engine, world, cost["http_attempts"], cost["body_bytes"],
                                work / "c", "contrarian")
    findable = {cid for cid, v in verdicts.items() if v == "found"}
    if accepted(good) != findable:
        raise Fault("contrarian_changed_finds", f"world {index}")
    if (good["committed"]["http_attempts"], good["committed"]["body_bytes"]) != \
            (cost["http_attempts"], cost["body_bytes"]):
        raise Fault("contrarian_changed_cost", f"world {index}")
    taken = sum(1 for p in picks if p["fallback"] is None and p["chosen"] != p["baseline"])
    return Counter(r["fallback"] for r in routes), len(routes), taken


def check_router(worlds, mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(WORKERS) as pool:
        jobs = [pool.submit(check_world, engine, i, scratch) for i in range(worlds)]
        results = [job.result() for job in jobs]
    reasons = sum((r[0] for r in results), Counter())
    missing = REASONS - set(reasons)
    if missing:
        raise Fault("case_unreached", ", ".join(sorted(missing)))
    taken = sum(r[2] for r in results)
    if taken == 0:
        raise Fault("case_unreached", "no valid pick was ever taken")
    return reasons, sum(r[1] for r in results), taken


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worlds", type=int, default=WORLDS)
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        reasons, consults, taken = check_router(args.worlds, args.mutant)
    except Fault as fault:
        sys.exit(f"router check failed: {fault}")
    print(f"router {args.worlds} gym worlds: {consults} adversarial consultations all fell back "
          f"({', '.join(f'{k}={v}' for k, v in sorted(reasons.items()))}); dispatch sequence, "
          f"facets and HTTP spend equal the baseline's; {taken} valid contrarian picks taken "
          f"with oracle finds and cost unchanged; replay byte-identical")


if __name__ == "__main__":
    main()
