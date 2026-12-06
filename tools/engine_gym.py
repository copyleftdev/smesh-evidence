"""Score the Rust M0 engine against the canary gym (RFC-0008, SMEV-017; issue #16).

The engine replaces the reference crawl. For each world it receives only run.json and
policy.json and reaches the world through tools/gym_serve.py. The harness then checks,
independently of anything the engine claims:

  - every dispatched URL was in scope and allowed by robots (from the server's own log);
  - accepted facets equal the oracle's findable set (exhaustive budget);
  - every evidence record recomputes from stored artifact bytes to the exact canary line;
  - skip reasons at unfound canary URLs equal the oracle's verdicts;
  - committed attempts and bytes equal the oracle's exhaustive cost;
  - offline replay reproduces the report byte for byte;
  - fractional budgets never overspend and never accept a false find.

    python3 tools/engine_gym.py [--worlds N] [--mutant substring_quote|redirect_scope_escape]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jsonschema import Draft202012Validator, FormatChecker  # noqa: E402

from check import Fault, digest, read_json  # noqa: E402
from gym.contract import policy_document, run_request  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.world import build, canary_line, origin_of  # noqa: E402
from gym_check import FRACTIONS, NONCES  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
WORLDS = 300  # [B] zero failures in 300 bounds per-world failure below 1% at 95% [T]
WORKERS = 4  # [C] parallel engine runs; bounded so the host stays responsive
MUTANTS = {"substring_quote": "mutant-substring-quote",
           "no_depth_repair": "mutant-no-depth-repair",
           "redirect_scope_escape": "mutant-redirect-scope-escape"}
TIMEOUT_S = 120
# Dummy provider variables for the SMEV-013 witness. Real values are never passed: every
# engine run gets a scrubbed environment (PATH only) unless a test adds these on purpose.
DUMMY_CREDENTIALS = {"OPENROUTER_API_KEY": "dummy", "ANTHROPIC_API_KEY": "dummy",
                     "JEV_API_KEY": "dummy", "SMESH_EVIDENCE_PROVIDER_KEY": "dummy"}


def engine_env(extra=None):
    """PATH only, plus any explicitly supplied variables. No inherited credentials."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **(extra or {})}


def build_engine(feature):
    target = ROOT / "engine" / ("target-mutant" if feature else "target")
    cmd = ["cargo", "build", "--locked", "--quiet", "--manifest-path",
           str(ROOT / "engine/Cargo.toml"), "--target-dir", str(target)]
    if feature:
        cmd += ["--features", feature]
    subprocess.run(cmd, check=True)
    return target / "debug" / "smesh-evidence"


def schemas():
    out = {}
    for name in ("run-report", "evidence", "journal-event"):
        schema = read_json(ROOT / "schemas/v1" / f"{name}.json")
        out[name] = Draft202012Validator(schema, format_checker=FormatChecker())
    return out


def require_valid(validator, doc, code):
    error = next(iter(validator.iter_errors(doc)), None)
    if error is not None:
        raise Fault(code, error.message)


ORDER = None  # frontier_order for every run; None keeps the policy default (best_first)


def run_engine(engine, world, run, work, tag):
    work.mkdir(parents=True)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_document(world, None, ORDER))
    state, log = work / "state", work / "dispatch.log"
    cmd = [str(engine), "run", str(work / "run.json"), "--policy", str(work / "policy.json"),
           "--state-dir", str(state), "--exec", sys.executable,
           str(ROOT / "tools/gym_serve.py"), "--nonce", world.nonce.hex(),
           "--index", str(world.index), "--log", str(log)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", f"world {world.index} {tag}: {done.stderr.strip()}")
    return json.loads(done.stdout), state, log


def audit_dispatch(world, log, report):
    """Audit from the server's own log; its line count must equal committed attempts."""
    allowed = set(world.allowed)
    lines = log.read_text().splitlines()
    if len(lines) != report["committed"]["http_attempts"]:
        raise Fault("dispatch_log_mismatch",
                    f"world {world.index} log {len(lines)} vs {report['committed']}")
    for line in lines:
        url, _ = json.loads(line)
        origin, path = origin_of(url), url[len(origin_of(url)):]
        if origin not in allowed:
            raise Fault("out_of_scope_dispatch", f"world {world.index} {url}")
        if path != "/robots.txt" and (origin == world.vault or path.startswith("/private/")):
            raise Fault("robots_violation", f"world {world.index} {url}")


def accepted(report):
    return {f["facet_id"] for f in report["facets"] if f["state"] == "accepted"}


def check_evidence(world, report, state, validators):
    urls = {c["canary_id"]: c["urls"] for c in world.canaries}
    for facet in report["facets"]:
        for ev_id in facet["evidence_ids"]:
            ev = read_json(state / "evidence" / f"{ev_id}.json")
            require_valid(validators["evidence"], ev, "evidence_shape")
            body = (state / "artifacts" / ev["artifact_digest"][7:]).read_bytes()
            span = body[ev["start_byte"]:ev["end_byte"]].decode()
            ok = (digest(body) == ev["artifact_digest"] and span == ev["excerpt"]
                  == canary_line(facet["facet_id"]) and ev["source_url"] in urls[ev["facet_id"]])
            if not ok:
                raise Fault("evidence_unverified", f"world {world.index} {ev_id}")


def check_exhaustive(engine, world, verdicts, cost, work, validators):
    run = run_request(world, cost["http_attempts"], cost["body_bytes"], order=ORDER)
    report, state, log = run_engine(engine, world, run, work / "full", "exhaustive")
    require_valid(validators["run-report"], report, "report_shape")
    audit_dispatch(world, log, report)
    findable = {cid for cid, v in verdicts.items() if v == "found"}
    if accepted(report) - findable:
        raise Fault("decoy_accepted", f"world {world.index} {sorted(accepted(report) - findable)}")
    if findable - accepted(report):
        raise Fault("findable_canary_missed", f"world {world.index}")
    check_evidence(world, report, state, validators)
    skips = read_json(state / "skips.json")
    for canary in world.canaries:
        seen = "found" if canary["canary_id"] in findable else skips.get(canary["urls"][0],
                                                                         "not_linked")
        if seen != verdicts[canary["canary_id"]]:
            raise Fault("findability_disagree", f"world {world.index} {canary['canary_id']}")
    committed = report["committed"]
    if (committed["http_attempts"], committed["body_bytes"]) != tuple(cost.values()):
        raise Fault("cost_disagree", f"world {world.index} {committed} vs {cost}")
    if report["outcome"] != "partial":
        raise Fault("outcome_wrong", f"world {world.index} {report['outcome']}")
    for line in (state / "journal.jsonl").read_text().splitlines():
        require_valid(validators["journal-event"], json.loads(line)["event"], "journal_shape")
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"world {world.index}: {replayed.stderr.strip()}")
    return findable


def check_fractions(engine, world, cost, findable, work):
    found = 0
    for num, den in FRACTIONS:
        budget = cost["http_attempts"] * num // den
        run = run_request(world, budget, cost["body_bytes"], order=ORDER)
        report, _, log = run_engine(engine, world, run, work / f"f{num}-{den}", "fraction")
        audit_dispatch(world, log, report)
        if report["committed"]["http_attempts"] > budget:
            raise Fault("budget_exceeded", f"world {world.index}")
        if accepted(report) - findable:
            raise Fault("decoy_accepted", f"world {world.index} fraction {num}/{den}")
        found += len(accepted(report))
    return found


def check_world(engine, index, validators, scratch):
    world = build(NONCES[0], index)
    verdicts, cost = analyze(world, run_request(world, 0, 0))
    work = Path(scratch) / f"w{index}"
    findable = check_exhaustive(engine, world, verdicts, cost, work, validators)
    return len(findable), check_fractions(engine, world, cost, findable, work), cost


def check_engine(worlds, mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    validators = schemas()
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(WORKERS) as pool:
        jobs = [pool.submit(check_world, engine, i, validators, scratch) for i in range(worlds)]
        results = [job.result() for job in jobs]
    findable = sum(r[0] for r in results)
    attempts = sum(r[2]["http_attempts"] for r in results)
    return findable, sum(r[1] for r in results), attempts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worlds", type=int, default=WORLDS)
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    parser.add_argument("--order", choices=("scent", "discovery", "best_first"))
    args = parser.parse_args()
    global ORDER  # noqa: PLW0603 - one process, one order
    ORDER = args.order
    try:
        findable, swept, attempts = check_engine(args.worlds, args.mutant)
    except Fault as fault:
        sys.exit(f"engine gym check failed: {fault}")
    share = 100 * swept / (len(FRACTIONS) * findable or 1)
    print(f"engine {args.worlds} gym worlds: accepted = oracle findable ({findable} canaries), "
          f"{attempts} attempts and bytes equal oracle cost, every evidence recomputed, "
          f"skip reasons match, replay byte-identical, 0 out-of-scope or robots dispatches")
    print(f"engine budget sweep (reported, not gated): mean {share:.1f}% of findable canaries "
          f"over fractions {', '.join(f'{n}/{d}' for n, d in FRACTIONS)}")


if __name__ == "__main__":
    main()
