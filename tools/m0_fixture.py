"""Run the M0 City of Tern fixture through the engine (RFC-0001 SMEV-002; issue #16).

Each scenario in fixtures/m0/scenarios carries a hand-written expectation: outcome, each
facet's state and reason codes, and HTTP attempts. The harness also audits dispatch from
the fixture server's own log, recomputes every evidence record from stored artifacts,
requires byte-identical offline replay, and compares the happy run with the committed
goldens in fixtures/m0/expected.

    python3 tools/m0_fixture.py [--mutant blocked_as_absent] [--write-golden]
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault, digest, read_json  # noqa: E402
from engine_gym import build_engine  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/m0"
MUTANTS = {"blocked_as_absent": "mutant-blocked-as-absent"}
TIMEOUT_S = 60


def run_scenario(engine, scenario, work):
    work.mkdir(parents=True)
    state, log = work / "state", work / "dispatch.log"
    cmd = [str(engine), "run", str(FIXTURE / "run.json"), "--policy",
           str(FIXTURE / "policy.json"), "--state-dir", str(state), "--exec", sys.executable,
           str(ROOT / "tools/fixture_serve.py"), "--script", str(scenario), "--log", str(log)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S)
    if done.returncode != 0:
        raise Fault("engine_failed", f"{scenario.stem}: {done.stderr.strip()}")
    return json.loads(done.stdout), state, log


def check_expectation(name, report, expect):
    if report["outcome"] != expect["outcome"]:
        raise Fault("outcome_wrong", f"{name}: {report['outcome']} != {expect['outcome']}")
    for facet in report["facets"]:
        want = expect["facets"][facet["facet_id"]]
        got = {"state": facet["state"], "reason_codes": facet["reason_codes"]}
        if got != want:
            raise Fault("facet_state_wrong", f"{name} {facet['facet_id']}: {got} != {want}")
    if report["committed"]["http_attempts"] != expect["http_attempts"]:
        raise Fault("attempts_wrong", f"{name}: {report['committed']}")


def check_evidence(name, report, state):
    for facet in report["facets"]:
        for ev_id in facet["evidence_ids"]:
            ev = read_json(state / "evidence" / f"{ev_id}.json")
            body = (state / "artifacts" / ev["artifact_digest"][7:]).read_bytes()
            span = body[ev["start_byte"]:ev["end_byte"]].decode()
            if digest(body) != ev["artifact_digest"] or span != ev["excerpt"]:
                raise Fault("evidence_unverified", f"{name} {ev_id}")


def check_scenario(engine, scenario, work, write_golden):
    name = scenario.stem
    expect = read_json(scenario)["expect"]
    report, state, log = run_scenario(engine, scenario, work / name)
    dispatched = len(log.read_text().splitlines())
    if dispatched != report["committed"]["http_attempts"]:
        raise Fault("dispatch_log_mismatch", f"{name}: {dispatched}")
    check_expectation(name, report, expect)
    check_evidence(name, report, state)
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S)
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"{name}: {replayed.stderr.strip()}")
    if name == "happy":
        compare_golden(state, write_golden)
    return name, report["outcome"]


def compare_golden(state, write_golden):
    golden = FIXTURE / "expected"
    files = ["report.json"] + [f"evidence/{p.name}" for p in sorted((state / "evidence").iterdir())]
    for rel in files:
        target = golden / Path(rel).name
        if write_golden:
            golden.mkdir(exist_ok=True)
            shutil.copyfile(state / rel, target)
        elif (state / rel).read_bytes() != target.read_bytes():
            raise Fault("golden_drift", rel)


def check_fixture(mutant=None, write_golden=False):
    engine = build_engine(MUTANTS.get(mutant))
    scenarios = sorted((FIXTURE / "scenarios").glob("*.json"))
    with tempfile.TemporaryDirectory() as scratch:
        return [check_scenario(engine, s, Path(scratch), write_golden) for s in scenarios]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    parser.add_argument("--write-golden", action="store_true")
    args = parser.parse_args()
    try:
        results = check_fixture(args.mutant, args.write_golden)
    except Fault as fault:
        sys.exit(f"m0 fixture check failed: {fault}")
    print("m0 fixture " + ", ".join(f"{n}={o}" for n, o in results)
          + ": expectations met, evidence recomputed, replay byte-identical, goldens match")


if __name__ == "__main__":
    main()
