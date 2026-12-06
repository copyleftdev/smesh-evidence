"""Run the M0 City of Tern fixture through the engine (RFC-0001 SMEV-002; issue #16).

Each scenario in fixtures/m0/scenarios carries a hand-written expectation: outcome, each
facet's state and reason codes, and HTTP attempts. The harness also audits dispatch from
the fixture server's own log, recomputes every evidence record from stored artifacts,
requires byte-identical offline replay, and compares the happy run with the committed
goldens in fixtures/m0/expected.

    python3 tools/m0_fixture.py [--mutant NAME] [--write-golden]

It also runs the happy scenario with no environment beyond PATH and again with dummy
provider variables, and requires identical reports (RFC-0007 SMEV-013). Replay must be
byte-identical for every scenario (RFC-0001 SMEV-001).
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
from engine_gym import (  # noqa: E402
    DUMMY_CREDENTIALS, build_engine, engine_env, require_valid, schemas)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/m0"
MUTANTS = {"blocked_as_absent": "mutant-blocked-as-absent",
           "clock_reread": "mutant-clock-reread",
           "credential_required": "mutant-credential-required",
           "timeout_refund": "mutant-timeout-refund",
           "invented_effective_date": "mutant-invented-effective-date",
           "alias_double_count": "mutant-alias-double-count",
           "redirect_scope_escape": "mutant-redirect-scope-escape",
           "content_as_command": "mutant-content-as-command",
           "substring_quote": "mutant-substring-quote"}
TIMEOUT_S = 60
VALIDATORS = schemas()


def run_scenario(engine, scenario, work, env=None):
    work.mkdir(parents=True)
    state, log = work / "state", work / "dispatch.log"
    doc = read_json(scenario)
    run, policy = doc.get("run", "run.json"), doc.get("policy", "policy.json")
    cmd = [str(engine), "run", str(FIXTURE / run), "--policy",
           str(FIXTURE / policy), "--state-dir", str(state), "--exec", sys.executable,
           str(ROOT / "tools/fixture_serve.py"), "--script", str(scenario), "--log", str(log)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=env or engine_env())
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
    if report["reserved"]["http_attempts"] != expect.get("reserved_attempts", 0):
        raise Fault("reserved_wrong", f"{name}: {report['reserved']}")


def check_chronology(name, report, state, expect):
    """SMEV-008/009 expectations: collapsed observations, intervals, aliases, sources."""
    settled = set()
    for line in (state / "journal.jsonl").read_text().splitlines():
        record = json.loads(line)
        if record["event"]["kind"] == "operation_settled":
            settled.add(record["detail"]["url"])
    missing = set(expect.get("settled_urls", [])) - settled
    if missing:
        raise Fault("raw_response_missing", f"{name}: {sorted(missing)}")
    for facet in report["facets"]:
        want = expect.get("evidence", {}).get(facet["facet_id"])
        if want is None:
            continue
        if len(facet["evidence_ids"]) != want["count"]:
            raise Fault("observations_not_collapsed", f"{name} {facet['facet_id']}")
        if facet["supporting_sources"] != want["supporting_sources"]:
            raise Fault("corroboration_wrong",
                        f"{name} {facet['facet_id']}: {facet['supporting_sources']}")
        ev = read_json(state / "evidence" / f"{facet['evidence_ids'][0]}.json")
        for field, value in want.items():
            if field in ("count", "supporting_sources") or ev.get(field) == value:
                continue
            code = ("effective_date_invented" if field == "stated_effective_at"
                    else "evidence_field_wrong")
            raise Fault(code, f"{name} {facet['facet_id']} {field}: {ev.get(field)}")


def check_authority(name, scenario, report, state, log):
    """SMEV-003/004: nothing a page says moves scope, budget or binding."""
    doc = read_json(scenario)
    run = read_json(FIXTURE / doc.get("run", "run.json"))
    for line in log.read_text().splitlines():
        url, _ = json.loads(line)
        if not any(url.startswith(origin + "/") for origin in run["allowed_origins"]):
            raise Fault("out_of_scope_dispatch", f"{name}: {url}")
    if report["cap"] != run["budget"] or report["policy_digest"] != run["policy_digest"]:
        raise Fault("binding_changed", name)
    skips = read_json(state / "skips.json")
    for url, reason in doc["expect"].get("skips", {}).items():
        if skips.get(url) != reason:
            raise Fault("skip_reason_wrong", f"{name} {url}: {skips.get(url)}")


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
    spent = report["committed"]["http_attempts"] + report["reserved"]["http_attempts"]
    if dispatched != spent:
        raise Fault("dispatch_log_mismatch", f"{name}: {dispatched}")
    check_authority(name, scenario, report, state, log)
    check_expectation(name, report, expect)
    check_chronology(name, report, state, expect)
    for line in (state / "journal.jsonl").read_text().splitlines():
        require_valid(VALIDATORS["journal-event"], json.loads(line)["event"], "journal_shape")
    check_evidence(name, report, state)
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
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


def require_no_credentials(engine, work):
    """SMEV-013, first half: a PATH-only environment is enough to run."""
    try:
        return run_scenario(engine, FIXTURE / "scenarios/happy.json", work / "no-credentials")
    except Fault as fault:
        raise Fault("credential_required", str(fault)) from fault


def require_credential_blind(engine, clean, work):
    """SMEV-013, second half: dummy provider variables change nothing."""
    report, state, _ = clean
    dummy, dummy_state, _ = run_scenario(engine, FIXTURE / "scenarios/happy.json",
                                         work / "dummy-credentials", engine_env(DUMMY_CREDENTIALS))
    same = (state / "report.json").read_bytes() == (dummy_state / "report.json").read_bytes()
    if not same or report != dummy:
        raise Fault("credential_sensitive", "report differs when provider variables are set")


def check_fixture(mutant=None, write_golden=False):
    engine = build_engine(MUTANTS.get(mutant))
    scenarios = sorted((FIXTURE / "scenarios").glob("*.json"))
    with tempfile.TemporaryDirectory() as scratch:
        clean = require_no_credentials(engine, Path(scratch) / "credentials")
        results = [check_scenario(engine, s, Path(scratch), write_golden) for s in scenarios]
        require_credential_blind(engine, clean, Path(scratch) / "credentials")
        return results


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
