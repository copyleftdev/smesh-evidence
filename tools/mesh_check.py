"""RFC-0006 mesh witness (SMEV-012, and SMEV-011's "no evidence accepted" half).

One mesh on the City of Tern fixture (fixtures/m2): a `live` role that senses the shared
signal and an `archive` role configured never to sense it. Each role is a real engine
worker process with its own fixture fetcher. Scenarios:

  happy          both settle: satisfied, the archive got its explicit offer and no signal
  archive-killed the archive is killed after accepting, before settlement: the run seals
                 partial with `earlier` unresolved and the archive's grant still reserved
  foreign-key    the archive's result is signed by an unpinned key: rejected
                 (unknown_key), no evidence from it, `earlier` unresolved
  forged-excerpt the result is validly signed but its excerpt is not in the artifact:
                 the coordinator re-reads the artifact and admits nothing

Every run must validate against the schemas, replay byte-identically offline with no
processes or keys, and never commit or reserve more than its cap. Every accepted excerpt is
recomputed here from the stored artifact. Fixture keys come from public labels and are
test-only.

    python3 tools/mesh_check.py [--mutant unreached_branch_complete]
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault, read_json  # noqa: E402
from engine_gym import build_engine, engine_env, require_valid, schemas  # noqa: E402
from envelope_check import public, seed  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/m2"
SCRIPT = ROOT / "fixtures/m0/scenarios/happy.json"
MUTANTS = {"unreached_branch_complete": "mutant-unreached-branch-complete"}
KEYS = {"coordinator.k1": "coordinator", "live.k1": "live", "archive.k1": "archive"}
TIMEOUT_S = 120
VALIDATORS = schemas()
GRANT = {"http_attempts": 2, "body_bytes": 32768, "model_attempts": 0, "delegations": 1}
NONE = {"http_attempts": 0, "body_bytes": 0, "model_attempts": 0, "delegations": 0}
ACCEPTED = {"state": "accepted", "reason_codes": []}


def lost(reason):
    return {"state": "unresolved", "reason_codes": ["assignment_lost", reason]}


# name: (archive fault, outcome, earlier facet, reserved budget, archive rejection reason)
SCENARIOS = {
    "happy": (None, "satisfied", ACCEPTED, NONE, None),
    "archive-killed": ("kill-after-accept", "partial", lost("worker_lost"), GRANT, None),
    "foreign-key": ("foreign-key", "partial", lost("worker_lost"), GRANT, "unknown_key"),
    "forged-excerpt": ("forge-excerpt", "partial",
                       {"state": "unresolved", "reason_codes": ["evidence_rejected"]},
                       NONE, None),
}


def worker(engine, work, role):
    return [str(engine), "worker", str(FIXTURE / "run.json"), "--policy",
            str(FIXTURE / "policy.json"), "--role", role, "--seed-file",
            str(work / f"{role}.seed"), "--registry", str(work / "keys.json"),
            "--artifact-store", str(work / "store"), "--exec", sys.executable,
            str(ROOT / "tools/fixture_serve.py"), "--script", str(SCRIPT)]


def setup(engine, work, fault):
    registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                         for k, i in KEYS.items()]}
    (work / "keys.json").write_text(json.dumps(registry))
    for label, issuer in KEYS.items():
        (work / f"{issuer}.seed").write_text(seed(label).hex())
    archive = worker(engine, work, "archive")
    if fault:
        archive = [sys.executable, str(ROOT / "tools/mesh_fault.py"), fault,
                   "--key-label", "archive.k1", "--", *archive]
    config = {"coordinator_key_id": "coordinator.k1",
              "coordinator_seed_file": str(work / "coordinator.seed"),
              "registry": str(work / "keys.json"), "artifact_store": str(work / "store"),
              "workers": {"live": worker(engine, work, "live"), "archive": archive}}
    (work / "mesh.json").write_text(json.dumps(config))


def run_mesh(engine, work, fault):
    setup(engine, work, fault)
    done = subprocess.run([str(engine), "run", str(FIXTURE / "run.json"), "--policy",
                           str(FIXTURE / "policy.json"), "--state-dir", str(work / "state"),
                           "--mesh", str(work / "mesh.json")],
                          capture_output=True, text=True, timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", done.stderr.strip())
    return json.loads(done.stdout)


def journal(state):
    return [json.loads(line) for line in (state / "journal.jsonl").read_text().splitlines()]


def check_messages(name, events, reject):
    """Explicit assignment reaches and is accepted by both roles; the signal reaches only
    the live role."""
    by_kind = {}
    for record in events:
        require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
        role = record["detail"].get("role_id")
        by_kind.setdefault(record["event"]["kind"], []).append((role, record["detail"]))
    if [r for r, _ in by_kind.get("signal_sent", [])] != ["live"]:
        raise Fault("signal_wrong", f"{name}: {by_kind.get('signal_sent')}")
    if sorted(r for r, _ in by_kind.get("task_offered", [])) != ["archive", "live"]:
        raise Fault("assignment_missing", f"{name}: {by_kind.get('task_offered')}")
    if sorted(r for r, _ in by_kind.get("task_accepted", [])) != ["archive", "live"]:
        raise Fault("accept_missing", f"{name}: both roles must accept before any fault")
    reasons = [d["reason"] for r, d in by_kind.get("envelope_rejected", []) if r == "archive"]
    if reasons != ([reject] if reject else []):
        raise Fault("rejection_wrong", f"{name}: {reasons}")


def check_evidence(name, report, state):
    """Each accepted excerpt is exactly a whole line of its stored artifact."""
    accepted = {f["facet_id"] for f in report["facets"] if f["state"] == "accepted"}
    seen = set()
    for path in sorted((state / "evidence").glob("*.json")):
        record = read_json(path)
        require_valid(VALIDATORS["evidence"], record, "evidence_schema")
        body = (state / "artifacts" / record["artifact_digest"][7:]).read_bytes()
        line = body[record["start_byte"]:record["end_byte"]].decode()
        if line != record["excerpt"] or line not in body.decode().split("\n"):
            raise Fault("excerpt_unverified", f"{name}: {record['evidence_id']}")
        seen.add(record["facet_id"])
    if seen != accepted:
        raise Fault("evidence_wrong", f"{name}: evidence for {sorted(seen)}, "
                                      f"accepted {sorted(accepted)}")


def check_report(name, report, expect):
    _, outcome, earlier, reserved, _ = expect
    require_valid(VALIDATORS["run-report"], report, "report_schema")
    if report["outcome"] != outcome:
        raise Fault("outcome_wrong", f"{name}: {report['outcome']} != {outcome}")
    facets = {f["facet_id"]: {"state": f["state"], "reason_codes": f["reason_codes"]}
              for f in report["facets"]}
    if facets != {"current": ACCEPTED, "earlier": earlier}:
        raise Fault("facet_state_wrong", f"{name}: {facets}")
    if report["reserved"] != reserved:
        raise Fault("reserved_wrong", f"{name}: {report['reserved']} != {reserved}")
    for dim, cap in report["cap"].items():
        if report["committed"][dim] + report["reserved"][dim] > cap:
            raise Fault("root_cap_exceeded", f"{name}: {dim}")


def check_scenario(engine, work, name, expect):
    report = run_mesh(engine, work, expect[0])
    state = work / "state"
    check_report(name, report, expect)
    check_messages(name, journal(state), expect[4])
    check_evidence(name, report, state)
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"{name}: {replayed.stderr.strip()}")


def check_mesh(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    with tempfile.TemporaryDirectory() as scratch:
        for name, expect in SCENARIOS.items():
            work = Path(scratch) / name
            work.mkdir()
            check_scenario(engine, work, name, expect)
    return list(SCENARIOS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        names = check_mesh(args.mutant)
    except Fault as fault:
        sys.exit(f"mesh check failed: {fault}")
    print(f"mesh: {len(names)} scenarios ({', '.join(names)}); explicit assignment reached the "
          f"role that never senses the signal; lost assignments seal partial with the grant "
          f"kept reserved; rejected envelopes and unverified excerpts admit no evidence; "
          f"replay byte-identical")


if __name__ == "__main__":
    main()
