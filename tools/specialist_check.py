"""Specialist mesh witness (RFC-0006 SMEV-036).

The City of Tern root mesh (fixtures/m2), leased and over A2A, with two delegation hops.
`live` is an ordinary worker. `archive` is `smesh-evidence specialist`: a separately
admitted mesh with its own policy, coordinator key, pinned registry and one worker
(`archive-inner`), run over pipes inside the one grant the root gave it. Every inner
fetch goes through `tools/lease_fetch.py`, which stamps each dispatch on the host's
monotonic clock.

  happy         satisfied. The archive grant settles with the specialist's own spend,
                its sub-grant included: the root commits three delegations (live, the
                specialist and its one sub-grant) and keeps nothing reserved. The
                specialist's own run seals satisfied in its state directory and replays
                byte-identically on its own.
  inner-killed  the specialist's worker is killed after accepting. The failure stays
                inside the specialist: its run seals inconclusive, it reports `earlier`
                unresolved under its signature, and the root seals partial with `live`
                accepted and nothing left reserved, since the specialist accounted for
                its lost sub-grant within its own grant.
  partition     the root's link to the first specialist goes dark right after its accept
                is acknowledged, and that specialist's worker holds its first fetch past
                the TTL. The root must expire the lease, keep that grant reserved and
                reassign the task to a second specialist, whose own mesh settles:
                satisfied. No worker of the first specialist may dispatch after the
                second specialist's worker has started.

Each root run and each specialist run must validate and replay byte-identically.

Mutant `lease_cap_ignored`: a specialist grants its workers the full TTL whatever is
left of its own lease, so its worker keeps dispatching after the root has handed the task
on; the witness must fail with `holders_overlapped`.

    python3 tools/specialist_check.py [--mutant lease_cap_ignored]
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault  # noqa: E402
from engine_gym import build_engine, engine_env, require_valid  # noqa: E402
from envelope_check import public, seed  # noqa: E402
from mesh_check import (ACCEPTED, FIXTURE, ROOT, SCRIPT, TIMEOUT_S, VALIDATORS,  # noqa: E402
                        check_evidence, journal)

MUTANTS = {"lease_cap_ignored": "mutant-lease-cap-ignored"}
ROOT_KEYS = {"coordinator.k1": "coordinator", "live.k1": "live", "archive.k1": "archive"}
INNER_KEYS = {"archive-coordinator.k1": "archive-coordinator",
              "archive-inner.k1": "archive-inner"}
# Witness timing, as in tools/lease_check.py ([C]).
TTL_MS = 600
RENEW_MS = 150
SLOW_MS = 2500
# Root budget 8 attempts, 65 536 bytes, 8 delegations over 2 roles x (1 + reassign 1):
# each grant is 2 attempts, 16 384 bytes and 2 delegations.
GRANT = {"http_attempts": 2, "body_bytes": 16384, "model_attempts": 0, "delegations": 2}
NONE = {"http_attempts": 0, "body_bytes": 0, "model_attempts": 0, "delegations": 0}
LOST = {"state": "unresolved", "reason_codes": ["assignment_lost", "worker_lost"]}
# name: (inner worker fault, root link fault, root outcome, earlier facet, root reserved,
#        the outcomes each specialist run may seal with, in start order; None: not sealed
#        by the time the root ended, as a partitioned specialist's run may not be)
SCENARIOS = {
    "happy": (None, None, "satisfied", ACCEPTED, NONE, [{"satisfied"}]),
    "inner-killed": ("kill-after-accept", None, "partial", LOST, NONE, [{"inconclusive"}]),
    "partition": (None, "partition", "satisfied", ACCEPTED, GRANT,
                  [{None, "inconclusive"}, {"satisfied"}]),
}


def write_policy(path, policy):
    data = json.dumps(policy, indent=2, sort_keys=True).encode()
    path.write_bytes(data)
    return "sha256:" + hashlib.sha256(data).hexdigest()


def documents(work):
    lease = {"ttl_ms": TTL_MS, "renew_ms": RENEW_MS}
    policy = json.loads((FIXTURE / "policy.json").read_text())
    inner = json.loads(json.dumps(policy))
    policy["mesh"]["lease"] = lease
    run = json.loads((FIXTURE / "run.json").read_text())
    run.update(run_id="tern-specialist-01", delegation_depth=2,
               policy_digest=write_policy(work / "policy.json", policy))
    run["budget"]["delegations"] = 8
    (work / "run.json").write_text(json.dumps(run, indent=2))
    archive = next(r for r in inner["mesh"]["roles"] if r["role_id"] == "archive")
    inner["policy_id"] = "tern-archive-specialist-v1"
    inner["mesh"] = {"coordinator_id": "archive-coordinator", "reassign_limit": 0,
                     "reply_timeout_ms": 2000, "lease": lease,
                     "roles": [dict(archive, role_id="archive-inner",
                                    key_id="archive-inner.k1")]}
    write_policy(work / "inner-policy.json", inner)


def keys(work, name, labels):
    registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                         for k, i in labels.items()]}
    (work / name).write_text(json.dumps(registry))
    for label, issuer in labels.items():
        (work / f"{issuer}.seed").write_text(seed(label).hex())


def inner_worker(engine, work, fault):
    adapter = [sys.executable, str(ROOT / "tools/fixture_serve.py"), "--script", str(SCRIPT)]
    fetch = [sys.executable, str(ROOT / "tools/lease_fetch.py"), "--stamps",
             str(work / "stamps-inner"), "--delay-ms", str(SLOW_MS), "--slow-once",
             str(work / "slow"), "--", *adapter]
    command = [str(engine), "worker", "@RUN@", "--policy", "@POLICY@", "--role",
               "archive-inner", "--seed-file", str(work / "archive-inner.seed"),
               "--registry", str(work / "inner-keys.json"), "--artifact-store",
               str(work / "inner-store"), "--exec", *fetch]
    if fault:
        command = [sys.executable, str(ROOT / "tools/mesh_fault.py"), fault, "--key-label",
                   "archive-inner.k1", "--marker-dir", str(work / "inner-markers"), "--",
                   *command]
    return command


def setup(engine, work, inner_fault, link_fault):
    documents(work)
    keys(work, "keys.json", ROOT_KEYS)
    keys(work, "inner-keys.json", INNER_KEYS)
    for name in ("slow", "markers", "inner-markers", "specialists"):
        (work / name).mkdir()
    inner_mesh = {"coordinator_key_id": "archive-coordinator.k1",
                  "coordinator_seed_file": str(work / "archive-coordinator.seed"),
                  "registry": str(work / "inner-keys.json"),
                  "artifact_store": str(work / "inner-store"),
                  "workers": {"archive-inner": inner_worker(engine, work, inner_fault)}}
    (work / "inner-mesh.json").write_text(json.dumps(inner_mesh))
    common = ["--policy", str(work / "policy.json"), "--registry", str(work / "keys.json"),
              "--artifact-store", str(work / "store")]
    live = [str(engine), "worker", str(work / "run.json"), *common, "--role", "live",
            "--seed-file", str(work / "live.seed"), "--exec", sys.executable,
            str(ROOT / "tools/fixture_serve.py"), "--script", str(SCRIPT)]
    archive = [str(engine), "specialist", str(work / "run.json"), *common, "--role", "archive",
               "--seed-file", str(work / "archive.seed"), "--inner-policy",
               str(work / "inner-policy.json"), "--mesh", str(work / "inner-mesh.json"),
               "--state-dir", str(work / "specialists")]
    if link_fault:
        archive = [sys.executable, str(ROOT / "tools/mesh_fault.py"), link_fault,
                   "--key-label", "archive.k1", "--marker-dir", str(work / "markers"), "--",
                   *archive]
    bridge = [str(engine), "a2a-bridge", "--"]
    config = {"coordinator_key_id": "coordinator.k1",
              "coordinator_seed_file": str(work / "coordinator.seed"),
              "registry": str(work / "keys.json"), "artifact_store": str(work / "store"),
              "workers": {"live": [*bridge, *live], "archive": [*bridge, *archive]},
              "a2a": True}
    (work / "mesh.json").write_text(json.dumps(config))


def replay(engine, state, report, name):
    done = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                          capture_output=True, text=True, timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0 or json.loads(done.stdout) != report:
        raise Fault("replay_mismatch", f"{name}: {done.stderr.strip()}")


def check_specialists(engine, work, name, want):
    """Each specialist run that sealed validates and replays on its own, and every run's
    outcome, in start order, is one it may seal with."""
    states = sorted((work / "specialists").iterdir(), key=lambda p: p.stat().st_mtime_ns)
    got = []
    for state in states:
        report_path = state / "report.json"
        if not report_path.exists():
            got.append(None)
            continue
        report = json.loads(report_path.read_text())
        require_valid(VALIDATORS["run-report"], report, "report_schema")
        for record in journal(state):
            require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
        replay(engine, state, report, f"{name}/{state.name}")
        got.append(report["outcome"])
    if len(got) != len(want) or any(g not in w for g, w in zip(got, want)):
        raise Fault("specialist_outcome_wrong", f"{name}: {got} != {want}")


def check_root(name, report, expect):
    _, _, outcome, earlier, reserved, _ = expect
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
    if reserved == NONE and report["committed"]["delegations"] != 3:
        raise Fault("sub_grant_unaccounted",
                    f"{name}: committed {report['committed']['delegations']} delegations, "
                    f"want 3 (live, the specialist, its sub-grant)")


def check_dispatch(work, name):
    """No worker of the partitioned specialist dispatches after the replacement's has."""
    stamps = [json.loads(line) for line in (work / "stamps-inner").read_text().splitlines()]
    order = list(dict.fromkeys(pid for pid, _, _ in stamps))
    if len(order) != 2:
        raise Fault("generations_wrong", f"{name}: inner fetches from {len(order)} workers")
    second = min(t for pid, t, _ in stamps if pid == order[1])
    late = [url for pid, t, url in stamps if pid == order[0] and t >= second]
    if late:
        raise Fault("holders_overlapped", f"{name}: the first specialist's worker dispatched "
                                          f"{late} after the replacement's started")


def check_scenario(engine, work, name, expect):
    setup(engine, work, expect[0], expect[1])
    done = subprocess.run([str(engine), "run", str(work / "run.json"), "--policy",
                           str(work / "policy.json"), "--state-dir", str(work / "state"),
                           "--mesh", str(work / "mesh.json")],
                          capture_output=True, text=True, timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", f"{name}: {done.stderr.strip()}")
    report = json.loads(done.stdout)
    state = work / "state"
    if expect[1] == "partition":
        check_dispatch(work, name)
    check_root(name, report, expect)
    for record in journal(state):
        require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
    check_evidence(name, report, state)
    replay(engine, state, report, name)
    check_specialists(engine, work, name, expect[5])


def check_specialist(mutant=None):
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
        names = check_specialist(args.mutant)
    except Fault as fault:
        sys.exit(f"specialist check failed: {fault}")
    print(f"specialist: {len(names)} scenarios ({', '.join(names)}) over A2A; a separately "
          f"admitted mesh settled inside one leased grant with its sub-grant accounted; its "
          f"lost worker stayed inside it and was reported honestly; when its lease expired "
          f"its whole mesh had stopped before the replacement dispatched; every root and "
          f"specialist run replayed byte-identically")


if __name__ == "__main__":
    main()
