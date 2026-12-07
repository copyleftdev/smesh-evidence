"""Leased grants witness (RFC-0003 SMEV-035).

The City of Tern mesh (fixtures/m2) with `mesh.lease` set, over pipes. Each worker's
fetches go through `tools/lease_fetch.py`, which stamps every dispatch on the host's
monotonic clock.

  live     each fetch is held LIVE_MS, so the whole crawl outlasts one TTL: the lease must
           be renewed while the coordinator is also watching the archive, and the role
           settles.
  archive  the first generation is partitioned right after its accept is acknowledged
           (`mesh_fault.py partition`): its renewals never arrive and nothing reaches it,
           but its link stays open. Its first fetch is held SLOW_MS, longer than the TTL.

The coordinator must expire the archive's lease (`task_closed` with `lease_expired`), keep
that grant reserved, and reassign the task at epoch 2, whose worker settles: the run is
`satisfied`. The partitioned worker must dispatch nothing once its own lease has run out,
so every dispatch it made comes before the replacement's first dispatch: two generations
of one task never fetch at the same time. Every event must validate and the run must
replay byte-identically with no processes or keys.

Mutant `lease_unenforced`: the holder ignores its expiry and dispatches its next fetch
after the replacement has started; the witness must fail with `holders_overlapped`.

    python3 tools/lease_check.py [--mutant lease_unenforced]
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
from mesh_check import (ACCEPTED, FIXTURE, GRANT, KEYS, ROOT, SCRIPT, TIMEOUT_S,  # noqa: E402
                        VALIDATORS, check_evidence, journal, wire_epoch)

MUTANTS = {"lease_unenforced": "mutant-lease-unenforced"}
# Witness timing, chosen so each ordering below holds with wide margins ([C]).
TTL_MS = 600
RENEW_MS = 150
SLOW_MS = 2500  # the partitioned worker's first fetch: well past one TTL
LIVE_MS = 400  # two live fetches: past one TTL, so renewal is needed


def documents(work):
    policy = json.loads((FIXTURE / "policy.json").read_text())
    policy["mesh"]["lease"] = {"ttl_ms": TTL_MS, "renew_ms": RENEW_MS}
    policy_bytes = json.dumps(policy, indent=2, sort_keys=True).encode()
    run = json.loads((FIXTURE / "run.json").read_text())
    run["policy_digest"] = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
    run["run_id"] = "tern-lease-01"
    (work / "policy.json").write_bytes(policy_bytes)
    (work / "run.json").write_text(json.dumps(run, indent=2))


def worker(engine, work, role, fetch):
    adapter = [sys.executable, str(ROOT / "tools/fixture_serve.py"), "--script", str(SCRIPT)]
    return [str(engine), "worker", str(work / "run.json"), "--policy",
            str(work / "policy.json"), "--role", role, "--seed-file",
            str(work / f"{role}.seed"), "--registry", str(work / "keys.json"),
            "--artifact-store", str(work / "store"), "--exec", sys.executable,
            str(ROOT / "tools/lease_fetch.py"), "--stamps", str(work / f"stamps-{role}"),
            *fetch, "--", *adapter]


def setup(engine, work):
    documents(work)
    registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                         for k, i in KEYS.items()]}
    (work / "keys.json").write_text(json.dumps(registry))
    for label, issuer in KEYS.items():
        (work / f"{issuer}.seed").write_text(seed(label).hex())
    for name in ("markers", "slow"):
        (work / name).mkdir()
    live = worker(engine, work, "live", ["--delay-ms", str(LIVE_MS)])
    archive = worker(engine, work, "archive",
                     ["--delay-ms", str(SLOW_MS), "--slow-once", str(work / "slow")])
    archive = [sys.executable, str(ROOT / "tools/mesh_fault.py"), "partition",
               "--key-label", "archive.k1", "--marker-dir", str(work / "markers"), "--",
               *archive]
    config = {"coordinator_key_id": "coordinator.k1",
              "coordinator_seed_file": str(work / "coordinator.seed"),
              "registry": str(work / "keys.json"), "artifact_store": str(work / "store"),
              "workers": {"live": live, "archive": archive}}
    (work / "mesh.json").write_text(json.dumps(config))


def check_report(report):
    require_valid(VALIDATORS["run-report"], report, "report_schema")
    if report["outcome"] != "satisfied":
        raise Fault("outcome_wrong", f"{report['outcome']} != satisfied")
    facets = {f["facet_id"]: {"state": f["state"], "reason_codes": f["reason_codes"]}
              for f in report["facets"]}
    if facets != {"current": ACCEPTED, "earlier": ACCEPTED}:
        raise Fault("facet_state_wrong", f"{facets}")
    if report["reserved"] != GRANT:
        raise Fault("reserved_wrong", f"{report['reserved']} != {GRANT} (the expired grant)")


def check_journal(events):
    """The archive's first lease expires and its task is reassigned at epoch 2; the live
    lease is renewed past the accept."""
    for record in events:
        require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
    closed = [(r["detail"].get("role_id"), r["detail"].get("reason"), r["detail"].get("link"))
              for r in events if r["event"]["kind"] == "task_closed" and "line" not in r["detail"]]
    if closed != [("archive", "lease_expired", "lease_expired")]:
        raise Fault("lease_not_expired", f"closed without a result: {closed}")
    offered = [wire_epoch(r["detail"]) for r in events
               if r["event"]["kind"] == "task_offered" and r["detail"]["role_id"] == "archive"]
    if offered != [1, 2]:
        raise Fault("not_reassigned", f"archive offered at epochs {offered}")
    renewed = [r for r in events if r["event"]["kind"] == "lease_renewed"
               and r["detail"]["role_id"] == "live"]
    if not renewed:
        raise Fault("renewal_missing", "the live lease was never renewed past its accept")


def check_dispatch(work):
    """Every fetch the partitioned generation dispatched precedes its replacement's first."""
    if not (work / "markers" / "dark").exists():
        raise Fault("partition_missing", "the archive link never went dark")
    stamps = [json.loads(line) for line in (work / "stamps-archive").read_text().splitlines()]
    order = list(dict.fromkeys(pid for pid, _, _ in stamps))
    if len(order) != 2:
        raise Fault("generations_wrong", f"archive fetches came from {len(order)} workers")
    first = [(t, url) for pid, t, url in stamps if pid == order[0]]
    second = min(t for pid, t, _ in stamps if pid == order[1])
    late = [url for t, url in first if t >= second]
    if late:
        raise Fault("holders_overlapped", f"partitioned worker dispatched {late} after its "
                                          f"replacement started")
    return len(first)


def check_lease(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        setup(engine, work)
        done = subprocess.run([str(engine), "run", str(work / "run.json"), "--policy",
                               str(work / "policy.json"), "--state-dir", str(work / "state"),
                               "--mesh", str(work / "mesh.json")],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
        if done.returncode != 0:
            raise Fault("engine_failed", done.stderr.strip())
        report = json.loads(done.stdout)
        state = work / "state"
        events = journal(state)
        check_dispatch(work)
        check_report(report)
        check_journal(events)
        check_evidence("lease", report, state)
        replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                                  capture_output=True, text=True, timeout=TIMEOUT_S,
                                  env=engine_env())
        if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
            raise Fault("replay_mismatch", replayed.stderr.strip())
        return sum(1 for r in events if r["event"]["kind"] == "lease_renewed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        renewals = check_lease(args.mutant)
    except Fault as fault:
        sys.exit(f"lease check failed: {fault}")
    print(f"lease: {renewals} renewals journaled; the partitioned archive lease expired, its "
          f"grant stayed reserved and the task was reassigned at epoch 2 and settled; the "
          f"partitioned worker dispatched nothing after its replacement started; replay "
          f"byte-identical")


if __name__ == "__main__":
    main()
