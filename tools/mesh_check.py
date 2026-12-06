"""RFC-0006 mesh witness (SMEV-012, SMEV-020, SMEV-021, SMEV-022, and SMEV-011's "no
evidence accepted" half).

One mesh on the City of Tern fixture (fixtures/m2): a `live` role that senses the shared
signal and an `archive` role configured never to sense it. Each role is a real engine
worker process with its own fixture fetcher. Scenarios:

  happy          both settle: satisfied, the archive got its explicit offer and no signal
  stale-worker   the archive's first worker goes silent; the task is reassigned at epoch 2;
                 the first worker's late epoch-1 result is rejected `stale_fence` and the
                 epoch-2 result settles (SMEV-020)
  archive-killed the archive is killed after accepting, before settlement, and so is its
                 reassigned successor: the run seals partial with `earlier` unresolved and
                 both grants still reserved
  foreign-key    the archive's result is signed by an unpinned key: rejected
                 (unknown_key), no evidence from it, `earlier` unresolved
  remote-completed the archive's worker finishes but its signed result is dropped: over A2A
                 the remote reports COMPLETED, which must not count (SMEV-022)
  forged-excerpt the result is validly signed but its excerpt is not in the artifact:
                 the coordinator re-reads the artifact and admits nothing

Every scenario runs over pipes, over QUIC (each worker behind `smesh-evidence quic-bridge`)
and over A2A (behind `smesh-evidence a2a-bridge`), with the same expectations except the
reason a lost link names. Two last checks: a QUIC bridge pinned to the wrong certificate
must never join, and an A2A peer offering only another protocol version must never be
sent a task.

Every run must validate against the schemas, replay byte-identically offline with no
processes or keys, and never commit or reserve more than its cap. Every accepted excerpt is
recomputed here from the stored artifact. Fixture keys come from public labels and are
test-only.

    python3 tools/mesh_check.py [--mutant NAME]  (see MUTANTS)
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
MUTANTS = {"unreached_branch_complete": "mutant-unreached-branch-complete",
           "fence_not_bumped": "mutant-fence-not-bumped",
           "quic_pin_ignored": "mutant-quic-pin-ignored",
           "a2a_status_trusted": "mutant-a2a-status-trusted"}
TRANSPORTS = ("pipe", "quic", "a2a")
KEYS = {"coordinator.k1": "coordinator", "live.k1": "live", "archive.k1": "archive"}
TIMEOUT_S = 120
VALIDATORS = schemas()
# Budget 8 attempts, 65 536 bytes, 4 delegations over 2 roles x (1 + reassign_limit 1).
GRANT = {"http_attempts": 2, "body_bytes": 16384, "model_attempts": 0, "delegations": 1}
TWO_GRANTS = {k: 2 * v for k, v in GRANT.items()}
NONE = {"http_attempts": 0, "body_bytes": 0, "model_attempts": 0, "delegations": 0}
ACCEPTED = {"state": "accepted", "reason_codes": []}


def lost(how):
    """A lost assignment, by how its last worker ended: `killed` (its process died) or
    `ended` (it finished without a verified result). Pipes and QUIC only see the link
    close; A2A names the remote task state, which is never taken as a result."""
    return {"state": "unresolved", "reason_codes": ["assignment_lost", how]}


LINK_ENDS = {"pipe": {"killed": "worker_lost", "ended": "worker_lost"},
             "quic": {"killed": "worker_lost", "ended": "worker_lost"},
             "a2a": {"killed": "a2a_failed", "ended": "a2a_completed_unverified"}}


def resolve(facet, transport):
    codes = [LINK_ENDS[transport].get(c, c) for c in facet["reason_codes"]]
    return dict(facet, reason_codes=codes)


# name: (archive fault, outcome, earlier facet, reserved budget, archive rejections,
#        archive worker generations, i.e. fencing epochs offered)
SCENARIOS = {
    "happy": (None, "satisfied", ACCEPTED, NONE, [], 1),
    "stale-worker": ("stale", "satisfied", ACCEPTED, GRANT, ["stale_fence"], 2),
    "archive-killed": ("kill-after-accept", "partial", lost("killed"), TWO_GRANTS, [], 2),
    "foreign-key": ("foreign-key", "partial", lost("ended"), TWO_GRANTS,
                    ["unknown_key", "unknown_key"], 2),
    "remote-completed": ("swallow-result", "partial", lost("ended"), TWO_GRANTS, [], 2),
    "forged-excerpt": ("forge-excerpt", "partial",
                       {"state": "unresolved", "reason_codes": ["evidence_rejected"]},
                       NONE, [], 1),
}


def worker(engine, work, role):
    return [str(engine), "worker", str(FIXTURE / "run.json"), "--policy",
            str(FIXTURE / "policy.json"), "--role", role, "--seed-file",
            str(work / f"{role}.seed"), "--registry", str(work / "keys.json"),
            "--artifact-store", str(work / "store"), "--exec", sys.executable,
            str(ROOT / "tools/fixture_serve.py"), "--script", str(SCRIPT)]


def bridged(engine, command, transport, cert=None, version=None):
    """Run `command` behind the transport's bridge. `cert` overrides the QUIC pin and
    `version` the A2A version the bridge advertises."""
    if transport == "a2a":
        advertise = ["--protocol-version", version] if version else []
        return [str(engine), "a2a-bridge", *advertise, "--", *command]
    pin = ["env", f"SMESH_QUIC_CERT={cert}"] if cert else []
    return [*pin, str(engine), "quic-bridge", "--", *command]


def setup(engine, work, fault, transport="pipe", archive_cert=None, archive_version=None):
    registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                         for k, i in KEYS.items()]}
    (work / "keys.json").write_text(json.dumps(registry))
    for label, issuer in KEYS.items():
        (work / f"{issuer}.seed").write_text(seed(label).hex())
    archive = worker(engine, work, "archive")
    if fault:
        (work / "markers").mkdir()
        archive = [sys.executable, str(ROOT / "tools/mesh_fault.py"), fault,
                   "--key-label", "archive.k1", "--marker-dir", str(work / "markers"),
                   "--", *archive]
    live = worker(engine, work, "live")
    if transport != "pipe":
        live = bridged(engine, live, transport)
        archive = bridged(engine, archive, transport, archive_cert, archive_version)
    config = {"coordinator_key_id": "coordinator.k1",
              "coordinator_seed_file": str(work / "coordinator.seed"),
              "registry": str(work / "keys.json"), "artifact_store": str(work / "store"),
              "workers": {"live": live, "archive": archive}}
    if transport == "quic":
        config["quic_dir"] = str(work / "quic")
    if transport == "a2a":
        config["a2a"] = True
    (work / "mesh.json").write_text(json.dumps(config))


def run_mesh(engine, work, fault, transport="pipe", archive_cert=None, archive_version=None):
    setup(engine, work, fault, transport, archive_cert, archive_version)
    done = subprocess.run([str(engine), "run", str(FIXTURE / "run.json"), "--policy",
                           str(FIXTURE / "policy.json"), "--state-dir", str(work / "state"),
                           "--mesh", str(work / "mesh.json")],
                          capture_output=True, text=True, timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", done.stderr.strip())
    return json.loads(done.stdout)


def journal(state):
    return [json.loads(line) for line in (state / "journal.jsonl").read_text().splitlines()]


def wire_epoch(detail):
    return json.loads(detail["line"])["envelope"]["fence_epoch"]


def check_stale(name, events, work):
    """The superseded generation's result, identified by the message ID the proxy recorded,
    is rejected `stale_fence` and never settles the task."""
    marker = work / "markers" / "stale-sent"
    if not marker.exists():
        return
    stale = marker.read_text()
    fates = [(r["event"]["kind"], r["detail"].get("reason")) for r in events
             if "line" in r["detail"]
             and json.loads(r["detail"]["line"])["envelope"]["message_id"] == stale]
    if fates != [("envelope_rejected", "stale_fence")]:
        raise Fault("stale_result_admitted", f"{name}: {stale} -> {fates}")


def check_messages(name, events, expect):
    """Explicit assignment reaches and is accepted by every generation; the signal reaches
    only the live role. Each archive generation gets the next fencing epoch, and only a
    message of the current generation can settle the task (RFC-0006, SMEV-020)."""
    *_, rejects, generations = expect
    by_kind = {}
    for record in events:
        require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
        role = record["detail"].get("role_id")
        by_kind.setdefault(record["event"]["kind"], []).append((role, record["detail"]))
    if [r for r, _ in by_kind.get("signal_sent", [])] != ["live"]:
        raise Fault("signal_wrong", f"{name}: {by_kind.get('signal_sent')}")
    epochs = {kind: {role: [wire_epoch(d) for r, d in by_kind.get(kind, []) if r == role]
                     for role in ("live", "archive")}
              for kind in ("task_offered", "task_accepted")}
    want = {"live": [1], "archive": list(range(1, generations + 1))}
    if epochs["task_offered"] != want:
        raise Fault("assignment_missing", f"{name}: offered at {epochs['task_offered']}")
    if epochs["task_accepted"] != want:
        raise Fault("accept_missing", f"{name}: accepted at {epochs['task_accepted']}")
    reasons = [d["reason"] for r, d in by_kind.get("envelope_rejected", []) if r == "archive"]
    if reasons != rejects:
        raise Fault("rejection_wrong", f"{name}: {reasons} != {rejects}")
    settled = [wire_epoch(d) for r, d in by_kind.get("task_closed", [])
               if r == "archive" and "line" in d]
    if any(epoch != generations for epoch in settled):
        raise Fault("stale_result_admitted", f"{name}: archive settled at epoch {settled}")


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


def check_report(name, report, expect, transport):
    _, outcome, earlier, reserved, *_ = expect
    earlier = resolve(earlier, transport)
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


def check_scenario(engine, work, name, expect, transport):
    report = run_mesh(engine, work, expect[0], transport)
    state = work / "state"
    check_report(name, report, expect, transport)
    check_stale(name, journal(state), work)
    check_messages(name, journal(state), expect)
    check_evidence(name, report, state)
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"{name}: {replayed.stderr.strip()}")


def check_pinning(engine, work):
    """A bridge that pins any certificate but the coordinator's never joins: its TLS
    handshake fails, each archive generation's link closes before any message, and
    `earlier` is lost (SMEV-021)."""
    wrong = work / "other-cert.der"
    wrong.write_bytes(b"not the coordinator's certificate")
    report = run_mesh(engine, work, None, "quic", wrong)
    accepted = [r["detail"]["role_id"] for r in journal(work / "state")
                if r["event"]["kind"] == "task_accepted"]
    earlier = next(f for f in report["facets"] if f["facet_id"] == "earlier")
    if accepted != ["live"] or earlier["reason_codes"] != ["assignment_lost", "worker_lost"]:
        raise Fault("pin_ignored", f"quic: accepted {accepted}, earlier {earlier}")


def check_versioning(engine, work):
    """An A2A peer whose Agent Card offers only another protocol version is never sent a
    message: the archive never accepts and `earlier` is lost (SMEV-022)."""
    report = run_mesh(engine, work, None, "a2a", archive_version="0.3")
    accepted = [r["detail"]["role_id"] for r in journal(work / "state")
                if r["event"]["kind"] == "task_accepted"]
    earlier = next(f for f in report["facets"] if f["facet_id"] == "earlier")
    want = ["assignment_lost", "a2a_version_unsupported"]
    if accepted != ["live"] or earlier["reason_codes"] != want:
        raise Fault("version_not_negotiated", f"a2a: accepted {accepted}, earlier {earlier}")


def check_mesh(mutant=None):
    """Every scenario over pipes, then over QUIC, then the pinning check."""
    engine = build_engine(MUTANTS.get(mutant))
    names = []
    with tempfile.TemporaryDirectory() as scratch:
        for transport in TRANSPORTS:
            for name, expect in SCENARIOS.items():
                work = Path(scratch) / transport / name
                work.mkdir(parents=True)
                check_scenario(engine, work, f"{transport}/{name}", expect, transport)
                names.append(f"{transport}/{name}")
        work = Path(scratch) / "quic-pinning"
        work.mkdir()
        check_pinning(engine, work)
        work = Path(scratch) / "a2a-versioning"
        work.mkdir()
        check_versioning(engine, work)
    return names


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        names = check_mesh(args.mutant)
    except Fault as fault:
        sys.exit(f"mesh check failed: {fault}")
    print(f"mesh: {len(names)} scenarios ({', '.join(names)}); explicit assignment reached the "
          f"role that never senses the signal; a stale worker's result was fenced and its "
          f"replacement settled; lost assignments seal partial with every lost grant kept "
          f"reserved; rejected envelopes and unverified excerpts admit no evidence; "
          f"replay byte-identical; same verdicts over QUIC and A2A; a wrongly pinned bridge and "
          f"a version-mismatched A2A peer never joined")


if __name__ == "__main__":
    main()
