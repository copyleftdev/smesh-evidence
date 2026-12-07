#!/usr/bin/env python3
"""Mesh coordinator crash and resume witness (RFC-0003 SMEV-037).

The City of Tern mesh (fixtures/m2), leased, over pipes. Every fetch of either role goes
through `tools/lease_fetch.py`, held FETCH_MS and stamped on the host's monotonic clock,
together with which coordinator started the worker (`SMESH_WITNESS_TAG`, inherited).

The mesh runs once uninterrupted. Then, for every line N of that journal, a fresh run is
killed just before line N is written (`SMESH_EVIDENCE_CRASH_AT`, witness builds only)
and resumed with `smesh-evidence resume --mesh`. The workers the crashed coordinator
started are left running as orphans, as a real crash would leave them. For every crash:

  - the journal holds exactly the N - 1 lines before the crash;
  - every assignment the crash left open is closed `coordinator_interrupted`, its grant
    stays reserved, and the task is reassigned to a worker the resumed run starts;
  - no orphan dispatches after the replacement for its role has: the resumed coordinator
    waits one TTL, by which time every orphan's lease has run out;
  - the resumed run ends as the uninterrupted one did, or honestly: a facet may end
    unaccepted only as `assignment_lost`, and fewer than half the cases may;
  - committed plus reserved never exceeds the root budget;
  - the report and every journal event validate and replay is byte-identical.

A sealed run whose report was never written is resumed too, to the same report.

Mutant `resume_reassigns_at_once`: the resumed coordinator reassigns an orphaned task at
once, while the orphan still holds its lease; the witness must fail with
`holders_overlapped`.

    python3 tools/mesh_resume_check.py [--mutant resume_reassigns_at_once]
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault  # noqa: E402
from engine_gym import WORKERS, build_engine, engine_env, require_valid  # noqa: E402
from envelope_check import public, seed  # noqa: E402
from lease_check import documents  # noqa: E402
from mesh_check import KEYS, ROOT, SCRIPT, TIMEOUT_S, VALIDATORS, journal  # noqa: E402

MUTANTS = {"resume_reassigns_at_once": "mutant-resume-reassigns-at-once"}
# [C] Each fetch is held less than one TTL (lease_check.TTL_MS, 600 ms), so an orphan is
# still dispatching inside its lease when an eager replacement would start.
FETCH_MS = 500
DIMS = ("http_attempts", "body_bytes", "model_attempts", "delegations")


class Setup:
    def __init__(self, engine, scratch):
        self.engine, self.scratch = engine, Path(scratch)
        documents(self.scratch)
        registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                             for k, i in KEYS.items()]}
        (self.scratch / "keys.json").write_text(json.dumps(registry))
        for label, issuer in KEYS.items():
            (self.scratch / f"{issuer}.seed").write_text(seed(label).hex())
        self.run = json.loads((self.scratch / "run.json").read_text())
        self.honest = []

    def worker(self, work, role):
        adapter = [sys.executable, str(ROOT / "tools/fixture_serve.py"), "--script",
                   str(SCRIPT)]
        return [str(self.engine), "worker", str(self.scratch / "run.json"), "--policy",
                str(self.scratch / "policy.json"), "--role", role, "--seed-file",
                str(self.scratch / f"{role}.seed"), "--registry",
                str(self.scratch / "keys.json"), "--artifact-store", str(work / "store"),
                "--exec", sys.executable, str(ROOT / "tools/lease_fetch.py"), "--stamps",
                str(work / f"stamps-{role}"), "--delay-ms", str(FETCH_MS), "--", *adapter]

    def mesh(self, work):
        config = {"coordinator_key_id": "coordinator.k1",
                  "coordinator_seed_file": str(self.scratch / "coordinator.seed"),
                  "registry": str(self.scratch / "keys.json"),
                  "artifact_store": str(work / "store"),
                  "workers": {r: self.worker(work, r) for r in ("live", "archive")}}
        (work / "mesh.json").write_text(json.dumps(config))

    def engine_run(self, args, tag, crash=None, out=None):
        """Output goes to files, not pipes: workers inherit the coordinator's stderr, and
        waiting on a pipe would wait for every orphan to exit, not for the crash."""
        extra = {"SMESH_WITNESS_TAG": tag}
        if crash:
            extra["SMESH_EVIDENCE_CRASH_AT"] = str(crash)
        out = out or Path(tempfile.mkdtemp(dir=self.scratch))
        with (out / f"{tag}.out").open("w+") as stdout, \
                (out / f"{tag}.err").open("w+") as stderr:
            done = subprocess.run([str(self.engine), *args], stdout=stdout, stderr=stderr,
                                  text=True, timeout=TIMEOUT_S, env=engine_env(extra))
            stdout.seek(0)
            stderr.seek(0)
            return subprocess.CompletedProcess(done.args, done.returncode, stdout.read(),
                                               stderr.read())

    def start(self, work, crash=None):
        self.mesh(work)
        return self.engine_run(["run", str(self.scratch / "run.json"), "--policy",
                                str(self.scratch / "policy.json"), "--state-dir",
                                str(work / "state"), "--mesh", str(work / "mesh.json")],
                               "crashed" if crash else "first", crash, work)

    def resume(self, work):
        done = self.engine_run(["resume", "--state-dir", str(work / "state"), "--mesh",
                                str(work / "mesh.json")], "resumed", out=work)
        if done.returncode != 0:
            raise Fault("resume_failed", f"{work.name}: {done.stderr.strip()}")
        return json.loads(done.stdout)


def stamps(work, role):
    path = work / f"stamps-{role}"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() \
        else []


def check_overlap(work, label):
    """Per role, every orphan dispatch precedes the first by a worker the resumed run
    started."""
    for role in ("live", "archive"):
        marks = stamps(work, role)
        resumed = [t for _, t, _, tag in marks if tag == "resumed"]
        if not resumed:
            continue
        late = [url for _, t, url, tag in marks if tag == "crashed" and t >= min(resumed)]
        if late:
            raise Fault("holders_overlapped", f"{label}: an orphaned {role} worker dispatched "
                                              f"{late} after its replacement started")


def honest(facet):
    return facet["state"] != "accepted" and "assignment_lost" in facet["reason_codes"]


def check_resumed(setup, work, report, baseline, label):
    state = work / "state"
    require_valid(VALIDATORS["run-report"], report, "report_schema")
    for record in journal(state):
        require_valid(VALIDATORS["journal-event"], record["event"], "journal_schema")
    for dim in DIMS:
        if report["committed"][dim] + report["reserved"][dim] > setup.run["budget"][dim]:
            raise Fault("root_cap_exceeded", f"{label}: {dim}")
    want = {f["facet_id"]: f for f in baseline["facets"]}
    for facet in report["facets"]:
        base = want[facet["facet_id"]]
        same = (facet["state"], facet["reason_codes"]) == (base["state"],
                                                          base["reason_codes"])
        if not same and not honest(facet):
            raise Fault("resume_changed_outcome", f"{label}: {facet}, want {base}")
    if report["outcome"] != baseline["outcome"]:
        setup.honest.append(label)
    replayed = setup.engine_run(["replay", "--state-dir", str(state)], "replay")
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"{label}: {replayed.stderr.strip()}")


def interrupted(work):
    return [r["detail"]["role_id"] for r in journal(work / "state")
            if r["event"]["kind"] == "task_closed"
            and r["detail"].get("reason") == "coordinator_interrupted"]


def crash_at(setup, baseline, n):
    label = f"crash before line {n}"
    work = setup.scratch / f"c{n}"
    work.mkdir()
    crashed = setup.start(work, n)
    kept = (work / "state/journal.jsonl").read_text().count("\n")
    if crashed.returncode == 0:
        # Renewals are timed by the wall clock, so a run may be a line or two shorter
        # than the baseline; a crash point past its end is not a case.
        if kept < n:
            return None
        raise Fault("crash_missed", label)
    if kept != n - 1:
        raise Fault("journal_not_ahead", f"{label}: {kept} lines on disk, want {n - 1}")
    report = setup.resume(work)
    check_overlap(work, label)
    check_resumed(setup, work, report, baseline, label)
    return len(interrupted(work))


def sealed_unreported(setup, baseline):
    """Sealed, then crashed before the report was written: resume writes the same one."""
    work = setup.scratch / "sealed"
    work.mkdir()
    done = setup.start(work)
    if done.returncode != 0:
        raise Fault("engine_failed", done.stderr.strip())
    state = work / "state"
    for name in ("report.json", "skips.json"):
        (state / name).unlink()
    shutil.rmtree(state / "evidence")
    (state / "evidence").mkdir()
    report = setup.resume(work)
    if report != json.loads(done.stdout):
        raise Fault("resume_changed_outcome", "sealed mesh run resumed to a different report")
    check_resumed(setup, work, report, baseline, "sealed, report unwritten")


def check_mesh_resume(mutant=None):
    features = ",".join(f for f in (MUTANTS.get(mutant), "witness-crash") if f)
    engine = build_engine(features)
    with tempfile.TemporaryDirectory() as scratch:
        setup = Setup(engine, scratch)
        base = setup.scratch / "baseline"
        base.mkdir()
        done = setup.start(base)
        if done.returncode != 0:
            raise Fault("engine_failed", done.stderr.strip())
        baseline = json.loads(done.stdout)
        total = len(journal(base / "state"))
        pool = ThreadPoolExecutor(WORKERS)
        try:
            jobs = [pool.submit(crash_at, setup, baseline, n) for n in range(1, total + 1)]
            results = [job.result() for job in jobs]  # the first fault stops the sweep
            cases = [r for r in results if r is not None]
            reassigned = sum(cases)
        finally:
            pool.shutdown(cancel_futures=True)
        sealed_unreported(setup, baseline)
        if len(setup.honest) * 2 > len(cases) or len(cases) * 10 < total * 9:
            raise Fault("resume_mostly_failed",
                        f"{len(setup.honest)} of {len(cases)} resumed runs failed honestly, "
                        f"{total - len(cases)} crash points never reached")
        return len(cases), reassigned, len(setup.honest)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        total, reassigned, failed = check_mesh_resume(args.mutant)  # total: cases run
    except Fault as fault:
        sys.exit(f"mesh resume check failed: {fault}")
    print(f"mesh resume: crashed the coordinator before each of {total} journal lines and "
          f"resumed; {reassigned} open assignments interrupted and reassigned after one TTL; "
          f"no orphan dispatched after its replacement; {total - failed} reached the "
          f"uninterrupted outcome, {failed} failed honestly; no cap exceeded; a sealed run "
          f"without its report resumed to the same report; replay byte-identical")


if __name__ == "__main__":
    main()
