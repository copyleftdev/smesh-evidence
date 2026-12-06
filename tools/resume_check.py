#!/usr/bin/env python3
"""Coordinator crash and resume witness (RFC-0003: SMEV-032, SMEV-033).

One gym world runs uninterrupted with a provider (tools/fake_jev.py, contrarian) through
the exec adapter (tools/gym_serve.py, which logs every request it receives). Then, for
every journal line N of that run, a fresh run is killed just before line N is written,
after every effect that precedes it (`SMESH_EVIDENCE_CRASH_AT`, witness builds only), once
cleanly and once with half of line N written. Each crashed run is resumed with
`smesh-evidence resume`, and a few are crashed again while resuming and resumed again.
A run that sealed but crashed before writing its report is resumed too.

For every crash:

  - the journal a crash leaves holds every line before N, and nothing else complete;
  - every request the source received, across all processes, is paid for: requests
    served <= tickets committed or still reserved (nothing refunded, nothing re-sent
    under a ticket already spent);
  - the resumed run ends with the uninterrupted run's facet outcomes, or an honest
    failure: a facet the uninterrupted run accepted may end unaccepted only if the run
    names the interrupted work (`fetch_uncertain`, or `budget_exhausted` by the
    reservation it keeps), and no facet is ever accepted that the uninterrupted run
    did not accept; fewer than half the cases may fail honestly;
  - committed plus reserved never exceeds the root budget;
  - the report and every journal event validate, and replay of the resumed state is
    byte-identical.

Mutants: `interrupted_resent` sends an interrupted request again under its old ticket;
`journal_write_behind` writes each line only when the next is appended.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from check import Fault  # noqa: E402
from engine_gym import WORKERS, build_engine, engine_env, require_valid, schemas  # noqa: E402
from gym.contract import SIZE_CAP, policy_document, run_request  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.world import build  # noqa: E402
from gym_check import NONCES  # noqa: E402

MUTANTS = {"interrupted_resent": "mutant-interrupted-resent",
           "journal_write_behind": "mutant-journal-write-behind"}
WORLD = 0  # [C] one tuning world: crash points, not worlds, are what this witness sweeps
ROUTER = {"shortlist": 8, "margin": 0, "confidence_floor": 0.5, "timeout_ms": 2000}
MODEL_ATTEMPTS = 10_000  # [B] schema maximum; never the binding constraint here
# [C] Root budget over the oracle's cost: two more HTTP attempts and two size caps per
# crash a case can suffer (a run and its resume), so an interrupted request, whose
# reservation is never refunded, still leaves room to retry it.
SPARE_CRASHES = 2
DOUBLE_EVERY, DOUBLE_AFTER = 7, 5  # [C] every 7th crash point also crashes the resume
TIMEOUT_S = 120
DIMS = ("http_attempts", "body_bytes", "model_attempts", "delegations")


class Setup:
    def __init__(self, engine, scratch):
        self.engine, self.scratch = engine, Path(scratch)
        self.world = build(NONCES[0], WORLD)
        _, cost = analyze(self.world, run_request(self.world, 0, 0))
        spare = SPARE_CRASHES
        run = run_request(self.world, cost["http_attempts"] + spare,
                          cost["body_bytes"] + spare * SIZE_CAP, MODEL_ATTEMPTS, ROUTER)
        self.budget = run["budget"]
        (self.scratch / "run.json").write_text(json.dumps(run))
        (self.scratch / "policy.json").write_bytes(policy_document(self.world, ROUTER))
        self.validators = schemas()
        self.honest = []  # cases that ended in an honest failure

    def adapter(self, log):
        return ["--router", f"{sys.executable} {ROOT / 'tools/fake_jev.py'} --mode contrarian",
                "--exec", sys.executable, str(ROOT / "tools/gym_serve.py"),
                "--nonce", self.world.nonce.hex(), "--index", str(self.world.index),
                "--log", str(log)]

    def engine_run(self, args, crash=None):
        extra = {"SMESH_EVIDENCE_CRASH_AT": crash} if crash else None
        return subprocess.run([str(self.engine), *args], capture_output=True, text=True,
                              timeout=TIMEOUT_S, env=engine_env(extra))

    def start(self, work, crash=None):
        state = work / "state"
        args = ["run", str(self.scratch / "run.json"), "--policy",
                str(self.scratch / "policy.json"), "--state-dir", str(state)]
        return self.engine_run(args + self.adapter(work / "log-0"), crash)

    def resume(self, work, n, crash=None):
        args = ["resume", "--state-dir", str(work / "state")]
        return self.engine_run(args + self.adapter(work / f"log-{n}"), crash)


def lines(path):
    return path.read_text().splitlines() if path.exists() else []


def served(work):
    return sum(len(lines(log)) for log in work.glob("log-*"))


def outcomes(report):
    return {f["facet_id"]: (f["state"], f["reason_codes"]) for f in report["facets"]}


def honest(got, want, skipped):
    """A facet the uninterrupted run accepted may end unaccepted if the run says why: the
    facet names the interrupted request (`fetch_uncertain`) or the budget it kept
    reserved, or the run's skips name a URL lost as `fetch_uncertain` (an interrupted
    robots.txt blocks its whole origin, RFC-0002 step 2)."""
    told = bool({"fetch_uncertain", "budget_exhausted"} & set(got[1])) or \
        "fetch_uncertain" in skipped
    return want[0] == "accepted" and got[0] != "accepted" and told


def check_resumed(setup, work, report, baseline, label):
    state = work / "state"
    require_valid(setup.validators["run-report"], report, "report_schema_invalid")
    for line in lines(state / "journal.jsonl"):
        require_valid(setup.validators["journal-event"], json.loads(line)["event"],
                      "journal_schema_invalid")
    tickets = report["committed"]["http_attempts"] + report["reserved"]["http_attempts"]
    if served(work) > tickets:
        raise Fault("unaccounted_request",
                    f"{label}: source served {served(work)} requests, {tickets} tickets")
    for dim in DIMS:
        if report["committed"][dim] + report["reserved"][dim] > setup.budget[dim]:
            raise Fault("root_cap_exceeded", f"{label}: {dim}")
    want = outcomes(baseline)
    skipped = set(json.loads((state / "skips.json").read_text()).values())
    for facet, got in outcomes(report).items():
        if got != want[facet] and not honest(got, want[facet], skipped):
            raise Fault("resume_changed_outcome", f"{label}: {facet} {got}, want {want[facet]}")
    if report["outcome"] != baseline["outcome"]:
        setup.honest.append(label)
    replayed = setup.engine_run(["replay", "--state-dir", str(state)])
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", f"{label}: {replayed.stderr.strip()}")


def finish(setup, work, label, first=1):
    """Resume until the run seals (a resume may itself be crashed); return the report."""
    done = setup.resume(work, first)
    if done.returncode != 0:
        raise Fault("resume_failed", f"{label}: {done.stderr.strip()}")
    return json.loads(done.stdout)


def crash_at(setup, baseline, total, n, torn):
    label = f"crash before line {n}{' (torn)' if torn else ''}"
    work = setup.scratch / f"c{n}{'t' if torn else ''}"
    work.mkdir()
    crashed = setup.start(work, f"{n}:torn" if torn else str(n))
    if crashed.returncode == 0:
        raise Fault("crash_missed", label)
    kept = (work / "state/journal.jsonl").read_text().count("\n")
    if n % DOUBLE_EVERY == 0 and not torn and n + DOUBLE_AFTER <= total:
        again = setup.resume(work, 1, str(n + DOUBLE_AFTER))
        if again.returncode == 0:
            raise Fault("crash_missed", f"{label}, resumed and crashed again")
        report = finish(setup, work, label + ", twice", first=2)
    else:
        report = finish(setup, work, label)
    check_resumed(setup, work, report, baseline, label)
    return label, kept


def sealed_unreported(setup, baseline):
    """Sealed, then crashed before the report was written: resume writes it."""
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
    report = finish(setup, work, "sealed, report unwritten")
    if report != json.loads(done.stdout):
        raise Fault("resume_changed_outcome", "sealed run resumed to a different report")
    check_resumed(setup, work, report, baseline, "sealed, report unwritten")


def check_resume(mutant=None, stride=1):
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
        total = len(lines(base / "state/journal.jsonl"))
        points = [(n, torn) for n in range(1, total + 1, stride) for torn in (False, True)]
        pool = ThreadPoolExecutor(WORKERS)
        try:
            jobs = [pool.submit(crash_at, setup, baseline, total, *p) for p in points]
            results = [job.result() for job in jobs]  # the first fault stops the sweep
        finally:
            pool.shutdown(cancel_futures=True)
        for (n, torn), (label, kept) in zip(points, results):
            if kept != n - 1:
                raise Fault("journal_not_ahead", f"{label}: {kept} lines on disk, want {n - 1}")
        sealed_unreported(setup, baseline)
        if len(setup.honest) * 2 > len(points):
            raise Fault("resume_mostly_failed",
                        f"{len(setup.honest)} of {len(points)} resumed runs failed honestly")
        return total, len(points), len(setup.honest)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    parser.add_argument("--stride", type=int, default=1)
    args = parser.parse_args()
    try:
        total, crashes, failed = check_resume(args.mutant, args.stride)
    except Fault as fault:
        sys.exit(f"resume check failed: {fault}")
    print(f"resume: {crashes} crashes over a {total}-line journal (every line, clean and "
          f"torn; every {DOUBLE_EVERY}th crashed again while resuming) and one sealed run "
          f"without its report all resumed; every request served was paid for, no root cap "
          f"exceeded; {crashes - failed} reached the uninterrupted outcome and {failed} an "
          f"honest failure; replay byte-identical")


if __name__ == "__main__":
    main()
