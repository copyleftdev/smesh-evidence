#!/usr/bin/env python3
"""Live connection faults end one URL, never the run (RFC-0003, SMEV-028; SMEV-006 live).

Runs `smesh-evidence run --live` against a raw local server that misbehaves per host
(names resolve through a hosts file to 127.0.0.1, the one exempted address). The policy
sets a 300 ms read timeout and tries each URL twice; pacing and the circuit stay out of
the way.

  ok.test       answers normally                    accepted
  hang.test     robots.txt fine; /page never answers    two `fetch_timeout` attempts
  garbled.test  robots.txt fine; /page is not HTTP      two `fetch_protocol` attempts
  refused.test  nothing listens on its port             robots.txt: one `fetch_io`

The run must seal `partial`, not `failed`: ok.test's facet accepted and the other three
`blocked` with `fetch_uncertain`. Every fault is journaled as `operation_uncertain` with
its code, and keeps its ticket reserved (delivery unknown, RFC-0003): reserved HTTP
attempts must equal the faults, committed attempts the settled operations. Replay must be
byte-identical with the server stopped.

Mutants: `fault_ends_run` lets a connection fault end the run (the M0 behaviour);
`timeout_refund` (SMEV-006) refunds an uncertain ticket.
"""

import argparse
import hashlib
import json
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from check import Fault  # noqa: E402
from engine_gym import build_engine, engine_env, require_valid, schemas  # noqa: E402

MUTANTS = {"fault_ends_run": "mutant-fault-ends-run", "timeout_refund": "mutant-timeout-refund"}
TIMEOUT_S = 120
FACT = "The fact is"
ATTEMPTS, IO_MS, HANG_S = 2, 300, 3
# facet -> host; every host serves its fact at /page
HOSTS = ["ok", "hang", "garbled", "refused"]
FAULTS = {"hang": ["fetch_timeout"] * ATTEMPTS, "garbled": ["fetch_protocol"] * ATTEMPTS,
          "refused": ["fetch_io"]}


class Raw(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request.makefile("rb")
        head = [stream.readline().decode("latin-1").strip()]
        while head[-1]:
            head.append(stream.readline().decode("latin-1").strip())
        path = head[0].split(" ")[1] if " " in head[0] else ""
        host = next((h.split(":", 1)[1].strip() for h in head
                     if h.lower().startswith("host:")), "").split(":")[0]
        self.server.log.append((host, path))
        if path == "/page" and host == "hang.test":
            time.sleep(HANG_S)
            return
        if path == "/page" and host == "garbled.test":
            self.request.sendall(b"NOT HTTP AT ALL\r\n\r\n")
            return
        body = (b"User-agent: *\nDisallow:\n" if path == "/robots.txt"
                else f"{FACT} forty-two.\n".encode())
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
                             + body)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def free_port():
    """A loopback port nothing listens on (bound, then closed)."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def documents(port, dead_port):
    def url(name, path="/page"):
        return f"http://{name}.test:{dead_port if name == 'refused' else port}{path}"
    profiles = {f"p-{h}": {"rule": "line_prefix", "sources": [url(h)], "template": FACT}
                for h in HOSTS}
    policy = {"contract_version": "0.1", "policy_id": "live-faults-v1",
              "attempts_per_url": ATTEMPTS, "redirect_cap": 5, "size_cap_bytes": 4096,
              "robots": "fail_closed", "extractor": "markdown-links-v1",
              "seeds": [url(h) for h in HOSTS], "profiles": profiles,
              "network": {"allow_addresses": ["127.0.0.1/32"],
                          "pacing": {"min_interval_ms": 0, "retry_after_ceiling_s": 0},
                          "circuit": {"consecutive_failures": 1000, "cooldown_ms": 0,
                                      "probes": 1, "consecutive_successes": 1},
                          "timeouts": {"connect_ms": 2000, "io_ms": IO_MS}}}
    policy_bytes = json.dumps(policy, indent=1, sort_keys=True).encode()
    run = {"contract_version": "0.1", "run_id": "live-faults-01",
           "goal": "Does a live connection fault end only its URL?", "mode": "local",
           "policy_digest": "sha256:" + hashlib.sha256(policy_bytes).hexdigest(),
           "created_at": "2026-12-06T06:00:00Z", "deadline": "2026-12-06T06:01:00Z",
           "seed": 7, "crawl_depth": 1, "delegation_depth": 0,
           "allowed_origins": sorted(url(h, "") for h in HOSTS),
           "budget": {"http_attempts": 16, "body_bytes": 65536, "model_attempts": 0,
                      "delegations": 0},
           "facets": [{"facet_id": h, "question": f"What is the {h} fact?", "required": True,
                       "capability_id": "web", "authority_profile_id": f"p-{h}"}
                      for h in HOSTS]}
    return run, policy_bytes


def check_report(report, events):
    if report["outcome"] != "partial":
        raise Fault("fault_ended_run", f"outcome {report['outcome']}, want partial")
    for facet in report["facets"]:
        want = ("accepted", []) if facet["facet_id"] == "ok" else ("blocked", ["fetch_uncertain"])
        if (facet["state"], facet["reason_codes"]) != want:
            raise Fault("facet_state_wrong", f"{facet['facet_id']}: {facet}")
    faults = {}
    for record in events:
        if record["event"]["kind"] == "operation_uncertain":
            host = record["detail"]["url"].split("//")[1].split(".")[0]
            faults.setdefault(host, []).append(record["detail"]["error"])
    if faults != FAULTS:
        raise Fault("faults_wrong", f"{faults}")
    reserved = report["reserved"]["http_attempts"]
    if reserved != sum(len(v) for v in FAULTS.values()):
        raise Fault("uncertain_refunded", f"reserved http_attempts {reserved}")
    settled = sum(1 for r in events if r["event"]["kind"] == "operation_settled")
    if report["committed"]["http_attempts"] != settled:
        raise Fault("ledger_wrong", f"committed {report['committed']}, settled {settled}")


def check_faults(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    validators = schemas()
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        server = Server(("127.0.0.1", 0), Raw)
        server.log = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        run, policy_bytes = documents(server.server_address[1], free_port())
        (work / "run.json").write_text(json.dumps(run))
        (work / "policy.json").write_bytes(policy_bytes)
        (work / "hosts.json").write_text(json.dumps({f"{h}.test": [["127.0.0.1"]]
                                                     for h in HOSTS}))
        try:
            done = subprocess.run([str(engine), "run", str(work / "run.json"), "--policy",
                                   str(work / "policy.json"), "--state-dir",
                                   str(work / "state"), "--live", "--hosts",
                                   str(work / "hosts.json")],
                                  capture_output=True, text=True, timeout=TIMEOUT_S,
                                  env=engine_env())
        finally:
            server.shutdown()
            server.server_close()
        if done.returncode != 0:
            raise Fault("engine_failed", done.stderr.strip())
        report = json.loads(done.stdout)
        events = [json.loads(line)
                  for line in (work / "state/journal.jsonl").read_text().splitlines()]
        require_valid(validators["run-report"], report, "report_schema_invalid")
        for record in events:
            require_valid(validators["journal-event"], record["event"], "journal_schema_invalid")
        check_report(report, events)
        replayed = subprocess.run([str(engine), "replay", "--state-dir", str(work / "state")],
                                  capture_output=True, text=True, timeout=TIMEOUT_S,
                                  env=engine_env())
        if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
            raise Fault("replay_mismatch", replayed.stderr.strip())
        return len(server.log)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        served = check_faults(args.mutant)
    except Fault as fault:
        sys.exit(f"fault check failed: {fault}")
    print(f"faults: timeout, malformed response and refused connection each ended only "
          f"their URL ({served} requests served); the run sealed partial with the healthy "
          f"facet accepted; every fault journaled with its ticket kept reserved; replay "
          f"byte-identical offline")


if __name__ == "__main__":
    main()
