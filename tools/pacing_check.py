#!/usr/bin/env python3
"""RFC-0002 step 5 witness for the live adapter (SMEV-025, SMEV-026, SMEV-027).

Runs `smesh-evidence run --live` against a real local HTTP server that timestamps every
request. Names resolve through a fixed hosts file to 127.0.0.1, the one exempted address.
The policy sets pacing (400 ms between requests to one origin, Retry-After ceiling 2 s)
and a circuit (opens after 2 consecutive failures, 60 s cooldown: it cannot half-open
during the run). Every page is tried up to 3 times.

  flaky.test  every page answers 503     2 page requests open the circuit; every later
                                          attempt is denied unsent (`circuit_open`)
  slow.test   429 Retry-After: 1, then 200   retried after at least 1 s; accepted
  away.test   429 Retry-After: 3600      above the ceiling: not retried
                                          (`retry_after_over_ceiling`)
  calm.test   200                        accepted

Every origin's requests must be at least the pacing interval apart. Committed HTTP
attempts must equal the requests the server logged, every report and journal event must
validate, and replay must be byte-identical with the server stopped.

Mutants: `circuit_ignored` never consults the circuit, so flaky.test gets every attempt;
`wait_skipped` neither paces nor waits out Retry-After; `retry_after_clamped` waits only
the ceiling and retries away.test anyway.
"""

import argparse
import hashlib
import http.server
import json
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

MUTANTS = {"circuit_ignored": "mutant-circuit-ignored",
           "wait_skipped": "mutant-wait-skipped",
           "retry_after_clamped": "mutant-retry-after-clamped"}
TIMEOUT_S = 120
FACT = "The fact is"
INTERVAL_MS, CEILING_S, FAILURES, ATTEMPTS = 400, 2, 2, 3
# Server and engine timestamps differ by scheduling jitter only; allow 5% of the gap.
SLACK = 0.95
FLAKY_PAGES = ["/p1", "/p2", "/p3", "/p4"]
# facet -> (host, path, expected state, expected reason codes)
CASES = {**{f"flaky{i}": ("flaky.test", page, "blocked", ["circuit_open"])
            for i, page in enumerate(FLAKY_PAGES, 1)},
         "slow": ("slow.test", "/page", "accepted", []),
         "away": ("away.test", "/page", "blocked", ["retry_after_over_ceiling"]),
         "calm": ("calm.test", "/page", "accepted", [])}


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server API)
        host = self.headers.get("Host", "").split(":")[0]
        log = self.server.log
        earlier = sum(1 for h, p, _ in log if (h, p) == (host, self.path))
        log.append((host, self.path, time.monotonic()))
        status, retry_after, body = 200, None, f"{FACT} forty-two.\n".encode()
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow:\n"
        elif host == "flaky.test":
            status, body = 503, b""
        elif host == "slow.test" and earlier == 0:
            status, retry_after, body = 429, "1", b""
        elif host == "away.test":
            status, retry_after, body = 429, "3600", b""
        self.send_response(status)
        if retry_after is not None:
            self.send_header("Retry-After", retry_after)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def documents(port):
    def url(host, path):
        return f"http://{host}:{port}{path}"
    seeds = [url(host, path) for host, path, _, _ in CASES.values()]
    profiles = {f"p-{facet}": {"rule": "line_prefix", "sources": [url(host, path)],
                               "template": FACT}
                for facet, (host, path, _, _) in CASES.items()}
    policy = {"contract_version": "0.1", "policy_id": "live-pacing-v1",
              "attempts_per_url": ATTEMPTS, "redirect_cap": 5, "size_cap_bytes": 4096,
              "robots": "fail_closed", "extractor": "markdown-links-v1", "seeds": seeds,
              "profiles": profiles,
              "network": {"allow_addresses": ["127.0.0.1/32"],
                          "pacing": {"min_interval_ms": INTERVAL_MS,
                                     "retry_after_ceiling_s": CEILING_S},
                          "circuit": {"consecutive_failures": FAILURES, "cooldown_ms": 60000,
                                      "probes": 1, "consecutive_successes": 1},
                          "timeouts": {"connect_ms": 5000, "io_ms": 5000}}}
    policy_bytes = json.dumps(policy, indent=1, sort_keys=True).encode()
    origins = sorted({f"http://{host}:{port}" for host, _, _, _ in CASES.values()})
    run = {"contract_version": "0.1", "run_id": "live-pacing-01",
           "goal": "Does the kernel pace, wait and break circuits on live origins?",
           "mode": "local",
           "policy_digest": "sha256:" + hashlib.sha256(policy_bytes).hexdigest(),
           "created_at": "2026-12-06T05:00:00Z", "deadline": "2026-12-06T05:30:00Z",
           "seed": 7, "crawl_depth": 1, "delegation_depth": 0, "allowed_origins": origins,
           "budget": {"http_attempts": 32, "body_bytes": 262144, "model_attempts": 0,
                      "delegations": 0},
           "facets": [{"facet_id": facet, "question": f"What is the {facet} fact?",
                       "required": True, "capability_id": "web",
                       "authority_profile_id": f"p-{facet}"} for facet in CASES]}
    return run, policy_bytes


def requests_to(log, host, path=None):
    return [t for h, p, t in log if h == host and (path is None or p == path)]


def check_circuit(log):
    flaky = [p for h, p, _ in log if h == "flaky.test" and p != "/robots.txt"]
    if len(flaky) != FAILURES:
        raise Fault("circuit_not_honoured",
                    f"flaky.test got {len(flaky)} page requests, circuit opens at {FAILURES}")


def check_ceiling(log):
    away = requests_to(log, "away.test", "/page")
    if len(away) != 1:
        raise Fault("retry_after_violated", f"away.test /page requested {len(away)} times")


def check_waits(log):
    slow = requests_to(log, "slow.test", "/page")
    if len(slow) != 2 or slow[1] - slow[0] < SLACK * 1.0:
        gaps = [round(b - a, 3) for a, b in zip(slow, slow[1:])]
        raise Fault("retry_after_not_waited", f"slow.test /page requests {len(slow)}, {gaps}")
    for host in sorted({h for h, _, _ in log}):
        times = requests_to(log, host)
        gaps = [b - a for a, b in zip(times, times[1:])]
        if any(gap < SLACK * INTERVAL_MS / 1000 for gap in gaps):
            raise Fault("pacing_violated", f"{host}: gaps {[round(g, 3) for g in gaps]}")


def check_journal(events, report, served):
    denied = [(r["detail"]["url"].split("/", 3)[3], r["detail"]["attempt"])
              for r in events if r["event"]["kind"] == "circuit_denied"]
    want = [("p1", ATTEMPTS - 1)] + [(p.lstrip("/"), 0) for p in FLAKY_PAGES[1:]]
    if sorted(denied) != sorted(want):
        raise Fault("denials_wrong", f"{denied}")
    for facet in report["facets"]:
        _, _, state, codes = CASES[facet["facet_id"]]
        if facet["state"] != state or facet["reason_codes"] != codes:
            raise Fault("facet_state_wrong", f"{facet['facet_id']}: {facet}")
    committed = report["committed"]["http_attempts"]
    if committed != served:
        raise Fault("ticket_spent_on_denial", f"committed {committed}, served {served}")


def check_pacing(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    validators = schemas()
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        server.log = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        run, policy_bytes = documents(port)
        (work / "run.json").write_text(json.dumps(run))
        (work / "policy.json").write_bytes(policy_bytes)
        hosts = {host: [["127.0.0.1"]] for host, _, _, _ in CASES.values()}
        (work / "hosts.json").write_text(json.dumps(hosts))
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
        log = server.log
        check_circuit(log)
        check_ceiling(log)
        check_waits(log)
        check_journal(events, report, len(log))
        replayed = subprocess.run([str(engine), "replay", "--state-dir", str(work / "state")],
                                  capture_output=True, text=True, timeout=TIMEOUT_S,
                                  env=engine_env())
        if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
            raise Fault("replay_mismatch", replayed.stderr.strip())
        return len(log)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        served = check_pacing(args.mutant)
    except Fault as fault:
        sys.exit(f"pacing check failed: {fault}")
    print(f"pacing: {len(CASES)} facets on 4 live origins ({served} requests served); the "
          f"circuit opened after {FAILURES} failures and denied every later attempt unsent; "
          f"Retry-After waited out, and not retried above the {CEILING_S} s ceiling; every "
          f"origin paced at least {INTERVAL_MS} ms; replay byte-identical offline")


if __name__ == "__main__":
    main()
