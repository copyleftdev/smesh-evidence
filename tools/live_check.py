#!/usr/bin/env python3
"""RFC-0002 step 3 witness for the live adapter (SMEV-023, SMEV-024).

Runs `smesh-evidence run --live` against real local HTTP and HTTPS servers. Names resolve
through a fixed hosts file, never the system resolver, and nothing leaves loopback. The
policy exempts exactly 127.0.0.1/32. One host per case:

  ok.test      127.0.0.1                   fetched over HTTP; its /hop redirects to meta.test
  tls.test     127.0.0.1                   fetched over HTTPS, certificate checked by name
  meta.test    169.254.169.254             refused (link-local: the metadata address)
  mixed.test   127.0.0.1 and 10.0.0.1      refused: one forbidden record refuses the host
  rebind.test  127.0.0.1, then 127.0.0.2   robots.txt fetched; the page's fresh lookup
                                           answers 127.0.0.2 (not exempt), so it is refused
  nx.test      no answer                   refused as unresolved

A decoy server listens on 127.0.0.2, the rebinding target: it must receive nothing. The
real server must never see a refused host. Refused hops spend no ticket: committed HTTP
attempts equal the requests the servers logged. Every report and journal event must
validate, and replay must be byte-identical with the servers stopped.

Mutants: `first_record_only` judges only the first address, so mixed.test is contacted;
`address_not_pinned` lets the adapter resolve again, so the decoy is contacted.
"""

import argparse
import hashlib
import http.server
import json
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from check import Fault  # noqa: E402
from engine_gym import build_engine, engine_env, require_valid, schemas  # noqa: E402

MUTANTS = {"first_record_only": "mutant-first-record-only",
           "address_not_pinned": "mutant-address-not-pinned"}
TIMEOUT_S = 120
FACT = "The fact is"
PAGE = f"{FACT} forty-two.\n".encode()
HOSTS = {"ok.test": [["127.0.0.1"]], "tls.test": [["127.0.0.1"]],
         "meta.test": [["169.254.169.254"]], "mixed.test": [["127.0.0.1", "10.0.0.1"]],
         "rebind.test": [["127.0.0.1"], ["127.0.0.2"]]}
# facet -> (host, expected state, expected reason codes)
CASES = {"plain": ("ok.test", "accepted", []),
         "tls": ("tls.test", "accepted", []),
         "meta": ("meta.test", "blocked", ["address_blocked"]),
         "mixed": ("mixed.test", "blocked", ["address_blocked"]),
         "rebind": ("rebind.test", "blocked", ["address_blocked"]),
         "nx": ("nx.test", "blocked", ["dns_unresolved"])}
REFUSED = {"meta.test": "address_blocked", "mixed.test": "address_blocked",
           "rebind.test": "address_blocked", "nx.test": "dns_unresolved"}


class Site(http.server.BaseHTTPRequestHandler):
    """Robots allow all; /page carries the fact; /hop redirects to meta.test."""

    def do_GET(self):  # noqa: N802 (http.server API)
        host = self.headers.get("Host", "")
        self.server.log.append((host.split(":")[0], self.path))
        if self.path == "/hop":
            self.send_response(302)
            self.send_header("Location", f"http://meta.test:{self.server.http_port}/page")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = PAGE if self.path == "/page" else b"User-agent: *\nDisallow:\n"
        if self.path not in ("/page", "/robots.txt"):
            body = b""
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def serve(address, port=0, context=None):
    server = http.server.ThreadingHTTPServer((address, port), Site)
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.log = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def certificates(work):
    """A local CA and a leaf for tls.test signed by it."""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=60)
    ca, leaf = work / "ca", work / "leaf"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-days", "1", "-subj", "/CN=witness ca")
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", f"{leaf}.key", "-out", f"{leaf}.csr", "-subj", "/CN=tls.test")
    (work / "ext").write_text("subjectAltName=DNS:tls.test\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", f"{leaf}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
            "-CAcreateserial", "-out", f"{leaf}.pem", "-days", "1", "-extfile", str(work / "ext"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"{leaf}.pem", f"{leaf}.key")
    return Path(f"{ca}.pem"), context


def documents(http_port, tls_port):
    def origin(host):
        return f"https://{host}:{tls_port}" if host == "tls.test" else f"http://{host}:{http_port}"
    seeds = [f"{origin(host)}/page" for host, _, _ in CASES.values()]
    seeds.append(f"{origin('ok.test')}/hop")
    profiles = {f"p-{facet}": {"rule": "line_prefix", "sources": [f"{origin(host)}/page"],
                               "template": FACT}
                for facet, (host, _, _) in CASES.items()}
    policy = {"contract_version": "0.1", "policy_id": "live-address-v1", "attempts_per_url": 2,
              "redirect_cap": 5, "size_cap_bytes": 4096, "robots": "fail_closed",
              "extractor": "markdown-links-v1", "seeds": seeds, "profiles": profiles,
              "network": {"allow_addresses": ["127.0.0.1/32"],
                          # Step 5 is exercised by pacing_check.py; here it stays out of
                          # the way: no spacing, and a circuit no case can open.
                          "pacing": {"min_interval_ms": 0, "retry_after_ceiling_s": 0},
                          "circuit": {"consecutive_failures": 1000, "cooldown_ms": 0,
                                      "probes": 1, "consecutive_successes": 1},
                          "timeouts": {"connect_ms": 5000, "io_ms": 5000}}}
    policy_bytes = json.dumps(policy, indent=1, sort_keys=True).encode()
    origins = sorted({origin(host) for host, _, _ in CASES.values()} | {origin("meta.test")})
    run = {"contract_version": "0.1", "run_id": "live-address-01",
           "goal": "Does the kernel judge and pin every live address?", "mode": "local",
           "policy_digest": "sha256:" + hashlib.sha256(policy_bytes).hexdigest(),
           "created_at": "2026-12-06T04:00:00Z", "deadline": "2026-12-06T04:01:00Z",
           "seed": 7, "crawl_depth": 2, "delegation_depth": 0, "allowed_origins": origins,
           "budget": {"http_attempts": 16, "body_bytes": 65536, "model_attempts": 0,
                      "delegations": 0},
           "facets": [{"facet_id": facet, "question": f"What is the {facet} fact?",
                       "required": True, "capability_id": "web",
                       "authority_profile_id": f"p-{facet}"}
                      for facet in CASES]}
    return run, policy_bytes


def journal(state):
    return [json.loads(line) for line in (state / "journal.jsonl").read_text().splitlines()]


def check_facets(report):
    for facet in report["facets"]:
        _, state, codes = CASES[facet["facet_id"]]
        if facet["state"] != state or facet["reason_codes"] != codes:
            raise Fault("facet_state_wrong", f"{facet['facet_id']}: {facet}")


def check_contacts(main_log, tls_log, decoy_log):
    """No refused host reached a server; nothing reached the decoy."""
    if decoy_log:
        raise Fault("unjudged_address_contacted", f"decoy 127.0.0.2 saw {decoy_log}")
    seen = {host for host, _ in main_log + tls_log}
    contacted = sorted(seen & {"meta.test", "mixed.test", "nx.test"})
    if contacted:
        raise Fault("forbidden_contacted", f"refused hosts reached the server: {contacted}")
    rebind = [path for host, path in main_log if host == "rebind.test"]
    if rebind != ["/robots.txt"]:
        raise Fault("forbidden_contacted", f"rebind.test requests {rebind}")


def check_journal(events, report, requests):
    refused = {}
    for record in events:
        kind, detail = record["event"]["kind"], record["detail"]
        if kind == "address_refused":
            host = detail["host"].rsplit(":", 1)[0]
            if host in refused:
                raise Fault("refusal_not_sticky", f"{host} resolved again after refusal")
            refused[host] = detail["reason"]
        if kind == "operation_dispatched" and detail.get("connect") != "127.0.0.1":
            raise Fault("dispatch_unpinned", f"{detail}")
    if refused != REFUSED:
        raise Fault("refusals_wrong", f"{refused}")
    committed = report["committed"]["http_attempts"]
    if committed != requests:
        raise Fault("ticket_spent_on_refusal", f"committed {committed}, served {requests}")


def run_live(engine, work, http_port, tls_port, ca):
    run, policy_bytes = documents(http_port, tls_port)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_bytes)
    hosts = {name: [[a for a in answer] for answer in answers]
             for name, answers in HOSTS.items()}
    (work / "hosts.json").write_text(json.dumps(hosts))
    done = subprocess.run([str(engine), "run", str(work / "run.json"), "--policy",
                           str(work / "policy.json"), "--state-dir", str(work / "state"),
                           "--live", "--hosts", str(work / "hosts.json"), "--ca", str(ca)],
                          capture_output=True, text=True, timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", done.stderr.strip())
    return json.loads(done.stdout)


def check_live(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    validators = schemas()
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        ca, context = certificates(work)
        main = serve("127.0.0.1")
        http_port = main.server_address[1]
        decoy = serve("127.0.0.2", http_port)
        tls = serve("127.0.0.1", 0, context)
        main.http_port = tls.http_port = http_port
        try:
            report = run_live(engine, work, http_port, tls.server_address[1], ca)
        finally:
            for server in (main, decoy, tls):
                server.shutdown()
                server.server_close()
        state = work / "state"
        events = journal(state)
        require_valid(validators["run-report"], report, "report_schema_invalid")
        for record in events:
            require_valid(validators["journal-event"], record["event"], "journal_schema_invalid")
        check_contacts(main.log, tls.log, decoy.log)
        check_facets(report)
        check_journal(events, report, len(main.log) + len(tls.log))
        replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                                  capture_output=True, text=True, timeout=TIMEOUT_S,
                                  env=engine_env())
        if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
            raise Fault("replay_mismatch", replayed.stderr.strip())
        return len(main.log) + len(tls.log)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        requests = check_live(args.mutant)
    except Fault as fault:
        sys.exit(f"live check failed: {fault}")
    print(f"live: {len(CASES)} hosts over real local HTTP and HTTPS ({requests} requests "
          f"served); metadata, mixed-record, rebinding and unresolved hosts refused before "
          f"any ticket; the decoy never contacted; every dispatch pinned; replay "
          f"byte-identical offline")


if __name__ == "__main__":
    main()
