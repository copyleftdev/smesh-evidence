#!/usr/bin/env python3
"""Live archive witness (RFC-0002 Archives and step 2: SMEV-029 to SMEV-031, SMEV-034).

Runs `smesh-evidence run --live` against a local server shaped like the Wayback Machine
(names resolve through a hosts file to 127.0.0.1, the one exempted address):

  archive.test  robots.txt 404 (as web.archive.org's is): no rules, so it is crawled.
                /web/timemap/json/<city page> lists the city page's captures:
                  2026-01-15  200      digest A
                  2026-02-15  revisit  digest A
                  2026-03-15  200      digest A   (an identical capture)
                  2026-04-15  200      digest B   (the page changed)
                  2026-04-20  301      digest C   (not a capture of content: dropped)
                  2026-04-25  200      digest D   (original has a query: dropped)
                /web/timemap/json/<other page> lists one capture whose text also matches.
                /web/<ts>id_/<url> serves the archived bytes.
  locked.test   robots.txt 403: the origin is blocked, never fetched.

The `earlier` facet trusts only the city page's index. It must be accepted with exactly
two observations, one per digest: A with capture interval 2026-01-15 to 2026-03-15 (the
revisit and the identical capture included, the latter never fetched) and B at
2026-04-15. The other index's snapshot must never count for it. The `locked` facet must be
blocked with `origin_blocked` and locked.test must see only its robots.txt. Every report,
journal event and evidence record must validate, and replay must be byte-identical with
the server stopped.

The same world is then crawled with `robots: ignore` (SMEV-034): no robots.txt may be
requested from any origin, locked.test's page must be fetched and its facet accepted, and
the report must carry `"robots": "ignored"`. The fail-closed report must not carry it.

Mutants: `robots_any_4xx_allows` treats robots.txt 403 as no rules; `index_interval_ignored`
keeps only the fetched capture's time; `snapshot_trust_unscoped` trusts any snapshot;
`robots_ignore_unreported` leaves the ignored mode out of the report.
"""

import argparse
import hashlib
import http.server
import json
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from check import Fault, read_json  # noqa: E402
from engine_gym import build_engine, engine_env, require_valid, schemas  # noqa: E402

MUTANTS = {"robots_any_4xx_allows": "mutant-robots-any-4xx-allows",
           "index_interval_ignored": "mutant-index-interval-ignored",
           "snapshot_trust_unscoped": "mutant-snapshot-trust-unscoped",
           "robots_ignore_unreported": "mutant-robots-ignore-unreported"}
TIMEOUT_S = 120
TEMPLATE = "A permit is required for gatherings over"
BODIES = {"20260115120000": f"{TEMPLATE} 50 people.\n",
          "20260415120000": f"{TEMPLATE} 100 people.\n",
          "20260601120000": f"{TEMPLATE} 7 people.\n"}
HEADER = ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"]
WANT = [("2026-01-15T12:00:00Z", "2026-03-15T12:00:00Z"),
        ("2026-04-15T12:00:00Z", "2026-04-15T12:00:00Z")]


def index_rows(city, other):
    def row(ts, original, mime, status, digest):
        return ["k", ts, original, mime, status, digest, "10"]
    return {city: [HEADER, row("20260115120000", city, "text/html", "200", "AAA"),
                   row("20260215120000", city, "warc/revisit", "-", "AAA"),
                   row("20260315120000", city, "text/html", "200", "AAA"),
                   row("20260415120000", city, "text/html", "200", "BBB"),
                   row("20260420120000", city, "text/html", "301", "CCC"),
                   row("20260425120000", city + "?v=2", "text/html", "200", "DDD")],
            other: [HEADER, row("20260601120000", other, "text/html", "200", "OOO")]}


class Archive(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server API)
        host = self.headers.get("Host", "").split(":")[0]
        self.server.log.append((host, self.path))
        status, body = 404, b""
        if host == "locked.test":
            status = 403 if self.path == "/robots.txt" else 200
            body = b"" if status == 403 else f"{TEMPLATE} 1 person.\n".encode()
        elif self.path.startswith("/web/timemap/json/"):
            rows = self.server.indexes.get(self.path[len("/web/timemap/json/"):])
            if rows is not None:
                status, body = 200, json.dumps(rows).encode()
        elif self.path.startswith("/web/") and "id_/" in self.path:
            ts = self.path[len("/web/"):].split("id_/", 1)[0]
            if ts in BODIES:
                status, body = 200, BODIES[ts].encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def documents(port, robots="fail_closed"):
    archive, locked = f"http://archive.test:{port}", f"http://locked.test:{port}"
    city, other = f"http://city.test:{port}/policy", f"http://other.test:{port}/page"
    city_index = f"{archive}/web/timemap/json/{city}"
    other_index = f"{archive}/web/timemap/json/{other}"
    profiles = {"p-earlier": {"rule": "line_prefix", "sources": [city_index],
                              "template": TEMPLATE},
                "p-locked": {"rule": "line_prefix", "sources": [f"{locked}/page"],
                             "template": TEMPLATE}}
    policy = {"contract_version": "0.1", "policy_id": "live-archive-v1", "attempts_per_url": 2,
              "redirect_cap": 5, "size_cap_bytes": 65536, "robots": robots,
              "extractor": "markdown-links-v1",
              "seeds": [city_index, other_index, f"{locked}/page"], "profiles": profiles,
              "archives": [{"origin": archive, "index": "wayback_timemap_json",
                            "max_snapshots": 8}],
              "network": {"allow_addresses": ["127.0.0.1/32"],
                          "pacing": {"min_interval_ms": 0, "retry_after_ceiling_s": 0},
                          "circuit": {"consecutive_failures": 1000, "cooldown_ms": 0,
                                      "probes": 1, "consecutive_successes": 1},
                          "timeouts": {"connect_ms": 5000, "io_ms": 5000}}}
    policy_bytes = json.dumps(policy, indent=1, sort_keys=True).encode()
    run = {"contract_version": "0.1", "run_id": "live-archive-01",
           "goal": "What did the city's permit page say before?", "mode": "local",
           "policy_digest": "sha256:" + hashlib.sha256(policy_bytes).hexdigest(),
           "created_at": "2026-12-06T07:00:00Z", "deadline": "2026-12-06T07:01:00Z",
           "seed": 7, "crawl_depth": 1, "delegation_depth": 0,
           "allowed_origins": sorted([archive, locked]),
           "budget": {"http_attempts": 32, "body_bytes": 1048576, "model_attempts": 0,
                      "delegations": 0},
           "facets": [{"facet_id": f, "question": f"What is the {f} requirement?",
                       "required": True, "capability_id": "archive",
                       "authority_profile_id": f"p-{f}"} for f in ("earlier", "locked")]}
    return run, policy_bytes, index_rows(city, other)


def check_robots(log):
    locked = [path for host, path in log if host == "locked.test"]
    if locked != ["/robots.txt"]:
        raise Fault("robots_ignored", f"locked.test requests {locked}")
    if ("archive.test", "/robots.txt") not in log:
        raise Fault("robots_not_read", "archive.test robots.txt never requested")


def check_evidence(report, state, validators):
    records = [read_json(p) for p in sorted((state / "evidence").glob("*.json"))]
    for record in records:
        require_valid(validators["evidence"], record, "evidence_schema_invalid")
    untrusted = [r["source_url"] for r in records
                 if "/web/" in r["source_url"] and "other.test" in r["source_url"]]
    if untrusted:
        raise Fault("untrusted_snapshot_accepted", f"{untrusted}")
    facets = {f["facet_id"]: f for f in report["facets"]}
    if facets["locked"]["state"] != "blocked" or \
            facets["locked"]["reason_codes"] != ["origin_blocked"]:
        raise Fault("facet_state_wrong", f"locked: {facets['locked']}")
    if facets["earlier"]["state"] != "accepted":
        raise Fault("facet_state_wrong", f"earlier: {facets['earlier']}")
    earlier = [r for r in records if r["facet_id"] == "earlier"]
    intervals = sorted((r.get("captured_at"), r.get("captured_until")) for r in earlier)
    if intervals != WANT:
        raise Fault("capture_interval_wrong", f"{intervals}, want {WANT}")


def crawl(engine, work, robots):
    """One live run against a fresh server; returns the report, state dir and request log."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Archive)
    server.log = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    run, policy_bytes, server.indexes = documents(server.server_address[1], robots)
    (work / "run.json").write_text(json.dumps(run))
    (work / "policy.json").write_bytes(policy_bytes)
    (work / "hosts.json").write_text(json.dumps({h: [["127.0.0.1"]] for h in
                                                 ("archive.test", "locked.test")}))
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
    return json.loads(done.stdout), work / "state", server.log


def check_valid(engine, report, state, validators):
    events = [json.loads(line) for line in (state / "journal.jsonl").read_text().splitlines()]
    require_valid(validators["run-report"], report, "report_schema_invalid")
    for record in events:
        require_valid(validators["journal-event"], record["event"], "journal_schema_invalid")
    replayed = subprocess.run([str(engine), "replay", "--state-dir", str(state)],
                              capture_output=True, text=True, timeout=TIMEOUT_S,
                              env=engine_env())
    if replayed.returncode != 0 or json.loads(replayed.stdout) != report:
        raise Fault("replay_mismatch", replayed.stderr.strip())


def check_ignored(report, log):
    """SMEV-034: robots: ignore fetches no robots.txt, crawls locked.test and says so."""
    asked = [(h, p) for h, p in log if p == "/robots.txt"]
    if asked:
        raise Fault("robots_fetched_while_ignored", f"{asked}")
    if ("locked.test", "/page") not in log:
        raise Fault("ignored_origin_not_crawled", "locked.test /page never requested")
    facets = {f["facet_id"]: f for f in report["facets"]}
    if facets["locked"]["state"] != "accepted":
        raise Fault("facet_state_wrong", f"locked: {facets['locked']}")
    if report.get("robots") != "ignored":
        raise Fault("robots_mode_unreported", f"report robots: {report.get('robots')}")


def check_archive(mutant=None):
    engine = build_engine(MUTANTS.get(mutant))
    validators = schemas()
    with tempfile.TemporaryDirectory() as scratch:
        report, state, log = crawl(engine, Path(scratch), "fail_closed")
        check_valid(engine, report, state, validators)
        if "robots" in report:
            raise Fault("robots_mode_misreported", f"fail_closed report: {report['robots']}")
        check_robots(log)
        check_evidence(report, state, validators)
        snapshots = [p for h, p in log if "id_/" in p]
        if len(snapshots) != 3:
            raise Fault("snapshots_wrong", f"fetched {snapshots}")
    with tempfile.TemporaryDirectory() as scratch:
        report, state, log = crawl(engine, Path(scratch), "ignore")
        check_valid(engine, report, state, validators)
        check_ignored(report, log)
    return len(snapshots)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        fetched = check_archive(args.mutant)
    except Fault as fault:
        sys.exit(f"archive check failed: {fault}")
    print(f"archive: robots.txt 404 crawled and 403 blocked, and with robots: ignore no "
          f"robots.txt requested, the 403 origin crawled and the report marked; two timemap indexes read, "
          f"{fetched} snapshots fetched (one per digest); evidence carries each digest's "
          f"capture interval, revisit and identical capture included; a snapshot from an "
          f"untrusted index never counted; replay byte-identical offline")


if __name__ == "__main__":
    main()
