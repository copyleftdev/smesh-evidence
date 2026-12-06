"""Serve a scripted fixture over the engine's exec-adapter protocol (stdin/stdout).

    python3 tools/fixture_serve.py --script fixtures/m0/scenarios/happy.json [--log FILE]

The script maps each URL to a list of responses indexed by attempt; the last one repeats.
Unscripted URLs answer 404. A step `{"die": true}` exits without answering, after logging. Bodies come from files beside the scenario directory.
"""
import argparse
import json
import sys
from pathlib import Path

MAX_REQUEST_BYTES = 4096


def respond(entry, base):
    body = (base / entry["body_file"]).read_bytes() if "body_file" in entry else b""
    out = {"status": entry["status"], "body_hex": body.hex(),
           "location": entry.get("location", ""), "retry_after": entry.get("retry_after", 0),
           "declared": entry.get("declared", -1)}
    if "captured_at" in entry:  # the archive's Memento-Datetime
        out["captured_at"] = entry["captured_at"]
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", type=Path, required=True)
    parser.add_argument("--log", type=Path)
    args = parser.parse_args()
    script = json.loads(args.script.read_text())["script"]
    base = args.script.resolve().parent.parent
    log = args.log.open("w") if args.log else None
    for line in sys.stdin:
        if len(line) > MAX_REQUEST_BYTES:
            raise SystemExit("fixture_serve: oversize request")
        request = json.loads(line)
        url, attempt = request["url"], int(request["attempt"])
        if log is not None:
            log.write(json.dumps([url, attempt]) + "\n")
            log.flush()  # the engine may kill this process at any time
        steps = script.get(url, [{"status": 404}])
        step = steps[min(attempt, len(steps) - 1)]
        if step.get("die"):
            return  # the adapter dies with the request delivered and unanswered
        sys.stdout.write(json.dumps(respond(step, base)) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
