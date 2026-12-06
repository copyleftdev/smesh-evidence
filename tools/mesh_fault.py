"""Fault proxy for one mesh worker (RFC-0006 witness; test-only).

Sits between the coordinator and a real worker process, forwards every line both ways and
applies one fault to the worker's messages:

  kill-after-accept  forward the worker's accept, then kill it before it can settle
  foreign-key        re-sign the result with a key the coordinator never pinned
  forge-excerpt      rewrite the first evidence excerpt and re-sign with the role's real
                     key, so only re-reading the artifact can catch it

    python3 tools/mesh_fault.py MODE --key-label LABEL -- WORKER COMMAND...

Keys come from the public fixture labels in envelope_check.py.
"""
import argparse
import json
import subprocess
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from envelope_check import digest, sign  # noqa: E402

MODES = ("kill-after-accept", "foreign-key", "forge-excerpt")
FORGED = "A permit is required for gatherings over 999 people."


def pump(source, sink):
    for line in source:
        sink.write(line)
        sink.flush()
    sink.close()


def tamper(mode, label, wire):
    envelope, payload = wire["envelope"], wire["payload"]
    if mode == "forge-excerpt":
        body = json.loads(payload)
        body["evidence"][0]["excerpt"] = FORGED
        payload = json.dumps(body, separators=(",", ":"))
    else:
        label = "intruder.k1"
    envelope = dict(envelope, key_id=label, payload_digest=digest(payload.encode()))
    return {"envelope": sign(envelope, label), "payload": payload}


def main():
    if "--" not in sys.argv:
        sys.exit("usage: mesh_fault.py MODE --key-label LABEL -- WORKER COMMAND...")
    split = sys.argv.index("--")
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--key-label", required=True)
    args = parser.parse_args(sys.argv[1:split])
    command = sys.argv[split + 1:]
    if not command:
        sys.exit("mesh_fault.py: no worker command")
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    threading.Thread(target=pump, args=(sys.stdin, child.stdin), daemon=True).start()
    for line in child.stdout:
        wire = json.loads(line)
        kind = wire["envelope"]["kind"]
        if kind == "result" and args.mode != "kill-after-accept":
            wire = tamper(args.mode, args.key_label, wire)
        sys.stdout.write(json.dumps(wire, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        if kind == "accept" and args.mode == "kill-after-accept":
            child.kill()
            child.wait()
            return
    child.wait()


if __name__ == "__main__":
    main()
