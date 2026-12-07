"""Fault proxy for one mesh worker (RFC-0006 witness; test-only).

Sits between the coordinator and a real worker process, forwards every line both ways and
applies one fault to the worker's messages:

  kill-after-accept  forward the worker's accept, then kill it before it can settle, and
                     exit non-zero as a crashed host would
  swallow-result     drop the worker's result and exit cleanly: the work "completed" but no
                     signed result exists
  foreign-key        re-sign the result with a key the coordinator never pinned
  forge-excerpt      rewrite the first evidence excerpt and re-sign with the role's real
                     key, so only re-reading the artifact can catch it
  stale              the first generation goes silent before its result, so the coordinator
                     reassigns; it then sends its (validly signed, old-epoch) result after
                     the second generation has accepted and before that one answers.
                     Ordering uses marker files in --marker-dir, not sleeps.
  partition          the first generation's link goes dark right after its accept and the
                     coordinator's first lease acknowledgement: nothing more passes either
                     way, and the link stays open, as a network partition would leave it.
                     Later generations pass through.

    python3 tools/mesh_fault.py MODE --key-label LABEL [--marker-dir DIR] -- WORKER...

Keys come from the public fixture labels in envelope_check.py.
"""
import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from envelope_check import digest, sign  # noqa: E402

MODES = ("kill-after-accept", "foreign-key", "forge-excerpt", "stale", "swallow-result",
         "partition")
WAIT_S = 30  # bound on waiting for the other generation's marker
SETTLE_S = 0.2  # lets the stale line reach the coordinator's channel first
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


def wait_for(path):
    deadline = time.monotonic() + WAIT_S
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)


def emit(wire):
    sys.stdout.write(json.dumps(wire, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def stale(child, markers):
    """First generation: hold the result until the second has accepted. Later ones: hold
    the result until the stale one is out."""
    first = not (markers / "first").exists()
    (markers / "first").touch()
    for line in child.stdout:
        wire = json.loads(line)
        kind = wire["envelope"]["kind"]
        if kind == "result":
            wait_for(markers / ("second-accepted" if first else "stale-sent"))
            if not first:
                time.sleep(SETTLE_S)
        emit(wire)
        if kind == "result" and first:
            (markers / "stale-sent").write_text(wire["envelope"]["message_id"])
        if kind == "accept" and not first:
            (markers / "second-accepted").touch()
    child.wait()


def partition(command, markers):
    """First generation: pass the accept up and the first acknowledgement down, then drop
    everything both ways while holding the link open. Later generations pass through."""
    first = not (markers / "first").exists()
    (markers / "first").touch()
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    if not first:
        threading.Thread(target=pump, args=(sys.stdin, child.stdin), daemon=True).start()
        for line in child.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
        child.wait()
        return
    dark = threading.Event()

    def down():
        for line in sys.stdin:
            if dark.is_set():
                continue
            child.stdin.write(line)
            child.stdin.flush()
            envelope = json.loads(line)["envelope"]
            if envelope["kind"] == "progress" and envelope["task_id"] != "signal":
                dark.set()
                (markers / "dark").touch()

    reader = threading.Thread(target=down, daemon=True)
    reader.start()
    for line in child.stdout:
        if not dark.is_set():
            sys.stdout.write(line)
            sys.stdout.flush()
    child.wait()
    reader.join()  # hold the link open until the coordinator ends it


def main():
    if "--" not in sys.argv:
        sys.exit("usage: mesh_fault.py MODE --key-label LABEL -- WORKER COMMAND...")
    split = sys.argv.index("--")
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--key-label", required=True)
    parser.add_argument("--marker-dir", type=Path)
    args = parser.parse_args(sys.argv[1:split])
    command = sys.argv[split + 1:]
    if not command:
        sys.exit("mesh_fault.py: no worker command")
    if args.mode == "partition":
        partition(command, args.marker_dir)
        return
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    threading.Thread(target=pump, args=(sys.stdin, child.stdin), daemon=True).start()
    if args.mode == "stale":
        stale(child, args.marker_dir)
        return
    for line in child.stdout:
        wire = json.loads(line)
        kind = wire["envelope"]["kind"]
        if kind == "result" and args.mode == "swallow-result":
            continue
        if kind == "result" and args.mode != "kill-after-accept":
            wire = tamper(args.mode, args.key_label, wire)
        emit(wire)
        if kind == "accept" and args.mode == "kill-after-accept":
            child.kill()
            child.wait()
            sys.exit(1)
    child.wait()


if __name__ == "__main__":
    main()
