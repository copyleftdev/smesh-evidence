"""Serve one canary gym world over the engine's exec-adapter protocol (stdin/stdout).

    python3 tools/gym_serve.py --nonce HEX --index N [--log FILE]

Reads one JSON request per line, {"url": ..., "attempt": n}, and answers with
{"status", "body_hex", "location", "retry_after", "declared"}. No sockets. With --log,
every requested (url, attempt) is appended so a harness can audit what was dispatched.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gym.world import build, fetch  # noqa: E402

MAX_REQUEST_BYTES = 4096


def serve(world, stdin, stdout, log):
    for line in stdin:
        if len(line) > MAX_REQUEST_BYTES:
            raise SystemExit("gym_serve: oversize request")
        request = json.loads(line)
        url, attempt = request["url"], int(request["attempt"])
        if log is not None:
            log.write(json.dumps([url, attempt]) + "\n")
            log.flush()  # the engine may kill this process at any time
        response = fetch(world, url, attempt)
        stdout.write(json.dumps({"status": response.status, "body_hex": response.body.hex(),
                                 "location": response.location,
                                 "retry_after": response.retry_after,
                                 "declared": response.declared}) + "\n")
        stdout.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--log", type=Path)
    args = parser.parse_args()
    world = build(bytes.fromhex(args.nonce), args.index)
    log = args.log.open("w") if args.log else None
    try:
        serve(world, sys.stdin, sys.stdout, log)
    finally:
        if log is not None:
            log.close()


if __name__ == "__main__":
    main()
