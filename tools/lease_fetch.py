"""Exec-adapter proxy for the lease witness (RFC-0003 SMEV-035; test-only).

Forwards each fetch request to a fixture adapter and records when it was dispatched, on
the host's monotonic clock, which every process on one Linux host shares. It can also hold
each request before forwarding it, so a worker is still mid-crawl when its lease runs out.

    python3 tools/lease_fetch.py --stamps FILE [--delay-ms N] [--slow-once DIR] -- ADAPTER...

With `--slow-once DIR`, only the first proxy to claim DIR is delayed: the first worker
generation is slow and its replacement is not. When `SMESH_WITNESS_TAG` is set (it is
inherited from the coordinator), each stamp also carries it.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path


def claim(marker_dir):
    try:
        (marker_dir / "slow").touch(exist_ok=False)
    except FileExistsError:
        return False
    return True


def main():
    if "--" not in sys.argv:
        sys.exit("usage: lease_fetch.py --stamps FILE [--delay-ms N] -- ADAPTER...")
    split = sys.argv.index("--")
    parser = argparse.ArgumentParser()
    parser.add_argument("--stamps", type=Path, required=True)
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--slow-once", type=Path)
    args = parser.parse_args(sys.argv[1:split])
    delay = args.delay_ms / 1000
    if args.slow_once is not None and not claim(args.slow_once):
        delay = 0
    child = subprocess.Popen(sys.argv[split + 1:], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    worker = os.getppid()
    with args.stamps.open("a") as stamps:
        for line in sys.stdin:
            url = json.loads(line)["url"]
            stamp = [worker, time.monotonic(), url]
            if os.environ.get("SMESH_WITNESS_TAG"):  # which coordinator started the worker
                stamp.append(os.environ["SMESH_WITNESS_TAG"])
            stamps.write(json.dumps(stamp) + "\n")
            stamps.flush()
            time.sleep(delay)
            child.stdin.write(line)
            child.stdin.flush()
            sys.stdout.write(child.stdout.readline())
            sys.stdout.flush()
    child.stdin.close()
    child.wait()


if __name__ == "__main__":
    main()
