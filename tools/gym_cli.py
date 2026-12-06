"""Draw fresh canary gym worlds for an engine run, or rebuild one from its nonce.

    python3 tools/gym_cli.py fresh --out DIR [--count N]
    python3 tools/gym_cli.py replay --nonce HEX --index N --out DIR

`fresh` draws a new random nonce, so every canary identifier is new. Each world
writes run-N.json and policy-N.json (give these to the engine) and manifest-N.json
(keep it from the engine; score against it). The nonce is printed and stored in nonce.txt so the
exact worlds and chaos can be rebuilt for replay.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gym.contract import manifest, policy_document, run_request  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.world import build  # noqa: E402

NONCE_BYTES = 16


def fresh_worlds(count):
    nonce = os.urandom(NONCE_BYTES)
    return [build(nonce, index) for index in range(count)]


def write(worlds, out):
    out.mkdir(parents=True, exist_ok=True)
    (out / "nonce.txt").write_text(worlds[0].nonce.hex() + "\n")
    for world in worlds:
        verdicts, cost = analyze(world, run_request(world, 0, 0))
        run = run_request(world, cost["http_attempts"], cost["body_bytes"])
        (out / f"run-{world.index}.json").write_text(json.dumps(run, indent=2) + "\n")
        (out / f"policy-{world.index}.json").write_bytes(policy_document(world))
        doc = manifest(world, verdicts, cost)
        (out / f"manifest-{world.index}.json").write_text(json.dumps(doc, indent=2) + "\n")
    return worlds[0].nonce.hex()


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    fresh = sub.add_parser("fresh")
    fresh.add_argument("--out", type=Path, required=True)
    fresh.add_argument("--count", type=int, default=1, choices=range(1, 1001), metavar="1..1000")
    replay = sub.add_parser("replay")
    replay.add_argument("--nonce", required=True)
    replay.add_argument("--index", type=int, required=True)
    replay.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "fresh":
        nonce = write(fresh_worlds(args.count), args.out)
    else:
        nonce = write([build(bytes.fromhex(args.nonce), args.index)], args.out)
    print(f"nonce {nonce} -> {args.out}")


if __name__ == "__main__":
    main()
