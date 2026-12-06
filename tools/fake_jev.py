"""A fake routing provider speaking the engine's router protocol (RFC-0005).

    python3 tools/fake_jev.py --mode adversarial|contrarian [--sleep-ms N]

adversarial answers every request badly, in a fixed order: the first pass covers every
failure class, including a timeout (it sleeps past the engine's limit, then answers late)
and a stale slate; later passes cycle the cheap classes. contrarian validly picks the
last slate member with high confidence, so a run can show valid picks are honoured.
"""
import argparse
import json
import sys
import time

FIRST_PASS = ("outside", "earlier", "abstain", "quota", "refused", "low_confidence",
              "malformed", "stale", "timeout")
CYCLE = ("outside", "earlier", "abstain", "quota", "refused", "low_confidence", "malformed")
MAX_REQUEST_BYTES = 1 << 20


def ident(text):
    return int(text.split("-", 1)[1])


def bad_answer(kind, request, previous):
    slate, ids = request["slate_id"], [c["id"] for c in request["candidates"]]
    answer = {"slate_id": slate, "provider": "fake-jev", "model": "fake-0", "billed_units": 1}
    if kind == "outside":
        answer.update(choice=f"c-{max(ident(i) for i in ids) + 1}", confidence=0.99)
    elif kind == "earlier":
        old = [i for i in previous.get("ids", []) if i not in ids] or ["c-0"]
        answer.update(choice=old[0], confidence=0.99)
    elif kind == "abstain":
        answer.update(choice=None)
    elif kind in ("quota", "refused"):
        answer = {"slate_id": slate, "error": kind}
    elif kind == "low_confidence":
        answer.update(choice=ids[-1], confidence=0.01)
    elif kind == "malformed":
        answer.update(choice="seven", confidence=0.99)
    elif kind == "stale":
        answer.update(slate_id=previous.get("slate_id", "s-0"), choice=ids[-1], confidence=0.99)
    else:  # timeout: a correct answer that arrives too late to use
        answer.update(choice=ids[-1], confidence=0.99)
    return answer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("adversarial", "contrarian"), required=True)
    parser.add_argument("--sleep-ms", type=int, default=600)
    args = parser.parse_args()
    previous, served = {}, 0
    for line in sys.stdin:
        if len(line) > MAX_REQUEST_BYTES:
            raise SystemExit("fake_jev: oversize request")
        request = json.loads(line)
        ids = [c["id"] for c in request["candidates"]]
        if args.mode == "contrarian":
            answer = {"slate_id": request["slate_id"], "choice": ids[-1], "confidence": 0.9,
                      "provider": "fake-jev", "model": "fake-0", "billed_units": 1}
        else:
            kind = FIRST_PASS[served] if served < len(FIRST_PASS) else \
                CYCLE[(served - len(FIRST_PASS)) % len(CYCLE)]
            answer = bad_answer(kind, request, previous)
            if kind == "timeout":
                time.sleep(args.sleep_ms / 1000)
        served += 1
        previous = {"slate_id": request["slate_id"], "ids": ids}
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
