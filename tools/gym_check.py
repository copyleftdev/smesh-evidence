"""Canary gym corpus gate (RFC-0008, SMEV-014..SMEV-017).

For every seeded world: rebuild it and re-crawl it to prove determinism; compute the
oracle's verdicts and exhaustive cost; run the reference crawl at exactly that budget
and demand three-way agreement (placement intent, oracle, crawl); then rerun at
fractional budgets and demand no false finds and no overspend. Usage:

    python3 tools/gym_check.py [--worlds N] [--mutant NAME]
"""
import argparse
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jsonschema import Draft202012Validator, FormatChecker  # noqa: E402

from check import Fault, read_json  # noqa: E402
from gym import mutant  # noqa: E402
import json  # noqa: E402

from gym.contract import manifest, policy_document, run_request, world_digest  # noqa: E402
from gym.crawl import Crawl  # noqa: E402
from gym.oracle import analyze  # noqa: E402
from gym.anchors import NAMES_TOPIC, PLAIN_STYLES, SCENT_STYLES, words  # noqa: E402
from gym.world import TOPICS, build  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
WORLDS = 300  # [B] zero failures in 300 bounds per-world failure below 1% at 95% [T]
NONCES = tuple(hashlib.sha256(f"smesh-evidence gym corpus {c}".encode()).digest()[:16]
               for c in "AB")
FRACTIONS = ((1, 4), (1, 2), (3, 4))  # [C] budget sweep: reported, never gated
MUTANTS = ("stale_canary_ids", "unseeded_chaos", "oracle_robots_blind", "decoy_accepted",
           "anchor_echo")


def validators():
    out = {}
    for name in ("run-request", "gym-manifest", "policy"):
        schema = read_json(ROOT / "schemas/v1" / f"{name}.json")
        Draft202012Validator.check_schema(schema)
        out[name] = Draft202012Validator(schema, format_checker=FormatChecker())
    return out


def require_valid(validator, doc, code):
    errors = sorted(e.message for e in validator.iter_errors(doc))
    if errors:
        raise Fault(code, errors[0])


def check_world(nonce, index, schemas, stats):
    world, twin = build(nonce, index), build(nonce, index)
    if world_digest(world) != world_digest(twin):
        raise Fault("nondeterministic_world", f"world {index} generation")
    verdicts, cost = analyze(world, run_request(world, 0, 0))
    run = run_request(world, cost["http_attempts"], cost["body_bytes"])
    require_valid(schemas["run-request"], run, "gym_run_shape")
    require_valid(schemas["policy"], json.loads(policy_document(world)), "gym_policy_shape")
    crawl, exhausted = Crawl(world, run, cost["http_attempts"]).run()
    echo, _ = Crawl(twin, run, cost["http_attempts"]).run()
    if crawl.transcript_digest() != echo.transcript_digest():
        raise Fault("nondeterministic_world", f"world {index} chaos transcript")
    findable = {cid for cid, v in verdicts.items() if v == "found"}
    check_claims(crawl, findable, index)
    for canary in world.canaries:
        trio = (canary["intent"], verdicts[canary["canary_id"]], crawl.verdict(canary))
        if len(set(trio)) != 1:
            raise Fault("findability_disagree", f"world {index} {canary['canary_id']} {trio}")
    if exhausted or (crawl.attempts, crawl.bytes) != (cost["http_attempts"], cost["body_bytes"]):
        raise Fault("cost_disagree", f"world {index} crawl {crawl.attempts}/{crawl.bytes} "
                                     f"oracle {cost}")
    check_anchors(world, index, stats)
    sweep(world, run, cost, findable, index, stats)
    require_valid(schemas["gym-manifest"], manifest(world, verdicts, cost), "gym_manifest_shape")
    record(world, crawl, stats)
    return [c["canary_id"] for c in world.canaries]


def check_anchors(world, index, stats):
    """SMEV-019: each link's text obeys its style's word contract with the facet topics."""
    links = [(url, target, anchor) for url in sorted(world.pages)
             for target, anchor in world.pages[url].links]
    if [(u, t) for u, t, _ in links] != [(a[0], a[1]) for a in world.anchors]:
        raise Fault("anchor_style_wrong", f"world {index}: a link has no recorded style")
    for (_, _, text), (_, _, role, style, topic) in zip(links, world.anchors):
        found = words(text) & set(TOPICS)
        expected = {topic} if style in NAMES_TOPIC else set()
        if found != expected:
            raise Fault("anchor_style_wrong", f"world {index} {role}/{style} {text!r}")
        stats[f"anchor:{world.shape}:{role}:{style}"] += 1


def check_anchor_coverage(stats):
    shapes = sorted(k[6:] for k in stats if k.startswith("shape:"))
    for shape in shapes:
        for role, styles in (("scent", SCENT_STYLES), ("plain", PLAIN_STYLES)):
            for style in styles:
                if not stats[f"anchor:{shape}:{role}:{style}"]:
                    raise Fault("anchor_style_unreached", f"{shape} {role}/{style}")


def check_claims(crawl, findable, index):
    false_finds = set(crawl.found) - findable
    if false_finds:
        raise Fault("decoy_accepted", f"world {index} {sorted(false_finds)[0]}")


def sweep(world, run, cost, findable, index, stats):
    for num, den in FRACTIONS:
        budget = cost["http_attempts"] * num // den
        crawl, _ = Crawl(world, run, budget).run()
        if crawl.attempts > budget:
            raise Fault("budget_exceeded", f"world {index} {crawl.attempts}>{budget}")
        check_claims(crawl, findable, index)
        stats[f"recall@{num}/{den}"] += len(set(crawl.found) & findable)
    stats["findable"] += len(findable)


def record(world, crawl, stats):
    stats[f"shape:{world.shape}"] += 1
    stats["pages"] += len(world.pages)
    stats["attempts"] += crawl.attempts
    stats["waited_s"] += crawl.waited
    for canary in world.canaries:
        stats[f"canary:{canary['intent']}"] += 1
    for decoy in world.decoys:
        stats[f"decoy:{decoy['kind']}"] += 1
    for page in world.pages.values():
        if page.chaos[0] != "ok":
            stats[f"chaos:{page.chaos[0]}"] += 1


def check_corpus(worlds):
    schemas, stats, seen = validators(), Counter(), set()
    for nonce in NONCES:
        for index in range(worlds):
            for cid in check_world(nonce, index, schemas, stats):
                if cid in seen:
                    raise Fault("canary_id_reused", cid)
                seen.add(cid)
    stats["canaries_unique"] = len(seen)
    check_anchor_coverage(stats)
    return stats


def anchor_line(stats):
    totals = Counter()
    for key, value in stats.items():
        if key.startswith("anchor:"):
            _, _, role, style = key.split(":")
            totals[f"{role}/{style}"] += value
    return " ".join(f"{k}={v}" for k, v in sorted(totals.items()))


def summary(stats, worlds):
    findable = stats["findable"] or 1
    shapes = " ".join(f"{k[6:]}={v}" for k, v in sorted(stats.items()) if k.startswith("shape:"))
    intents = " ".join(f"{k[7:]}={v}" for k, v in sorted(stats.items())
                       if k.startswith("canary:"))
    chaos = " ".join(f"{k[6:]}={v}" for k, v in sorted(stats.items()) if k.startswith("chaos:"))
    recall = " ".join(f"{k[7:]}={100 * v / findable:.1f}%" for k, v in sorted(stats.items())
                      if k.startswith("recall@"))
    return "\n".join([
        f"gym {2 * worlds} worlds ({shapes}), {stats['pages']} pages, "
        f"{stats['canaries_unique']} unique canaries",
        f"gym canaries {intents}",
        f"gym chaos {chaos}; decoys {stats['decoy:injection'] + stats['decoy:quoted']} "
        f"unfindable-named, {stats['decoy:near_miss']} near-miss",
        f"gym exhaustive crawl: intent = oracle = crawl on every canary; "
        f"{stats['attempts']} attempts equal oracle cost; 0 decoys accepted",
        f"gym anchors: {anchor_line(stats)}; every style in every shape, word contract held",
        f"gym budget sweep (reported, not gated): {recall} of findable canaries",
    ])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worlds", type=int, default=WORLDS)
    parser.add_argument("--mutant", choices=MUTANTS)
    args = parser.parse_args()
    if args.mutant:
        mutant.ACTIVE.add(args.mutant)
    try:
        stats = check_corpus(args.worlds)
    except Fault as fault:
        sys.exit(f"gym check failed: {fault}")
    print(summary(stats, args.worlds))


if __name__ == "__main__":
    main()
