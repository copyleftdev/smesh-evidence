"""Engine-visible run requests and the hidden oracle manifest for a gym world."""
import hashlib
import json

from gym.world import ATTEMPTS_PER_URL, REDIRECT_CAP, SIZE_CAP

def policy_document(world, router=None, order=None):
    """The run policy bytes. Their SHA-256 is the run request's policy_digest. `router`
    adds RFC-0005 consultation settings; without it the engine routes by baseline only."""
    doc = {
        "contract_version": "0.1",
        "policy_id": "canary-gym-v1",
        "attempts_per_url": ATTEMPTS_PER_URL,
        "redirect_cap": REDIRECT_CAP,
        "size_cap_bytes": SIZE_CAP,
        "robots": "fail_closed",
        "extractor": "markdown-links-v1",
        "seeds": [origin + "/" for origin in world.allowed],
        "profiles": {"gym-registration": {"rule": "exact_line",
                                          "template": "Canary {facet_id} is registered."}},
    }
    if router is not None:
        doc["router"] = router
    if order is not None:
        doc["frontier_order"] = order
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()


def world_id(world):
    return f"gym-{hashlib.sha256(world.nonce).hexdigest()[:6]}-{world.index}"


def run_request(world, http_attempts, body_bytes, model_attempts=0, router=None, order=None):
    """What an engine under test receives. It never sees the manifest."""
    return {
        "contract_version": "0.1",
        "run_id": world_id(world),
        "goal": "Locate every listed canary and quote its registration line.",
        "mode": "local",
        "policy_digest": "sha256:" + hashlib.sha256(
            policy_document(world, router, order)).hexdigest(),
        "created_at": "2030-01-01T00:00:00Z",
        "deadline": "2030-01-02T00:00:00Z",
        "seed": world.index,
        "crawl_depth": world.crawl_depth,
        "delegation_depth": 0,
        "allowed_origins": world.allowed,
        "budget": {"http_attempts": http_attempts, "body_bytes": body_bytes,
                   "model_attempts": model_attempts, "delegations": 0},
        "facets": [{"facet_id": c["canary_id"],
                    "question": f"Where is canary {c['canary_id']} registered? "
                                f"It is filed under {c['topic']}. "
                                "Quote the registration line.",
                    "required": True, "capability_id": "live-docs",
                    "authority_profile_id": "gym-registration"} for c in world.canaries],
    }


def manifest(world, verdicts, cost):
    """Oracle-side truth for one world. Keep it away from the engine."""
    return {
        "contract_version": "0.1",
        "world_id": world_id(world),
        "nonce_sha256": hashlib.sha256(world.nonce).hexdigest(),
        "index": world.index,
        "shape": world.shape,
        "crawl_depth": world.crawl_depth,
        "allowed_origins": world.allowed,
        "foreign_origin": world.foreign,
        "page_count": len(world.pages),
        "exhaustive": dict(cost),
        "canaries": [{"canary_id": c["canary_id"], "urls": c["urls"], "topic": c["topic"],
                      "depth": c["depth"], "intent": c["intent"],
                      "verdict": verdicts[c["canary_id"]]} for c in world.canaries],
        "decoys": list(world.decoys),
    }


def world_digest(world):
    parts = [(url, page.body(), page.chaos) for url, page in sorted(world.pages.items())]
    material = repr((parts, world.canaries, world.decoys, world.allowed, world.crawl_depth))
    return hashlib.sha256(material.encode()).hexdigest()
