"""RFC-0006 witness (SMEV-011): signed envelopes, independently recomputed (gate S4).

This file reimplements the envelope signing bytes in Python (domain, NUL, RFC 8785 form)
and signs with the `cryptography` package. It never uses the engine's code to sign.
Ed25519 is deterministic, so for the same seed and envelope the engine's
`envelope sign` must produce the byte-identical signature, and every envelope must
validate against schemas/v1/signed-envelope.json.

The engine's `envelope verify` must then accept the valid result envelope and reject
each tampered copy with its named reason. The four RFC cases are wrong audience,
unknown key, replayed message ID and changed payload; the others below are extra. Each
copy except the replay is validly signed, so no reason can hide behind bad_signature.
Fixture keys are derived from public labels at run time and are test-only.

    python3 tools/envelope_check.py [--mutant missing_audience_check]
"""
import argparse
import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jsonschema import Draft202012Validator, FormatChecker

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault, read_json  # noqa: E402
from engine_gym import build_engine, engine_env  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = b"smesh-evidence.envelope.v0.1"
MUTANTS = {"missing_audience_check": "mutant-missing-audience-check"}
NOW = "2030-01-01T00:01:00Z"
FENCE = 3
TIMEOUT_S = 60


def seed(label):
    return hashlib.sha256(f"smesh-evidence fixture key {label}".encode()).digest()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def public(label):
    key = Ed25519PrivateKey.from_private_bytes(seed(label)).public_key()
    return b64(key.public_bytes(Encoding.Raw, PublicFormat.Raw))


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def signing_bytes(envelope):
    """RFC 8785 for this envelope's value subset: ASCII strings and small integers."""
    body = {k: v for k, v in envelope.items() if k != "signature"}
    return DOMAIN + b"\0" + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode()


def sign(envelope, label):
    out = dict(envelope, signature="")
    key = Ed25519PrivateKey.from_private_bytes(seed(label))
    out["signature"] = b64(key.sign(signing_bytes(out)))
    return out


PAYLOAD = b'{"facet_id":"earlier","evidence_ids":["ev-2"]}'
BASE = {
    "contract_version": "0.1", "run_id": "tern-m2", "message_id": "m-1", "kind": "result",
    "task_id": "t-earlier", "issuer_id": "archive-1", "audience_id": "coordinator",
    "key_id": "archive-1.k1", "fence_epoch": FENCE, "scope_digest": digest(b"scope"),
    "policy_digest": digest(b"policy"), "issued_at": "2030-01-01T00:00:00Z",
    "expires_at": "2030-01-01T00:05:00Z", "payload_digest": digest(PAYLOAD), "signature": "",
}
KEYS = {"archive-1.k1": "archive-1", "live-1.k1": "live-1"}


def case(name, edits, label="archive-1.k1", payload=PAYLOAD, mid=None):
    env = dict(BASE, message_id=mid or f"m-{name}", **edits)
    return name, sign(env, label), payload


def cases():
    """(name, envelope, payload, expected reason or None), in verification order."""
    valid = sign(BASE, "archive-1.k1")
    forged = dict(valid, task_id="t-current")  # changed after signing
    return [
        ("valid", valid, PAYLOAD, None),
        ("replayed", valid, PAYLOAD, "replayed_message"),
        (*case("audience", {"audience_id": "live-1"}), "wrong_audience"),
        (*case("unknown", {"key_id": "nobody.k1"}, label="nobody.k1"), "unknown_key"),
        (*case("payload", {}, payload=PAYLOAD + b" "), "payload_digest_mismatch"),
        ("forged", dict(forged, message_id="m-1"), PAYLOAD, "bad_signature"),
        (*case("issuer", {"issuer_id": "live-1"}), "issuer_mismatch"),
        (*case("run", {"run_id": "tern-other"}), "wrong_run"),
        (*case("policy", {"policy_digest": digest(b"other")}), "policy_mismatch"),
        (*case("scope", {"scope_digest": digest(b"other")}), "scope_mismatch"),
        (*case("early", {"issued_at": "2030-01-01T00:02:00Z"}), "not_yet_valid"),
        (*case("expired", {"expires_at": "2030-01-01T00:01:00Z"}), "expired"),
        (*case("stale", {"fence_epoch": FENCE - 1}), "stale_fence"),
        (*case("ahead", {"fence_epoch": FENCE + 1}), "fence_ahead"),
    ]


def engine(binary, *args):
    done = subprocess.run([str(binary), "envelope", *args], capture_output=True, text=True,
                          timeout=TIMEOUT_S, env=engine_env())
    if done.returncode != 0:
        raise Fault("engine_failed", done.stderr.strip())
    return done.stdout


def check_cross_signing(binary, work, validator):
    """The engine signs BASE with the same seed: the signature must match byte for byte."""
    path = work / "unsigned.json"
    path.write_text(json.dumps(BASE))
    ours = json.loads(engine(binary, "sign", "--seed-hex", seed("archive-1.k1").hex(), str(path)))
    theirs = sign(BASE, "archive-1.k1")
    if ours != theirs:
        raise Fault("signature_mismatch",
                    f"engine {ours['signature']} python {theirs['signature']}")
    key = Ed25519PrivateKey.from_private_bytes(seed("archive-1.k1")).public_key()
    key.verify(base64.urlsafe_b64decode(ours["signature"] + "=="), signing_bytes(ours))
    if list(validator.iter_errors(ours)):
        raise Fault("envelope_shape", "engine-signed envelope fails the schema")


def check_envelopes(mutant=None):
    binary = build_engine(MUTANTS.get(mutant))
    validator = Draft202012Validator(read_json(ROOT / "schemas/v1/signed-envelope.json"),
                                     format_checker=FormatChecker())
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        registry = {"keys": [{"key_id": k, "issuer_id": i, "public_key": public(k)}
                             for k, i in KEYS.items()]}
        (work / "keys.json").write_text(json.dumps(registry))
        check_cross_signing(binary, work, validator)
        verdicts = []
        for n, (name, env, payload, want) in enumerate(cases()):
            if list(validator.iter_errors(env)):
                raise Fault("envelope_shape", name)
            (work / f"e{n}.json").write_text(json.dumps(env))
            (work / f"p{n}.bin").write_bytes(payload)
            got = json.loads(engine(
                binary, "verify", "--registry", str(work / "keys.json"),
                "--audience", "coordinator", "--run-id", "tern-m2",
                "--policy-digest", digest(b"policy"), "--scope-digest", digest(b"scope"),
                "--now", NOW, "--fence", str(FENCE), "--replay-store", str(work / "replay"),
                str(work / f"e{n}.json"), str(work / f"p{n}.bin")))
            if got.get("reason") != want:
                raise Fault("verdict_wrong", f"{name}: expected {want or 'accepted'}, got {got}")
            verdicts.append(want or "accepted")
        admitted = (work / "replay").read_text().splitlines()
        if admitted != ["archive-1 m-1"]:
            raise Fault("replay_store_wrong", repr(admitted))
    return verdicts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        verdicts = check_envelopes(args.mutant)
    except Fault as fault:
        sys.exit(f"envelope check failed: {fault}")
    print(f"envelopes: engine and Python Ed25519 signatures byte-identical; "
          f"{len(verdicts)} cases, 1 accepted, rejections "
          f"{', '.join(v for v in verdicts if v != 'accepted')}; replay store holds only "
          f"the admitted message")


if __name__ == "__main__":
    main()
