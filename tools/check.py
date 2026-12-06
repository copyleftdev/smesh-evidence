"""Offline specification gate: S1 shape, S2 traceability and exact fixture recompute.

Every failure raises Fault with a stable code so tests can plant one defect at a
time and assert the exact diagnostic. No network access, no clock reads.
"""
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
DIMENSIONS = ("http_attempts", "body_bytes", "model_attempts", "delegations")
GATES = {f"S{n}" for n in range(1, 7)}
SENTINEL = "sha256:" + "0" * 64
BODIES = {"current": "current.txt", "earlier": "earlier.txt"}


class Fault(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def validator(name):
    schema = read_json(ROOT / "schemas/v1" / f"{name}.json")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def errors(name, doc):
    return {e.validator for e in validator(name).iter_errors(doc)}


def check_schemas():
    names = sorted(p.stem for p in (ROOT / "schemas/v1").glob("*.json"))
    for name in names:
        validator(name)
    return names


def check_invalid_fixtures():
    expected = read_json(ROOT / "fixtures/invalid/expected.json")
    for filename, keyword in expected.items():
        schema_name = filename.split(".", 1)[0]
        found = errors(schema_name, read_json(ROOT / "fixtures/invalid" / filename))
        if keyword not in found:
            raise Fault("negative_fixture_accepted", f"{filename} expected {keyword}, got {found}")
    return len(expected)


def check_origin(origin):
    parts = urlsplit(origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Fault("origin_not_normalized", origin)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise Fault("origin_not_normalized", origin)
    if parts.path not in ("", "/") or origin != origin.lower():
        raise Fault("origin_not_normalized", origin)


def check_run(run):
    if errors("run-request", run):
        raise Fault("run_shape", str(errors("run-request", run)))
    if run["deadline"] <= run["created_at"]:
        raise Fault("deadline_not_after_creation")
    ids = [f["facet_id"] for f in run["facets"]]
    if len(set(ids)) != len(ids):
        raise Fault("duplicate_facet")
    for origin in run["allowed_origins"]:
        check_origin(origin)


def check_evidence(run, evidence, body, policy_digest):
    if errors("evidence", evidence):
        raise Fault("evidence_shape", str(errors("evidence", evidence)))
    if evidence["run_id"] != run["run_id"]:
        raise Fault("evidence_wrong_run")
    if evidence["facet_id"] not in {f["facet_id"] for f in run["facets"]}:
        raise Fault("evidence_unknown_facet")
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(evidence["source_url"]))
    if origin not in run["allowed_origins"]:
        raise Fault("evidence_out_of_scope", origin)
    if evidence["artifact_digest"] != digest(body):
        raise Fault("artifact_digest_mismatch", evidence["evidence_id"])
    if evidence["text_digest"] != digest(body):
        raise Fault("text_digest_mismatch", evidence["evidence_id"])
    check_excerpt(body, evidence["start_byte"], evidence["end_byte"], evidence["excerpt"])
    if run["policy_digest"] != policy_digest:
        raise Fault("policy_digest_mismatch")


def check_excerpt(text, start, end, excerpt):
    if not 0 <= start < end <= len(text):
        raise Fault("excerpt_range_invalid", f"[{start},{end}) of {len(text)}")
    try:
        span = text[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise Fault("excerpt_splits_code_point") from error
    if span != excerpt:
        raise Fault("excerpt_not_byte_identical")


def check_report(run, report, evidence_by_id, bodies):
    """`bodies` lists every fetched body, robots.txt included: robots fetches are budgeted
    attempts (docs/decisions/robots-attempts.md)."""
    if errors("run-report", report):
        raise Fault("report_shape", str(errors("run-report", report)))
    if report["run_id"] != run["run_id"] or report["policy_digest"] != run["policy_digest"]:
        raise Fault("report_binding_mismatch")
    for dim in DIMENSIONS:
        parts = (report["committed"][dim], report["reserved"][dim], report["available"][dim])
        if report["cap"][dim] != sum(parts):
            raise Fault("budget_not_conserved", dim)
        if report["cap"][dim] != run["budget"][dim]:
            raise Fault("cap_differs_from_request", dim)
    if report["committed"]["body_bytes"] != sum(len(b) for b in bodies):
        raise Fault("body_bytes_mismatch")
    if report["committed"]["http_attempts"] != len(bodies):
        raise Fault("attempts_mismatch")
    check_report_facets(run, report, evidence_by_id)
    if report["replayable"] == (report["journal_digest"] == SENTINEL):
        raise Fault("sentinel_marked_replayable")


def check_report_facets(run, report, evidence_by_id):
    listed = [f["facet_id"] for f in report["facets"]]
    required = [f["facet_id"] for f in run["facets"] if f["required"]]
    if sorted(listed) != sorted(set(listed)) or not set(required) <= set(listed):
        raise Fault("required_facet_missing_or_repeated")
    for facet in report["facets"]:
        for ev_id in facet["evidence_ids"]:
            ev = evidence_by_id.get(ev_id)
            if ev is None or ev["facet_id"] != facet["facet_id"]:
                raise Fault("accepted_evidence_unresolved", ev_id)
        if facet["state"] == "accepted" and not facet["evidence_ids"]:
            raise Fault("accepted_without_evidence", facet["facet_id"])
        families = {evidence_by_id[i]["source_id"] for i in facet["evidence_ids"]}
        if facet["supporting_sources"] != len(families):
            raise Fault("corroboration_wrong", facet["facet_id"])


def load_m0():
    base = ROOT / "fixtures/m0"
    run = read_json(base / "run.json")
    report = read_json(base / "expected/report.json")
    ids = [i for f in report["facets"] for i in f["evidence_ids"]]
    evidence = [read_json(base / "expected" / f"{i}.json") for i in sorted(ids)]
    bodies = {k: (base / v).read_bytes() for k, v in BODIES.items()}
    policy = (base / "policy.json").read_bytes()
    return run, evidence, bodies, policy, report


def check_m0(run, evidence, bodies, policy, report):
    check_run(run)
    for ev in evidence:
        check_evidence(run, ev, bodies[ev["facet_id"]], digest(policy))
    if errors("policy", json.loads(policy)):
        raise Fault("policy_shape", str(errors("policy", json.loads(policy))))
    robots = (ROOT / "fixtures/m0/robots.txt").read_bytes()
    by_id = {ev["evidence_id"]: ev for ev in evidence}
    fetched = list(bodies.values()) + [robots] * len(run["allowed_origins"])
    check_report(run, report, by_id, fetched)


def load_trace():
    ledger = read_json(ROOT / "requirements/smesh-evidence.json")
    rfcs = {p.stem: p.read_text(encoding="utf-8") for p in (ROOT / "docs/rfcs").glob("RFC-*.md")}
    milestones = (ROOT / "plans/milestones.md").read_text(encoding="utf-8")
    return ledger, rfcs, milestones


def check_trace(ledger, rfcs, milestones):
    ids = [r["id"] for r in ledger]
    if ids != [f"SMEV-{n:03}" for n in range(1, len(ids) + 1)]:
        raise Fault("ledger_ids_not_contiguous")
    mutations = [r["mutation"] for r in ledger]
    if len(set(mutations)) != len(mutations):
        raise Fault("duplicate_mutation")
    for req in ledger:
        body = rfcs.get(req["rfc"])
        if body is None:
            raise Fault("rfc_missing", req["rfc"])
        if req["gate"] not in GATES:
            raise Fault("unknown_gate", req["id"])
        heading = f"## Acceptance obligation {req['id']}\n\n{req['requirement']}\n"
        line = f"Designated mutation: {req['mutation']}. Gate: {req['gate']}."
        if heading not in body or line not in body:
            raise Fault("requirement_not_in_rfc", req["id"])
        if not re.search(rf"\b{req['id']}\b", milestones):
            raise Fault("requirement_not_in_milestones", req["id"])
    uncovered = set(rfcs) - {r["rfc"] for r in ledger}
    if uncovered:
        raise Fault("rfc_without_requirement", ", ".join(sorted(uncovered)))


def check_no_hosted_workflows():
    if list((ROOT / ".github/workflows").glob("*")):
        raise Fault("hosted_workflows_present")


def main():
    try:
        schemas = check_schemas()
        negatives = check_invalid_fixtures()
        check_m0(*load_m0())
        ledger, rfcs, milestones = load_trace()
        check_trace(ledger, rfcs, milestones)
        check_no_hosted_workflows()
    except Fault as fault:
        sys.exit(f"check failed: {fault}")
    print(f"S1 {len(schemas)} schemas, {negatives} negative fixtures rejected, "
          "M0 fixtures recomputed")
    print(f"S2 {len(ledger)} requirements traced across {len(rfcs)} RFCs and milestones")


if __name__ == "__main__":
    main()
