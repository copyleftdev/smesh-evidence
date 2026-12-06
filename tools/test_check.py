"""Failing controls for tools/check.py: plant one defect, expect one named diagnostic."""
import copy
import unittest

import check


class FixtureControls(unittest.TestCase):
    def setUp(self):
        self.m0 = check.load_m0()

    def planted(self):
        return copy.deepcopy(self.m0)

    @staticmethod
    def facet(evidence, facet_id):
        return next(ev for ev in evidence if ev["facet_id"] == facet_id)

    def assert_fault(self, code, args):
        with self.assertRaises(check.Fault) as caught:
            check.check_m0(*args)
        self.assertEqual(caught.exception.code, code)

    def test_clean_fixture_passes(self):
        check.check_m0(*self.planted())

    def test_one_changed_character_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        bodies["earlier"] = bodies["earlier"].replace(b"25", b"26")
        recomputed = check.digest(bodies["earlier"])
        earlier = self.facet(evidence, "earlier")
        earlier["artifact_digest"] = earlier["text_digest"] = recomputed
        self.assert_fault("excerpt_not_byte_identical", (run, evidence, bodies, policy, report))

    def test_substring_at_wrong_offset_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        current = self.facet(evidence, "current")
        current["excerpt"] = "permit is required for gatherings over 50 people."
        self.assert_fault("excerpt_not_byte_identical", (run, evidence, bodies, policy, report))

    def test_offset_splitting_code_point_rejects(self):
        text = "Gebühr gilt.".encode()
        with self.assertRaises(check.Fault) as caught:
            check.check_excerpt(text, 0, 4, "Geb")
        self.assertEqual(caught.exception.code, "excerpt_splits_code_point")
        check.check_excerpt(text, 0, 5, "Gebü")

    def test_altered_artifact_digest_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        bodies["current"] = bodies["current"] + b" "
        self.assert_fault("artifact_digest_mismatch", (run, evidence, bodies, policy, report))

    def test_unconserved_budget_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        report["available"]["body_bytes"] += 1
        self.assert_fault("budget_not_conserved", (run, evidence, bodies, policy, report))

    def test_refund_hidden_in_available_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        report["committed"]["http_attempts"] -= 1
        report["available"]["http_attempts"] += 1
        self.assert_fault("attempts_mismatch", (run, evidence, bodies, policy, report))

    def test_sentinel_journal_cannot_claim_replay(self):
        run, evidence, bodies, policy, report = self.planted()
        report["journal_digest"] = check.SENTINEL
        self.assert_fault("sentinel_marked_replayable", (run, evidence, bodies, policy, report))

    def test_out_of_scope_source_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        current = self.facet(evidence, "current")
        current["source_url"] = "https://elsewhere.example/effective-policy"
        self.assert_fault("evidence_out_of_scope", (run, evidence, bodies, policy, report))

    def test_unresolved_accepted_evidence_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        report["facets"][1]["evidence_ids"] = ["ev-missing"]
        self.assert_fault("accepted_evidence_unresolved", (run, evidence, bodies, policy, report))

    def test_policy_digest_drift_rejects(self):
        run, evidence, bodies, policy, report = self.planted()
        self.assert_fault("policy_digest_mismatch", (run, evidence, bodies, policy + b"x", report))

    def test_unnormalized_origin_rejects(self):
        for origin in ("https://user@city.tern.example", "https://city.tern.example/a",
                       "https://City.tern.example", "ftp://city.tern.example"):
            with self.assertRaises(check.Fault):
                check.check_origin(origin)


class TraceControls(unittest.TestCase):
    def setUp(self):
        self.ledger, self.rfcs, self.milestones = check.load_trace()

    def assert_fault(self, code, ledger=None, rfcs=None, milestones=None):
        with self.assertRaises(check.Fault) as caught:
            check.check_trace(ledger or self.ledger, rfcs or self.rfcs,
                              self.milestones if milestones is None else milestones)
        self.assertEqual(caught.exception.code, code)

    def test_clean_trace_passes(self):
        check.check_trace(self.ledger, self.rfcs, self.milestones)

    def test_edited_requirement_text_rejects(self):
        ledger = copy.deepcopy(self.ledger)
        ledger[0]["requirement"] += " Mostly."
        self.assert_fault("requirement_not_in_rfc", ledger=ledger)

    def test_requirement_missing_from_milestones_rejects(self):
        self.assert_fault("requirement_not_in_milestones", milestones="no ids here")

    def test_rfc_without_requirement_rejects(self):
        rfcs = dict(self.rfcs, **{"RFC-0099": "# orphan"})
        self.assert_fault("rfc_without_requirement", rfcs=rfcs)

    def test_gap_in_ids_rejects(self):
        self.assert_fault("ledger_ids_not_contiguous", ledger=self.ledger[1:])


if __name__ == "__main__":
    unittest.main()
