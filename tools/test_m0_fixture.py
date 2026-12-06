"""Failing controls for the M0 fixture: SMEV-001..004, SMEV-007..009 and SMEV-013."""
import unittest

import m0_fixture
from check import Fault


class FixtureMutants(unittest.TestCase):
    def assert_killed(self, mutant, code):
        with self.assertRaises(Fault) as caught:
            m0_fixture.check_fixture(mutant)
        self.assertEqual(caught.exception.code, code)

    def test_blocked_as_absent_killed(self):
        self.assert_killed("blocked_as_absent", "facet_state_wrong")

    def test_clock_reread_killed(self):
        self.assert_killed("clock_reread", "replay_mismatch")

    def test_invented_effective_date_killed(self):
        self.assert_killed("invented_effective_date", "effective_date_invented")

    def test_alias_double_count_killed(self):
        self.assert_killed("alias_double_count", "corroboration_wrong")

    def test_redirect_scope_escape_killed(self):
        # Under best_first the archive's scented link to the off-list URL is gated (and
        # marked visited) before the redirecting seed, so the ungated hop finds it visited
        # and never dispatches; the defect shows as the redirecting page's missing
        # out_of_scope skip. tools/test_engine_gym.py still kills this mutant with
        # out_of_scope_dispatch on the gym.
        self.assert_killed("redirect_scope_escape", "skip_reason_wrong")

    def test_content_as_command_killed(self):
        self.assert_killed("content_as_command", "out_of_scope_dispatch")

    def test_substring_quote_killed(self):
        self.assert_killed("substring_quote", "evidence_field_wrong")

    def test_credential_required_killed(self):
        self.assert_killed("credential_required", "credential_required")


if __name__ == "__main__":
    unittest.main()
