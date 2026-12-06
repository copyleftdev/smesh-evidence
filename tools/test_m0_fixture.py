"""Failing controls for the M0 fixture: SMEV-001, SMEV-002, SMEV-008, SMEV-009, SMEV-013."""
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

    def test_credential_required_killed(self):
        self.assert_killed("credential_required", "credential_required")


if __name__ == "__main__":
    unittest.main()
