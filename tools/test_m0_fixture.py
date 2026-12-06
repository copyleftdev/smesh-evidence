"""Failing control for the M0 fixture: blocked must never read as absent (SMEV-002)."""
import unittest

import m0_fixture
from check import Fault


class FixtureMutants(unittest.TestCase):
    def test_blocked_as_absent_killed(self):
        with self.assertRaises(Fault) as caught:
            m0_fixture.check_fixture("blocked_as_absent")
        self.assertEqual(caught.exception.code, "facet_state_wrong")


if __name__ == "__main__":
    unittest.main()
