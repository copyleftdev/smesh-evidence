"""Failing control for the SMEV-011 envelope witness (RFC-0006)."""
import unittest

import envelope_check
from check import Fault


class EnvelopeMutants(unittest.TestCase):
    def test_missing_audience_check_killed(self):
        with self.assertRaises(Fault) as caught:
            envelope_check.check_envelopes("missing_audience_check")
        self.assertEqual(caught.exception.code, "verdict_wrong")
        self.assertIn("audience:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
