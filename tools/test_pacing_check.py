"""Failing controls for the SMEV-025, SMEV-026 and SMEV-027 step 5 witness (RFC-0002)."""
import unittest

import pacing_check
from check import Fault


class PacingMutants(unittest.TestCase):
    def test_circuit_ignored_killed(self):
        with self.assertRaises(Fault) as caught:
            pacing_check.check_pacing("circuit_ignored")
        self.assertEqual(caught.exception.code, "circuit_not_honoured")
        self.assertIn("flaky.test", str(caught.exception))

    def test_wait_skipped_killed(self):
        with self.assertRaises(Fault) as caught:
            pacing_check.check_pacing("wait_skipped")
        self.assertEqual(caught.exception.code, "retry_after_not_waited")
        self.assertIn("slow.test", str(caught.exception))

    def test_retry_after_clamped_killed(self):
        with self.assertRaises(Fault) as caught:
            pacing_check.check_pacing("retry_after_clamped")
        self.assertEqual(caught.exception.code, "retry_after_violated")
        self.assertIn("away.test", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
