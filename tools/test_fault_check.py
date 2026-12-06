"""Failing controls for the SMEV-028 live fault witness, and SMEV-006 on live faults."""
import unittest

import fault_check
from check import Fault


class FaultMutants(unittest.TestCase):
    def test_fault_ends_run_killed(self):
        with self.assertRaises(Fault) as caught:
            fault_check.check_faults("fault_ends_run")
        self.assertEqual(caught.exception.code, "fault_ended_run")
        self.assertIn("outcome failed", str(caught.exception))

    def test_timeout_refund_killed_on_live_faults(self):
        with self.assertRaises(Fault) as caught:
            fault_check.check_faults("timeout_refund")
        self.assertEqual(caught.exception.code, "uncertain_refunded")


if __name__ == "__main__":
    unittest.main()
