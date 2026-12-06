"""Failing controls for RFC-0003: SMEV-005 double_spend and SMEV-006 timeout_refund."""
import unittest

import budget_check
import m0_fixture
from check import Fault


class BudgetMutants(unittest.TestCase):
    def assert_killed(self, run, mutant, code):
        with self.assertRaises(Fault) as caught:
            run(mutant)
        self.assertEqual(caught.exception.code, code)

    def test_double_spend_killed(self):
        # Both workers pass admission for the last attempt; conservation breaks at once.
        self.assert_killed(budget_check.check_budget, "double_spend", "budget_not_conserved")

    def test_timeout_refund_killed_by_explorer(self):
        self.assert_killed(budget_check.check_budget, "timeout_refund", "uncertain_refunded")

    def test_timeout_refund_killed_by_engine(self):
        # The same defect in the running engine: the dead adapter's attempt is refunded, so
        # the server's own log shows one more request than the budget accounts for.
        self.assert_killed(m0_fixture.check_fixture, "timeout_refund", "dispatch_log_mismatch")


if __name__ == "__main__":
    unittest.main()
