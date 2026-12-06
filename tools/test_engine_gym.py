"""Failing controls for the engine against the canary gym (issue #16)."""
import unittest

import engine_gym
from check import Fault

SMALL = 20  # worlds; world 0 already exercises both planted defects


class EngineMutants(unittest.TestCase):
    def assert_killed(self, mutant, code):
        with self.assertRaises(Fault) as caught:
            engine_gym.check_engine(SMALL, mutant)
        self.assertEqual(caught.exception.code, code)

    def test_substring_quote_killed(self):
        self.assert_killed("substring_quote", "decoy_accepted")

    def test_no_depth_repair_killed(self):
        engine_gym.ORDER = "best_first"
        try:
            self.assert_killed("no_depth_repair", "cost_disagree")
        finally:
            engine_gym.ORDER = None

    def test_redirect_scope_escape_killed(self):
        self.assert_killed("redirect_scope_escape", "out_of_scope_dispatch")


if __name__ == "__main__":
    unittest.main()
