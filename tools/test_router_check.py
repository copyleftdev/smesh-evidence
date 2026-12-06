"""Failing control for RFC-0005 SMEV-010: the router accepts only slate members."""
import unittest

import router_check
from check import Fault


class RouterMutants(unittest.TestCase):
    def test_arbitrary_candidate_killed(self):
        with self.assertRaises(Fault) as caught:
            router_check.check_router(router_check.WORLDS, "arbitrary_candidate")
        self.assertEqual(caught.exception.code, "dispatch_target_wrong")


if __name__ == "__main__":
    unittest.main()
