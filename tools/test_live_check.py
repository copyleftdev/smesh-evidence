"""Failing controls for the SMEV-023 and SMEV-024 live witness (RFC-0002 step 3)."""
import unittest

import live_check
from check import Fault


class LiveMutants(unittest.TestCase):
    def test_first_record_only_killed(self):
        with self.assertRaises(Fault) as caught:
            live_check.check_live("first_record_only")
        self.assertEqual(caught.exception.code, "forbidden_contacted")
        self.assertIn("mixed.test", str(caught.exception))

    def test_address_not_pinned_killed(self):
        with self.assertRaises(Fault) as caught:
            live_check.check_live("address_not_pinned")
        self.assertEqual(caught.exception.code, "unjudged_address_contacted")
        self.assertIn("rebind.test", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
