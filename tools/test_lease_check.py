"""Failing control for the SMEV-035 leased-grant witness (RFC-0003)."""
import unittest

import lease_check
from check import Fault


class LeaseMutants(unittest.TestCase):
    def test_lease_unenforced_killed(self):
        with self.assertRaises(Fault) as caught:
            lease_check.check_lease("lease_unenforced")
        self.assertEqual(caught.exception.code, "holders_overlapped")


if __name__ == "__main__":
    unittest.main()
