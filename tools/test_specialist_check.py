"""Failing control for the SMEV-036 specialist mesh witness (RFC-0006)."""
import unittest

import specialist_check
from check import Fault


class SpecialistMutants(unittest.TestCase):
    def test_lease_cap_ignored_killed(self):
        with self.assertRaises(Fault) as caught:
            specialist_check.check_specialist("lease_cap_ignored")
        self.assertEqual(caught.exception.code, "holders_overlapped")
        self.assertIn("partition:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
