"""Failing control for the SMEV-012 mesh witness (RFC-0006)."""
import unittest

import mesh_check
from check import Fault


class MeshMutants(unittest.TestCase):
    def test_unreached_branch_complete_killed(self):
        with self.assertRaises(Fault) as caught:
            mesh_check.check_mesh("unreached_branch_complete")
        self.assertEqual(caught.exception.code, "outcome_wrong")
        self.assertIn("archive-killed: satisfied != partial", str(caught.exception))

    def test_fence_not_bumped_killed(self):
        with self.assertRaises(Fault) as caught:
            mesh_check.check_mesh("fence_not_bumped")
        self.assertEqual(caught.exception.code, "stale_result_admitted")
        self.assertIn("stale-worker:", str(caught.exception))

    def test_quic_pin_ignored_killed(self):
        with self.assertRaises(Fault) as caught:
            mesh_check.check_mesh("quic_pin_ignored")
        self.assertEqual(caught.exception.code, "pin_ignored")
        self.assertIn("'archive'", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
