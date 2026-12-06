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


if __name__ == "__main__":
    unittest.main()
