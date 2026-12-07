"""Failing control for the SMEV-037 mesh resume witness (RFC-0003)."""
import unittest

import mesh_resume_check
from check import Fault


class MeshResumeMutants(unittest.TestCase):
    def test_resume_reassigns_at_once_killed(self):
        with self.assertRaises(Fault) as caught:
            mesh_resume_check.check_mesh_resume("resume_reassigns_at_once")
        self.assertEqual(caught.exception.code, "holders_overlapped")


if __name__ == "__main__":
    unittest.main()
