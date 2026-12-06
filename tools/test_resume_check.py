"""Failing controls for the SMEV-032 and SMEV-033 crash and resume witness."""
import unittest

import resume_check
from check import Fault


class ResumeMutants(unittest.TestCase):
    def test_interrupted_resent_killed(self):
        with self.assertRaises(Fault) as caught:
            resume_check.check_resume("interrupted_resent")
        self.assertEqual(caught.exception.code, "unaccounted_request")

    def test_journal_write_behind_killed(self):
        with self.assertRaises(Fault) as caught:
            resume_check.check_resume("journal_write_behind")
        self.assertEqual(caught.exception.code, "unaccounted_request")


if __name__ == "__main__":
    unittest.main()
