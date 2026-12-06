"""Failing controls for the SMEV-029 to SMEV-031 and SMEV-034 live archive witness."""
import unittest

import archive_check
from check import Fault


class ArchiveMutants(unittest.TestCase):
    def test_robots_any_4xx_allows_killed(self):
        with self.assertRaises(Fault) as caught:
            archive_check.check_archive("robots_any_4xx_allows")
        self.assertEqual(caught.exception.code, "robots_ignored")
        self.assertIn("/page", str(caught.exception))

    def test_index_interval_ignored_killed(self):
        with self.assertRaises(Fault) as caught:
            archive_check.check_archive("index_interval_ignored")
        self.assertEqual(caught.exception.code, "capture_interval_wrong")

    def test_snapshot_trust_unscoped_killed(self):
        with self.assertRaises(Fault) as caught:
            archive_check.check_archive("snapshot_trust_unscoped")
        self.assertEqual(caught.exception.code, "untrusted_snapshot_accepted")
        self.assertIn("other.test", str(caught.exception))

    def test_robots_ignore_unreported_killed(self):
        with self.assertRaises(Fault) as caught:
            archive_check.check_archive("robots_ignore_unreported")
        self.assertEqual(caught.exception.code, "robots_mode_unreported")


if __name__ == "__main__":
    unittest.main()
