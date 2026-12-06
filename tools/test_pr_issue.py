import unittest
from pr_issue import primary_issue


class IssueReferenceTests(unittest.TestCase):
    def test_closing_and_partial_references(self):
        for body in ("Closes #12", "Summary\r\nRefs #12\r\n"):
            self.assertEqual(primary_issue(body), "12")

    def test_missing_or_unresolved_reference(self):
        for body in ("", "Closes #N", "Refs #0", "Example: Closes #12", "Refs owner/repo#12"):
            with self.assertRaisesRegex(ValueError, "PR requires"):
                primary_issue(body)
