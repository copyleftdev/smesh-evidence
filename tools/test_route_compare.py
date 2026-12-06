"""The committed holdout summary must follow from its committed rows (statistics and
agent-calc cross-check recomputed; no engine runs)."""
import json
import unittest
from pathlib import Path

import route_compare

RESULTS = Path(__file__).resolve().parents[1] / "docs/results/m1-routing-holdout.json"


class HoldoutSummary(unittest.TestCase):
    def test_summary_recomputes(self):
        result = json.loads(RESULTS.read_text())
        self.assertEqual(route_compare.summarize(result["rows"]), result["summary"])
        self.assertEqual(result["nonce"], route_compare.HOLDOUT.hex())
        self.assertEqual(result["router"], route_compare.ROUTER)

    def test_sign_test_is_exact(self):
        self.assertEqual(str(route_compare.sign_test(9, 1)), "11/512")
        self.assertEqual(route_compare.sign_test(0, 0), 1)


if __name__ == "__main__":
    unittest.main()
