"""The committed Jev holdout summary must follow from its committed rows, and the
preregistered qualification rule (docs/decisions/jev-comparison.md) must hold as claimed."""
import json
import unittest
from pathlib import Path

import route_compare

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs/results/jev-holdout.json"
ALPHA = 0.05  # [B] preregistered


class JevHoldout(unittest.TestCase):
    def test_summary_recomputes(self):
        result = json.loads(RESULTS.read_text())
        self.assertEqual(route_compare.summarize(result["rows"], "jev"), result["summary"])
        self.assertEqual(result["nonce"], route_compare.HOLDOUT_3.hex())
        self.assertEqual(result["router"], route_compare.ROUTER_JEV)

    def test_qualification_holds_as_reported(self):
        summary = json.loads(RESULTS.read_text())["summary"]
        total = summary["pairs"]["J-E"]
        qualifies = (total["wins"] > total["losses"] and total["sign_test_p"] < ALPHA
                     and all(s["pairs"]["J-E"]["mean_delta"] >= 0
                             for s in summary["shapes"].values()))
        report = (ROOT / "docs/results/jev-holdout.md").read_text()
        self.assertEqual(qualifies, "**Jev qualifies" in report)


if __name__ == "__main__":
    unittest.main()
