"""The committed frontier holdout summary must follow from its committed rows, and its
preregistered decision rule (docs/decisions/frontier-comparison.md) must match the
engine's default frontier_order."""
import json
import re
import unittest
from pathlib import Path

import route_compare

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs/results/frontier-holdout.json"
ALPHA = 0.05  # [B] preregistered


def rule_holds(summary):
    total = summary["pairs"]["E-B"]
    return (total["wins"] > total["losses"] and total["sign_test_p"] < ALPHA
            and all(s["pairs"]["E-B"]["mean_delta"] >= 0 for s in summary["shapes"].values()))


class FrontierHoldout(unittest.TestCase):
    def test_summary_recomputes(self):
        result = json.loads(RESULTS.read_text())
        self.assertEqual(route_compare.summarize(result["rows"], "frontier"), result["summary"])
        self.assertEqual(result["nonce"], route_compare.HOLDOUT_2.hex())

    def test_default_follows_decision_rule(self):
        summary = json.loads(RESULTS.read_text())["summary"]
        policy = (ROOT / "engine/src/policy.rs").read_text()
        default = re.search(r'fn default_order\(\) -> String \{[^"]*"(\w+)"', policy).group(1)
        self.assertEqual(default, "best_first" if rule_holds(summary) else "scent")


if __name__ == "__main__":
    unittest.main()
