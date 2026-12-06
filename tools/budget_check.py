"""S5 gate for RFC-0003 (SMEV-005, SMEV-006): run the ledger interleaving explorer.

`budget-explore` drives the real engine ledger through every schedule of two workers,
with one crash point and one duplicate receipt; see engine/src/explore.rs. This harness
builds it (optionally with a planted defect) and turns its verdict into a Fault.

    python3 tools/budget_check.py [--mutant double_spend|timeout_refund]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import Fault  # noqa: E402
from engine_gym import build_engine, engine_env  # noqa: E402

MUTANTS = {"double_spend": "mutant-double-spend", "timeout_refund": "mutant-timeout-refund"}
TIMEOUT_S = 120


def check_budget(mutant=None):
    explorer = build_engine(MUTANTS.get(mutant)).with_name("budget-explore")
    done = subprocess.run([str(explorer)], capture_output=True, text=True, timeout=TIMEOUT_S,
                          env=engine_env())
    if done.returncode != 0:
        _, code, detail = done.stderr.strip().split(": ", 2)
        raise Fault(code, detail)
    return json.loads(done.stdout)["cases"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    args = parser.parse_args()
    try:
        cases = check_budget(args.mutant)
    except Fault as fault:
        sys.exit(f"budget check failed: {fault}")
    print("S5 budget explorer: " + "; ".join(
        f"{c['case']} {c['states']} states, {c['terminals']} terminals "
        f"({c['released']} released, {c['uncertain']} kept reserved, "
        f"{c['duplicates']} duplicate receipts absorbed)" for c in cases)
        + "; at most one dispatch, conservation holds everywhere")


if __name__ == "__main__":
    main()
