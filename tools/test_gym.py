"""Failing and passing controls for the canary gym (RFC-0008)."""
import unittest

import gym_check
import gym_cli
from check import Fault
from gym import mutant
from gym.contract import run_request
from gym.crawl import Crawl
from gym.oracle import analyze
from gym.world import build, canary_line

SMALL = 20  # worlds per nonce; enough to place every unfindable kind


class GymControls(unittest.TestCase):
    def tearDown(self):
        mutant.ACTIVE.clear()

    def assert_killed(self, name, code):
        mutant.ACTIVE.add(name)
        with self.assertRaises(Fault) as caught:
            gym_check.check_corpus(SMALL)
        self.assertEqual(caught.exception.code, code)

    def test_clean_small_corpus_passes(self):
        stats = gym_check.check_corpus(SMALL)
        self.assertEqual(stats["canaries_unique"], sum(
            v for k, v in stats.items() if k.startswith("canary:")))

    def test_stale_canary_ids_killed(self):
        self.assert_killed("stale_canary_ids", "canary_id_reused")

    def test_unseeded_chaos_killed(self):
        self.assert_killed("unseeded_chaos", "nondeterministic_world")

    def test_oracle_robots_blind_killed(self):
        self.assert_killed("oracle_robots_blind", "findability_disagree")

    def test_decoy_accepted_killed(self):
        self.assert_killed("decoy_accepted", "decoy_accepted")

    def test_anchor_echo_killed(self):
        self.assert_killed("anchor_echo", "anchor_style_wrong")

    def test_decoy_lines_never_match_exactly(self):
        for index in range(SMALL):
            world = build(gym_check.NONCES[0], index)
            urls = {c["canary_id"]: c["urls"] for c in world.canaries}
            for decoy in world.decoys:
                cid, lines = decoy["canary_id"], world.pages[decoy["url"]].lines
                self.assertTrue(any(cid[:-1] in line for line in lines))
                if decoy["url"] not in urls[cid]:
                    self.assertNotIn(canary_line(cid), lines)

    def test_zero_budget_finds_nothing_and_spends_nothing(self):
        world = build(gym_check.NONCES[0], 2)
        crawl, exhausted = Crawl(world, run_request(world, 0, 0), 0).run()
        self.assertTrue(exhausted)
        self.assertEqual((crawl.attempts, crawl.found), (0, {}))

    def test_fresh_runs_draw_distinct_canaries(self):
        first, second = gym_cli.fresh_worlds(2), gym_cli.fresh_worlds(2)
        ids = lambda worlds: {c["canary_id"] for w in worlds for c in w.canaries}
        self.assertFalse(ids(first) & ids(second))

    def test_replay_from_nonce_rebuilds_world(self):
        world = gym_cli.fresh_worlds(1)[0]
        again = build(world.nonce, world.index)
        verdicts, cost = analyze(world, run_request(world, 0, 0))
        self.assertEqual((verdicts, cost), analyze(again, run_request(again, 0, 0)))


if __name__ == "__main__":
    unittest.main()
