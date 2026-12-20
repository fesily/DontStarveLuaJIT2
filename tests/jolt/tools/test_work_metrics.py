import unittest

from work_metrics import parse_work


class WorkMetricsTest(unittest.TestCase):
    def setUp(self):
        self.frame = {"zones": {"Scheduler": {}}, "elapsed_ms_per_tick": 50}
        self.chunk = "game: JWORK_META\t1\t113\t2\t300\t320\t23\n"
        for group, key, calls, total in (
            ("cpu", "Scheduler", 33, .4), ("cpu", "other", 32, .8),
            ("component", "combat", 120, .01), ("brain", "bee", 10, .02),
            ("due", "a.lua:8", 4, 4), ("executed", "a.lua:8", 3, .04),
            ("query", "Scheduler", 64, 123), ("query_time", "Scheduler", 64, .3),
        ):
            self.chunk += f"game: JWORK\t1\t{group}\t{key}\t{calls}\t{total}\n"

    def test_sampled_and_full_counts(self):
        work = parse_work(self.chunk, 1, 32, self.frame)
        self.assertAlmostEqual(work["thread_ms_per_tick"], 37.5)
        self.assertEqual(work["samples"], 2)
        self.assertEqual(work["executed"]["a.lua:8"]["count"], 3)
        self.assertEqual(work["query"]["Scheduler"]["total"], 123)

    def test_reject_corruption(self):
        for old, new in (("113\t2", "113\t1"), ("64\t123", "63\t123"),
                         ("3\t0.04", "5\t0.04"), ("32\t0.8", "32\t2"),
                         ("120\t0.01", "120\tnan"), ("32\t0.8", "32\t-1")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse_work(self.chunk.replace(old, new), 1, 32, self.frame)

    def test_reject_duplicate_or_incomplete(self):
        for chunk in (self.chunk * 2, self.chunk.rsplit("game:", 1)[0]):
            with self.assertRaises(ValueError):
                parse_work(chunk, 1, 32, self.frame)
