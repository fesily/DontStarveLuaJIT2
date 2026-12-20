import unittest

from motion_counts import parse
from motion_abba import parse as parse_abba


class MotionCounts(unittest.TestCase):
    def test_abba_preserves_unmatched(self):
        chunk = "JCTX 3 JMAB 1 1 2 2 20 30 19 1 1234\n"
        arm, counts = parse_abba(chunk, 3, 2, 3, 4)
        self.assertEqual((arm, counts["setters"]), (1, 31))
        for phase in range(1, 7):
            self.assertEqual(parse_abba(chunk, 3, phase, 3, 4, optimized=True)[0], 1)
        with self.assertRaises(ValueError):
            parse_abba("JCTX 3 JMAB 0 1 2 2 20 30 0 0 1234\n", 3, 1, 3, 4, optimized=True)
        for bad in (chunk.replace("19 1", "19 0"), chunk.replace("19 1", "20 1"),
                    chunk.replace("JMAB 1", "JMAB 0"), chunk.replace("1 2 2", "1 3 2")):
            with self.assertRaises(ValueError):
                parse_abba(bad, 3, 2, 3, 4)

    chunk = """JCTX 2 JWRITES 30
JCTX 2 JMOTION 0 1 10 10 1 4 0 0 0
JCTX 2 JMOTION 1 1 10 10 0 3 1 0 0
JCTX 2 JMOTION 2 2 20 20 1 6 2 9 3
"""

    def test_coverage(self):
        writes, buckets = parse(self.chunk, 2, 3, 3)
        self.assertEqual((writes, sum(b[1] for b in buckets)), (30, 40))

    def test_bad_counts(self):
        for chunk in (self.chunk * 2, self.chunk.replace("9 3", "9 7"),
                      self.chunk.replace("0 1 10", "0 2 10"), self.chunk.replace("1 1 10", "1 0 10"),
                      self.chunk.replace("1 4 0", "1 4 6")):
            with self.assertRaises(ValueError):
                parse(chunk, 2, 3, 3)
