import unittest

from life_metrics import parse_life


class LifeMetricsTest(unittest.TestCase):
    header = "game: JLIFE_TOTAL\t1\t3\n"
    row = "game: JLIFE\t1 rock 2 3 2 1 4 2 2 1 3 3 1 0 0 0 1 0 1 1 160 2 65 3\n"

    def test_snapshot(self):
        data = parse_life(self.header + self.row, 1)["rock"]
        self.assertEqual((data["launches"], data["old"], data["mid"]), (4, 1, 1))
        self.assertEqual(data["ticks"], 65)

    def test_invalid(self):
        for bad in (self.row, self.header, self.header + self.row * 2,
                    self.header + self.row.replace("160 2", "160 3"),
                    self.header + self.row.replace("0 1 0", "0 0 0")):
            with self.assertRaises(ValueError):
                parse_life(bad, 1)
