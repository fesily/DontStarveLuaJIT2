import unittest

from adapter_phases import breakdown


class AdapterPhases(unittest.TestCase):
    row = dict(jolt=dict(context="3"), physics=dict(
        step_calls=1, substeps=2, step_us_total=100, predict_us_mean=5,
        collision_us_mean=1, islands_us_mean=2, solve_us_mean=20, integrate_us_mean=15))
    line = "JCTX 3 JPHASES 1 2 22 3 30 5 1000 12000 2000 8000 1000 3000\n"

    def test_accounting(self):
        result = breakdown(self.row, self.line.replace("CTX 3", "CTX 1") + self.line)
        self.assertEqual(sum(result.values()), 100)
        self.assertEqual((result["outer"], result["commit_other"], result["solve_other"]), (11, 6, 2))

    def test_outer(self):
        result = breakdown(self.row, self.line + "JCTX 3 JOUTER 6000 0 1000 1000 500 500\n")
        self.assertEqual(sum(result.values()), 100)
        self.assertEqual(result["outer_other"], 2)

    def test_aabb(self):
        counts = []
        prefix = self.line + "JCTX 3 JAABB "
        result = breakdown(self.row, prefix + "4000 8000 12 15 10 15\n", counts)
        self.assertEqual(counts, [(22, 12, 15, 10, 15)])
        self.assertEqual((result["body"], result["proxy_with_check"], sum(result.values())), (4, 8, 100))
        for invalid in ("4000 7999 12 15 10 0", "4000 8000 12 15 1 0", "4000 8000 12 15 10 16"):
            with self.assertRaises(ValueError):
                breakdown(self.row, prefix + invalid)

    def test_invalid(self):
        for chunk in ("", self.line * 2, self.line.replace("1 2 22", "1 3 22"),
                      self.line.replace(" 30 ", " nan "), self.line.replace("12000", "50000")):
            with self.assertRaises(ValueError):
                breakdown(self.row, chunk)
