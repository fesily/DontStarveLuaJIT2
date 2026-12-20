import json
from pathlib import Path
import unittest
import zipfile

from stress_world import FIELDS, encode, replay


class StressWorldTest(unittest.TestCase):
    def setUp(self):
        with zipfile.ZipFile(Path(__file__).resolve().parents[1] / "results/stress/worlds.zip") as z:
            self.model = json.loads(z.read("1060.json"))
        self.frame = self.model["frames"][0]

    def test_projection(self):
        _, info = encode(self.frame, 1)
        self.assertEqual(info["counts"]["awake"], self.model["contacts"][0]["active"])
        self.assertEqual(sum(info["filters"].values()) + info["counts"]["mesh"], self.frame["count"])

    def test_missing_body(self):
        self.frame["bodies"].pop()
        with self.assertRaisesRegex(ValueError, "body count"):
            encode(self.frame, 1)

    def test_unknown_dynamic_shape(self):
        body = next(b for b in self.frame["bodies"] if not b[FIELDS.index("flags")])
        body[FIELDS.index("kind")] = "other"
        with self.assertRaises(ValueError):
            encode(self.frame, 1)

    def test_mesh_contact(self):
        self.model["contacts"][0]["mesh_points"] = 1
        with self.assertRaisesRegex(ValueError, "mesh"):
            replay(self.model, None)

    def test_missing_step(self):
        self.model["contacts"].pop(3)
        with self.assertRaisesRegex(ValueError, "time series"):
            replay(self.model, None)


if __name__ == "__main__":
    unittest.main()
