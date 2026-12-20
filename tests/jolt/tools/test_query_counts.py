import unittest

from query_counts import parse_chunk
from freeze_counts import unexpected_missing


class QueryCounts(unittest.TestCase):
    def test_only_butterflies_may_leave(self):
        counts = {"butterfly": {"missing": 155}, "other": {"missing": 0}}
        self.assertEqual(unexpected_missing(counts), {})
        counts["other"]["missing"] = 1
        self.assertEqual(unexpected_missing(counts), {"other": 1})

    names = {"btCollisionWorld::rayTest", "btDbvtBroadphase::rayTest",
             "btDbvtBroadphase::aabbTest", "btDbvtBroadphase::calculateOverlappingPairs"}

    def setUp(self):
        self.chunk = ""
        for name in sorted(self.names):
            pairs = name.endswith("Pairs")
            self.chunk += f"JQUERY 3 window {name} 0 {2 if pairs else 0}\n"
            self.chunk += f"JQUERY 3 control {name} {0 if pairs else 1} 0\n"

    def test_control_is_separate(self):
        result = parse_chunk(self.chunk, 3, 2, self.names)
        self.assertEqual(result[3]["btCollisionWorld::rayTest"], (0, 0))

    def test_continuous_freeze(self):
        chunk = self.chunk.replace("Pairs 0 2", "Pairs 0 0")
        middle = "\n".join(line for line in chunk.splitlines() if " window " in line)
        parse_chunk(middle, 3, 2, self.names, True, continuing=True)
        for bad in (chunk, middle.replace("rayTest 0 0", "rayTest 1 0"),
                    middle.replace("Pairs 0 0", "Pairs 1 0"), middle + "\n" + middle.replace("window", "restore")):
            with self.assertRaises(ValueError):
                parse_chunk(bad, 3, 2, self.names, True, continuing=True)
        with self.assertRaises(ValueError):
            parse_chunk(middle, 3, 2, self.names, True)

    def test_incomplete(self):
        for chunk in (self.chunk * 2, self.chunk.split("\n", 1)[1],
                      self.chunk.replace("rayTest 1 0", "rayTest 0 0"),
                      self.chunk.replace("Pairs 0 2", "Pairs 0 1")):
            with self.assertRaises(ValueError):
                parse_chunk(chunk, 3, 2, self.names)

    def test_freeze_boundaries(self):
        names = self.names | {"btDbvt::collideTV", "btDbvtBroadphase::setAabb"}
        chunk = "JQUERY 3 lead btDbvt::collideTV 4 0\n"
        chunk += self.chunk.replace("Pairs 0 2", "Pairs 0 0")
        chunk += "JQUERY 3 window btDbvt::collideTV 0 0\nJQUERY 3 control btDbvt::collideTV 2 0\n"
        chunk += "JQUERY 3 window btDbvtBroadphase::setAabb 0 0\nJQUERY 3 control btDbvtBroadphase::setAabb 0 0\n"
        for name in names:
            calls = 1 if name.endswith("Pairs") else 12 if name.endswith("setAabb") else 0
            chunk += f"JQUERY 3 restore {name} {calls} 0\n"
        result = parse_chunk(chunk, 3, 2, names, True, 12)
        self.assertEqual(result[3]["btDbvt::collideTV"], (0, 0))
        for bad in (chunk.replace("setAabb 12", "setAabb 11"), chunk.replace("Pairs 1 0", "Pairs 0 0"),
                    chunk.replace("collideTV 0 0", "collideTV 2 0"), chunk.replace("collideTV 2 0", "collideTV 0 0")):
            with self.assertRaises(ValueError):
                parse_chunk(bad, 3, 2, names, True, 12)
