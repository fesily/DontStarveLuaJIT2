"""Small checks for the soak observer's world-reset boundary."""
from types import SimpleNamespace
import unittest

from soak import Observer


class ObserverTest(unittest.TestCase):
    def observer(self, lines):
        obs = Observer.__new__(Observer)
        obs.lines = lines
        obs.proc = SimpleNamespace(poll=lambda: None)
        obs.pump = lambda: None
        obs.phase = "tick-window-6"
        return obs

    def test_initial_restart_is_not_failure(self):
        obs = self.observer([
            "[doNotStarve] [instance_0] restart called on (lua) instance_0\n",
            "SOAK_WARMUP 180 Lua 5.1\n",
            "SOAK_COMPLETE 18000\n",
        ])
        self.assertEqual(obs.wait(r"SOAK_COMPLETE\s+(\d+)", 1, reject_reset_after=1)[1], "18000")

    def test_reset_after_warmup_rejects_later_complete(self):
        obs = self.observer([
            "SOAK_WARMUP 180 Lua 5.1\n",
            "[doNotStarve] [instance_0] Received world reset request\n",
            "SOAK_COMPLETE 18000\n",
        ])
        with self.assertRaisesRegex(RuntimeError, "original measurement world reset"):
            obs.wait(r"SOAK_COMPLETE\s+(\d+)", 1, reject_reset_after=0)


if __name__ == "__main__":
    unittest.main()
