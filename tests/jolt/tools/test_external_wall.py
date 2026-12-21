from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest


@unittest.skipUnless(sys.platform == "darwin", "hosted Android driver uses libproc")
class ExternalWall(unittest.TestCase):
    def test_player_scene_protects_before_spawning(self):
        from soak import scenes, spawn_script
        scene = scenes.scene_scripts("1504")
        args = SimpleNamespace(protect_player=True, fixed_spawn=None)
        script = spawn_script(args, scene)
        self.assertLess(script.index("assert(TheWorld.ismastersim"), script.index("health:SetInvincible"))
        self.assertLess(script.index("health:SetInvincible"), script.index("ThePlayer.Physics:Teleport"))
        self.assertLess(script.index('end)("player")'), script.index("SpawnPrefab("))
        self.assertIn('rawset(_G, "_ds_soak_center", {wx, wz})', script)
        args.fixed_spawn = (0.0, 0.0)
        args.protect_player = False
        legacy = spawn_script(args, scene)
        self.assertIn("end)(0.0,0.0)", legacy)
        self.assertNotIn("ThePlayer.components.health", legacy)

    def test_frame_trace_uses_only_complete_intervals(self):
        from soak import guest_swap_stats
        text = ("[frame-trace] guest-swap n=4 dt_us=300000,20000,260000,40000 t_end=2.000000\n"
                "[frame-trace] guest-swap n=2 dt_us=100000 t_end=2.100000\n")
        row = guest_swap_stats(text, 1.6, 1.97)
        self.assertEqual(row["samples"], 2)
        self.assertEqual(row["covered_s"], .28)
        self.assertEqual(row["over_250ms"], 1)
        self.assertEqual(row["p50_ms"], 20)
        self.assertEqual(row["skipped_batches"], 1)
        self.assertNotIn("over_100ms", guest_swap_stats(text, 3, 4))

    def analyze(self, missing="butterfly", gap=0, error=None):
        from soak import analyze
        lines, markers = [], []

        def mark(tag, fields, time):
            lines.append(f"SOAK_{tag} {fields}\n")
            markers.append(dict(label=tag, fields=fields, line=len(lines), elapsed_s=time))

        def check(i):
            lost = int(i > 0)
            lines.append(f"DS_PERF_CHECK {1504-lost} {lost} 0 0 0 0 0 0 0 day\n")
            for name, count in (("butterfly", 156), ("other", 1348)):
                mark("PREFAB", f"{i} {name} {count} {lost if name == missing else 0}", 0)

        check(-1)
        check(0)
        mark("BEGIN", "1 100 0", 3)
        check(1)
        mark("END", "1 400 300", 13)
        mark("BEGIN", f"2 {400+gap} 300", 14)
        check(2)
        mark("END", f"2 {700+gap} 600", 33)
        mark("COMPLETE", "600", 33)
        result = dict(vm_report=["Lua 5.1"], host_mapped=True, normal_process_exit=False, error=error)
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(output=Path(directory), arm="jolt", ticks=600, span=300,
                                   external_wall=True, protect_player=False, awake_rocks=False,
                                   life_probe=False, frame_probe=False, work_clock=None)
            (args.output / "game.log").touch()
            analyze(SimpleNamespace(lines=lines, markers=markers), result, args)
        return result

    def test_whole_interval_includes_boundaries(self):
        result = self.analyze()
        self.assertEqual(result["external_wall_tps"], 20)
        self.assertTrue(result["validated_measurement"])
        self.assertFalse(result["validated_windows"])
        self.assertNotIn("physics", result["windows"][0])

    def test_invalid_results_have_no_rate(self):
        for case in (dict(missing="other"), dict(gap=1), dict(error="reset")):
            self.assertNotIn("external_wall_tps", self.analyze(**case))
