from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from multi_overlay import configure, runtime_wrapper


class RuntimeOverlay(unittest.TestCase):
    wrapper = (Path(__file__).resolve().parents[2] / "android/bullet/bullet_full_replace.cc").read_text()

    def test_no_measurement_dependency(self):
        code = runtime_wrapper(self.wrapper, Path("/tmp/test host.dylib"))
        for token in ("DST_BULLET_MEASURE", "measurement_boundary", "g_metrics", "track_world",
                      "luaL_openlibs", "trace_pcall", "now_ns(", "fixture_openlibs"):
            self.assertNotIn(token, code)
        for token in ('#include "runtime_step.hpp"', '#define DJ_BACKEND_PATH "/tmp/test host.dylib"',
                      "static StepSimulationFn g_orig_step;", "static void bullet_full_replace_init(void)"):
            self.assertEqual(code.count(token), 1)
        for table in ("world_vtable", "own_table"):
            self.assertEqual(code.count(f"install_probe(reinterpret_cast<void *>(&{table}->"), 6)
        self.assertIn("NATIVE_MODULE_INITIALIZE", code)

    def test_reject_changed_wrapper(self):
        for text in (self.wrapper.replace("struct Timespec {", "struct Timespec{"),
                     self.wrapper + "\nstatic int g_step_hit_logged;"):
            with self.assertRaises(RuntimeError):
                runtime_wrapper(text, Path("host"))

    def test_stock_no_step_interception(self):
        code = runtime_wrapper(self.wrapper, None)
        for token in ("DST_BULLET_MEASURE", "replace_step_probe", "runtime_step.hpp",
                      "g_orig_", "now_ns(", "luaL_openlibs"):
            self.assertNotIn(token, code)
        self.assertIn("world vtable predict slot is module code", code)
        self.assertIn("dst::sdk::hook::patch_image_symbols(", code)
        self.assertNotIn("install_probe", code)

    def test_runtime_stages_no_diagnostics(self):
        for optimized in (False, True):
            with self.subTest(optimized=optimized), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                code, edits = configure(SimpleNamespace(core_sources=None), root, self.wrapper,
                                        True, Path("host"), runtime=True, optimized=optimized)
                self.assertFalse(edits)
                self.assertNotIn("DJ_EXPERIMENTS", code)
                self.assertEqual("DJ_RUNTIME_OPTIMIZED" in code, optimized)
                self.assertEqual((root / "runtime_queries.hpp").exists(), optimized)
                for name in ("solver_diagnostics.hpp", "multi_diagnostics.hpp", "shadow_step.hpp",
                             "motion_abba.hpp", "queries.hpp", "capture.hpp"):
                    self.assertFalse((root / name).exists())
