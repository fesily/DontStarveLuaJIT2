"""Offline checks for the Android stress fixture. No APK or game launch."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bullet import build as builder
from bullet import run as runner


def sample():
    row = dict(profile="parallel", invalid=0, window_ns=1000000000,
               step_calls=20, calls=40, bodies_total=40000, max_bodies=1000,
               manifolds_total=120000, active_total=36000,
               step_us_total=200000, collision_us_total=120000,
               solve_us_total=10000, island_us_total=5000,
               integrate_us_total=7000, predict_us_total=1600,
               step_us_max=14000, predict_us_max=100, t_sec=10, t_nsec=50)
    for phase in runner.PHASES:
        row[phase + "_calls"] = 40
        row[phase + "_submissions"] = 0
        row[phase + "_tasks"] = 0
    row.update(predict_submissions=40, predict_tasks=800)
    return row


def workload():
    check = dict(phase="day", fighting=850)
    return dict(success=True, session="same", snapshot_sha256="abc",
                scene="1504", origin=[0, 0], world_seed=123456,
                check_start_alive=1504, check_end_alive=1504,
                predict_bodies_mean=1170, active_mean=1100, manifolds_mean=4000,
                check_start=check, check_end=check)


def diagnostic_sample():
    row = sample()
    row.update({"diag_" + key: 0 for key in runner.DIAG_FIELDS})
    row.update(diag_schema=1, diag_steps=40, diag_processed=40,
               diag_pairs=160000, diag_samples=3, diag_sample_pairs=12000,
               diag_capsules=12000, diag_callbacks=5000, diag_callback_ns=1000000,
               diag_capsules_ns=7000000, diag_sample_dispatch_ns=9000000,
               diag_aabb_ns=20000000, diag_overlap_ns=5000000, diag_dispatch_ns=95000000)
    return row


def motion_sample(profile):
    batch = profile == "dst_motion"
    return dict(motion_sync_calls=40, motion_sync_ns=4000000,
                motion_queued=36000 if batch else 0, motion_flushed=36000 if batch else 0,
                motion_flushes=40 if batch else 0)


class FixtureTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang++"), "requires clang++")
    def test_adaptive_gc_policy(self):
        source = Path(__file__).resolve().parents[1] / "test_adaptive_gc.cpp"
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "gc-policy"
            subprocess.run(["clang++", "-std=c++20", str(source), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_adaptive_gc_opt_in(self):
        game = runner.enter_game
        with patch.object(game, "build_sdk_plugin") as build:
            game.build_fixture_plugin("out")
            self.assertEqual(build.call_args.args[3], [])
            game.build_fixture_plugin("out", world_seed=123456, adaptive_gc=True)
            flags = build.call_args.args[3]
            self.assertIn("-DFIXTURE_WORLD_SEED=123456", flags)
            self.assertIn("-DFIXTURE_ADAPTIVE_GC=1", flags)
            self.assertIn("-mno-outline-atomics", flags)

    def test_sdk_runtime_env_is_scoped_to_child(self):
        parent = {"HOME": "/home/test", "MACAPK_ANDROID_ENVIRON": "1",
                  "DST_SDK_ANDROID_MODULES": "stale.so", "DJ_FLIGHT_PREFIX": "stale",
                  "SECRET_TOKEN": "private"}
        with patch.dict(os.environ, parent, clear=True):
            env = runner.enter_game.sdk_runtime_env("loader.so", [Path("fixture.so"), "game.so"])
            self.assertEqual(dict(os.environ), parent)
        self.assertEqual(env["HOME"], parent["HOME"])
        self.assertEqual(env["MACAPK_ANDROID_ENVIRON"], "0")
        self.assertEqual(env["MACAPK_PRELOAD_SO"], "loader.so")
        self.assertEqual(env["DST_SDK_ANDROID_MODULES"], "fixture.so:game.so")
        self.assertNotIn("DJ_FLIGHT_PREFIX", env)
        self.assertNotIn("SECRET_TOKEN", env)

    def test_sdk_runtime_env_rejects_ambiguous_modules(self):
        for modules in ([], [""], ["one.so:two.so"]):
            with self.subTest(modules=modules), self.assertRaises(ValueError):
                runner.enter_game.sdk_runtime_env("loader.so", modules)

    def test_legacy_imports_share_overlay_hooks(self):
        import build_bullet282_full
        import stress_ab

        self.assertIs(build_bullet282_full, builder)
        self.assertIs(stress_ab, runner)

    def test_resources(self):
        self.assertEqual(builder.DEFAULT_SOURCE, runner.TESTS.parent / "3rd/bullet282")
        for path in (builder.WRAPPER_SRC, runner.BULLET_MODULE_SRC, runner.FULL_BUILDER,
                     Path(runner.enter_game.FIXTURE_LUA_SRC),
                     Path(runner.enter_game.FIXTURE_PLUGIN_SRC)):
            self.assertTrue(path.is_file(), path)
        scene = runner.stress_scenes.scene_scripts("1504")
        self.assertIn("DS_WORLD_ACTIVE", runner.scene_spawn(scene, (0, 0)))
        with tempfile.TemporaryDirectory() as tmp:
            runner.stage_world(None, Path(tmp), True)
            root = Path(tmp) / runner.enter_game.FIXTURE_MOUNT_SUBPATH
            self.assertIn("DS_WORLD_CAPTURED", (root / "dst_bullet_snapshot.lua").read_text())

    @patch("subprocess.run")
    def test_full_module_selection(self, run):
        args = SimpleNamespace(output=Path("out"), variants={}, collision_diagnostics=True,
                               trace_lua_contacts=True)
        runner.build_selected_modules(args, ["stock_repeat", "stock", "bullet282", "dst_motion"])
        self.assertEqual(run.call_count, 3)
        for call, profile in zip(run.call_args_list, ("stock", "parallel", "dst_motion")):
            cmd = call.args[0]
            self.assertEqual(cmd[cmd.index("--profile") + 1], profile)
            self.assertIn("--collision-diagnostics", cmd)
            self.assertIn("--trace-lua-contacts", cmd)
        self.assertEqual(Path(args.stock_module).name, "libbullet282_stock_diag_lua.so")
        self.assertEqual(Path(args.bullet_module).name, "libbullet282_parallel_diag_lua.so")
        self.assertEqual(args.variants["dst_motion"].name, "libbullet282_dst_motion_diag_lua.so")
        run.reset_mock()
        args.collision_diagnostics = args.trace_lua_contacts = False
        runner.build_selected_modules(args, ["baseline", "pair_cache"])
        run.assert_called_once()
        self.assertEqual(args.variants["pair_cache"].name, "libbullet282_pair_cache.so")
        self.assertNotIn("--collision-diagnostics", run.call_args.args[0])


class MeasurementTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang++") and os.name == "posix", "needs LP64 clang++")
    def test_native_motion_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "check_motion"
            subprocess.run(["clang++", "-std=c++17", "-O2", "-pthread",
                            builder.HERE / "test_dst_batch.cc", "-o", exe], check=True)
            subprocess.run([exe], check=True, timeout=30)

    @unittest.skipUnless(os.getenv("BULLET282_TEST_OVERLAY") == "1", "opt-in host build")
    def test_motion_overlay(self):
        source = builder.DEFAULT_SOURCE / "src"
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / "motion"
            builder.motion_source(builder.DEFAULT_SOURCE, overlay)
            for profile in builder.MOTION_PROFILES:
                flags = (["-DBT_FIXTURE_DST_BATCH=1", "-I", builder.DEFAULT_CONTRACTS]
                         if profile == "dst_motion" else [])
                with self.subTest(profile=profile):
                    subprocess.run(["clang++", "-std=c++17", "-DBT_NO_PROFILE", "-fsyntax-only",
                                    *flags, "-I", source, "-I", builder.HERE, "-iquote",
                                    source / "BulletDynamics/Dynamics",
                                    overlay / "btDiscreteDynamicsWorld.cpp"], check=True)

    @unittest.skipUnless(os.getenv("BULLET282_TEST_OVERLAY") == "1", "opt-in host build")
    def test_native_collision_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, build = root / "bullet", root / "build"
            src.mkdir()
            for name in ("CMakeLists.txt", "Bullet282Standalone.cmake"):
                shutil.copyfile(builder.DEFAULT_SOURCE / name, src / name)
            for folder in ("src", "tests"):
                shutil.copytree(builder.DEFAULT_SOURCE / folder, src / folder)
            overlay = root / "diagnostics"
            builder.diagnostic_sources(src, overlay)
            for path in overlay.glob("*.cpp"):
                target, = (src / "src").rglob(path.name)
                shutil.copyfile(path, target)
            subprocess.run(["cmake", "-S", src, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                            "-DBULLET282_PARALLEL=OFF", "-DBULLET282_PARALLEL_NARROWPHASE=ON",
                            f'-DCMAKE_CXX_FLAGS=-I"{builder.HERE}"'], check=True)
            subprocess.run(["cmake", "--build", build, "-j", "4", "--target",
                            "bullet282_narrowphase_test"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([build / "bullet282_narrowphase_test"], check=True)
            exe = build / "check_diag"
            subprocess.run(["clang++", "-std=c++17", "-O2", "-pthread", "-I", src / "src",
                            builder.HERE / "test_collision_diag.cc",
                            build / "BulletCollision/libBulletCollision.a",
                            build / "LinearMath/libLinearMath.a", "-o", exe], check=True)
            subprocess.run([exe], check=True)

    def test_collision_breakdown(self):
        row = diagnostic_sample()
        result = runner.derive_bullet_metrics([row], 9, 11, 1, "parallel", True)
        self.assertEqual(result["pairs_mean"], 4000)
        self.assertEqual(result["aabb_us_mean"], 500)
        self.assertEqual(result["overlap_us_mean"], 125)
        self.assertEqual(result["dispatch_us_mean"], 2375)
        self.assertEqual(result["sample_dispatch_us_mean"], 3000)
        self.assertAlmostEqual(result["plain_dispatch_us_mean"], 86000 / 37)
        self.assertEqual(result["diag_scheduled"], 0)
        self.assertEqual(result["diag_processed"], 40)
        self.assertEqual(set(runner.DIAG_METRICS) - result.keys(),
                         {"single_child_hits", "neon_capsule_hits", "compound_leaf_hits", "pair_cache_hits"})
        scheduled = dict(row, diag_processed=39, diag_scheduled=1, diag_runs=2,
                         diag_busy=1, diag_run_pairs=2048,
                         collision_submissions=1, collision_tasks=26)
        self.assertEqual(runner.collision_breakdown(scheduled)["diag_busy"], 1)

    def test_collision_feature_receipts(self):
        self.assertEqual(builder.COLLISION_VARIANTS["compound_leaf"], ("SINGLE_CHILD", "COMPOUND_LEAF"))
        self.assertEqual(builder.COLLISION_VARIANTS["pair_cache"], ("SINGLE_CHILD", "COMPOUND_LEAF", "PAIR_CACHE"))
        for profile, features in builder.COLLISION_VARIANTS.items():
            row = dict(diagnostic_sample(), profile=profile, diag_processed=0, diag_stock=40,
                       predict_submissions=0, predict_tasks=0)
            if profile in builder.MOTION_PROFILES:
                row.update(motion_sample(profile))
            for feature in features:
                row[feature.lower() + "_hits"] = 100
            result = runner.derive_bullet_metrics([row], 9, 11, 1, profile, True)
            for feature in features:
                key = feature.lower() + "_hits"
                self.assertEqual(result[key], 100)
                with self.assertRaises(ValueError):
                    runner.collision_breakdown(dict(row, **{key: 0}))
                with self.assertRaises(ValueError):
                    runner.collision_breakdown({k: v for k, v in row.items() if k != key})
            for unexpected in set(runner.COLLISION_FEATURES) - set(features):
                with self.assertRaises(ValueError):
                    runner.collision_breakdown(dict(row, **{unexpected.lower() + "_hits": 1}))
            with self.assertRaises(ValueError):
                runner.derive_bullet_metrics([row], 9, 11, 1, "stock", True)
            with self.assertRaises(ValueError):
                runner.derive_bullet_metrics([dict(row, solve_submissions=1, solve_tasks=4)],
                                             9, 11, 1, profile, True)

    def test_motion_receipts(self):
        for profile in builder.MOTION_PROFILES:
            self.assertEqual(builder.COLLISION_VARIANTS[profile], builder.COLLISION_VARIANTS["pair_cache"])
            row = dict(sample(), profile=profile, predict_submissions=0, predict_tasks=0,
                       **motion_sample(profile))
            result = runner.derive_bullet_metrics([row], 9, 11, 1, profile)
            self.assertEqual(result["motion_us_mean"], 100)
            for key in runner.MOTION_FIELDS:
                with self.assertRaises(ValueError):
                    runner.motion_breakdown({k: v for k, v in row.items() if k != key})
            for bad in (dict(motion_sync_calls=39), dict(motion_sync_calls=61),
                        dict(motion_sync_ns=200001000), dict(motion_sync_ns=0),
                        dict(motion_flushed=5), dict(motion_flushes=39), dict(profile="pair_cache"),
                        dict(motion_queued=40, motion_flushed=40, motion_flushes=40),
                        dict(profile="dst_direct" if profile == "dst_motion" else "dst_motion")):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    runner.motion_breakdown(dict(row, **bad))

    def test_motion_rejects_unknown_game(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "other.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("lib/arm64-v8a/libDontStarve.so", b"other build")
            with self.assertRaisesRegex(ValueError, "unverified DST"):
                runner.validate_motion_game(apk)

    def test_lua_contact_identity_and_denominator(self):
        row = dict(diagnostic_sample(), lua_probe_seen=1, lua_contact_known=1,
                   lua_contact_pcalls=8, lua_contact_matches=8, lua_contact_callbacks=5)
        self.assertEqual(runner.collision_breakdown(row, True)["lua_contact_pct"], .1)
        with self.assertRaises(ValueError):
            runner.collision_breakdown(row, False)
        for change in (dict(lua_probe_seen=0), dict(lua_contact_callbacks=9),
                       dict(lua_contact_pcalls=7), dict(lua_contact_known=0)):
            with self.assertRaises(ValueError):
                runner.collision_breakdown(dict(row, **change), True)
        unknown = dict(row, lua_contact_callbacks=0, lua_contact_matches=0, lua_contact_known=0)
        self.assertNotIn("lua_contact_pct", runner.collision_breakdown(unknown, True))
        self.assertNotIn("lua_contact_pct", runner.collision_breakdown(dict(row, lua_contact_pcalls=9), True))

    def test_reject_inconsistent_collision_counters(self):
        row = diagnostic_sample()
        for field, value in (("diag_processed", 39), ("diag_duplicate", None),
                             ("diag_steps", 42),
                             ("diag_pairs", -1), ("diag_samples", 2), ("diag_schema", 2),
                             ("diag_capsules", 11999), ("diag_stock", 1),
                             ("diag_busy", 1), ("diag_callback_ns", 7000001),
                             ("diag_aabb_ns", 20001000)):
            bad = dict(row)
            if value is None:
                del bad[field]
            else:
                bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                runner.derive_bullet_metrics([bad], 9, 11, 1, "parallel", True)

    def test_diagnostic_and_normal_modules_cannot_mix(self):
        for rows, profile, enabled in (([sample()], "parallel", True),
                                       ([diagnostic_sample()], "parallel", False),
                                       ([sample(), diagnostic_sample()], None, False)):
            with self.subTest(profile=profile, enabled=enabled), self.assertRaises(ValueError):
                runner.derive_bullet_metrics(rows, 9, 11, 1, profile, enabled)
        normal = runner.derive_bullet_metrics([sample()], 9, 11, 1, "parallel")
        self.assertTrue(set(runner.DIAG_METRICS).isdisjoint(normal))

    def test_phase_denominators(self):
        line = "[bullet282-metrics] " + " ".join(f"{k}={v}" for k, v in sample().items())
        rows = runner.parse_bullet_metric_lines(line)
        metrics = runner.derive_bullet_metrics(rows, 9, 11, 1.001, "parallel")
        self.assertEqual(metrics["step_us_mean"], 10000)
        self.assertEqual(metrics["step_us_per_substep"], 5000)
        self.assertEqual(metrics["collision_us_mean"], 3000)
        self.assertEqual(metrics["islands_us_mean"], 125)
        self.assertEqual(metrics["predict_ns_per_body"], 40)
        self.assertEqual(metrics["manifolds_mean"], 3000)
        self.assertEqual(metrics["physics_us_pct"], 20)
        self.assertEqual(metrics["predict_tasks"], 800)

    def test_missing_duplicate_or_inconsistent_receipts(self):
        for rows in ([], [sample(), sample()], [dict(sample(), invalid=1)],
                     [dict(sample(), window_ns=500000000)],
                     [dict(sample(), collision_calls=39)],
                     [dict(sample(), predict_submissions=0)],
                     [dict(sample(), profile="stock")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                runner.derive_bullet_metrics(rows, 9, 11, 1, "parallel")

    def test_legacy_window_cannot_fabricate_samples(self):
        rows = [dict(time=20, calls=15), dict(time=21, calls=30)]
        self.assertEqual(runner.derive_bullet_metrics(rows, 10, 11, 1), {})
        self.assertEqual(runner.derive_bullet_metrics(rows, 19, 20, 1), {})

    def test_pair_gate(self):
        self.assertIsNone(runner.validate_pair([workload(), workload()]))
        for change in (dict(success=False), dict(snapshot_sha256="different"),
                       dict(origin=[-1, 0]), dict(manifolds_mean=2242),
                       dict(check_end_alive=1160), dict(active_mean=750),
                       dict(check_start=dict(phase="day", fighting=570))):
            with self.subTest(change=change):
                self.assertTrue(runner.validate_pair([workload(), dict(workload(), **change)]))

    @unittest.skipUnless(shutil.which("clang++"), "needs clang++")
    def test_fixture_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            builder.write_minimal_headers(directory, parallel=True)
            exe = directory / "check"
            subprocess.run(["clang++", "-std=c++17", "-O2", "-pthread", "-I", tmp,
                            "-x", "c++", "-", "-o", str(exe)], check=True, text=True, input=r"""
#include <atomic>
#include <vector>
extern "C" int pthread_create(void**, void*, void* (*)(void*), void*);
extern "C" int pthread_join(void*, void**);
static std::atomic<int> value(0);
static void* increment(void*) {
    for (int i = 0; i < 100000; ++i) ++value;
    return nullptr;
}
int main() {
    std::vector<unsigned char> seen(1024);
    for (auto v : seen) if (v) return 1;
    seen.assign(1024, 1);
    seen.resize(1);
    seen.resize(1024);
    if (seen[0] != 1 || seen[1] || seen[1023]) return 2;
    if (value++ != 0 || value.load() != 1) return 3;
    void* threads[4];
    for (auto& t : threads) if (pthread_create(&t, nullptr, increment, nullptr)) return 4;
    for (auto t : threads) if (pthread_join(t, nullptr)) return 5;
    return value.load() != 400001;
}
""")
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
