"""Offline checks for the Android stress fixture. No APK or game launch."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import build_bullet282_full as builder
import stress_ab as runner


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


class MeasurementTest(unittest.TestCase):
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
