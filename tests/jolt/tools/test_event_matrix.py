import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from event_matrix import read, sha
from multi_bench import parse_blocks, window


class MultiEvidence(unittest.TestCase):
    row = dict(step_calls=5, substeps=8, world_manifolds=0)
    text = """JCTX 2 JEVENTS 0 25 0 0
JCTX 3 JWORLD_WINDOW 10 14 14 900
JCTX 1 JPEAK 888
JCTX 3 JPEAK 70
JCTX 3 JEVENTS 0 8 14 1000
JCTX 3 JLIVE_DONE 22
JCTX 3 JWINDOW_END 15 22
"""

    def test_window_only(self):
        self.assertEqual(window(self.text, self.row),
                         dict(context="3", notifications=100, peak_since_creation=70))

    def test_force_window(self):
        text = self.text.replace("JCTX 3 JPEAK", "JCTX 1 JFORCE 99\nJCTX 3 JFORCE 0\nJCTX 3 JPEAK")
        self.assertEqual(window(text, self.row)["force_commands"], 0)
        with self.assertRaises(ValueError):
            window(text.replace("JFORCE 0", "JFORCE -1"), self.row)

    def test_sparse_zero_requires_physical_work(self):
        text = self.text.replace("1000", "900").replace("3 JPEAK 70", "3 JPEAK 0\nJCTX 3 JSPARSE 140")
        self.assertEqual(window(text, self.row, sparse=True)["filtered_percent"], 100)
        with self.assertRaises(ValueError):
            window(text, self.row)
        with self.assertRaises(ValueError):
            window(text.replace("140", "0"), self.row, sparse=True)
        control = "DS_CONTACT_REGISTERED 64\n" + text + "DS_CONTACT_CALLS 40\n"
        with self.assertRaises(ValueError):
            window(control, self.row, sparse=True, control=True)
        control = control.replace("14 14 900", "14 14 860").replace("3 JPEAK 0", "3 JPEAK 10")
        self.assertEqual(window(control, self.row, sparse=True, control=True)["lua_calls"], 40)

    def test_invalid_window(self):
        for old, new in (("15 22", "14 22"), ("14 14", "13 14"), ("1000", "900"),
                         ("3 JWINDOW_END", "1 JWINDOW_END"), ("DONE 22", "DONE 21"),
                         ("1 JPEAK", "1 JTAKE_ERROR"), ("1 JPEAK", "1 JFLEET")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                window(self.text.replace(old, new), self.row)

    def test_fixed_budget_modes(self):
        for mode in "ABCDEF":
            emitted = 100 if mode in "ABE" else 0
            sent = 100 if mode == "A" else 0
            worker = 0 if mode == "F" else 25
            profile = f"JCTX 3 JABL {mode} 8 {emitted} " + f"{worker} " * 4 + "80 2 3 6 4 5 1\n"
            text = self.text.replace("0 8 14 1000", f"4 0 22 {900 + sent}").replace(
                "JCTX 3 JWINDOW_END", profile + "JCTX 3 JWINDOW_END")
            self.assertEqual(window(text, self.row, ablation=mode)["us_per_step"]["update"], 10)
            for bad in (text.replace("4 0 22", "4 1 21"), text.replace("JABL", "MISSING"),
                        text.replace("80 2 3 6 4", "80 2 3 6 7")):
                with self.assertRaises(ValueError):
                    window(bad, self.row, ablation=mode)

    def test_block_accounting(self):
        payloads = ["25 500500 30 A 38 30 30 0 0 0 80 2 3 6 4 5 1",
                    "24 501000 0 D 37 0 29 0 0 0 80 2 3 6 0 5 1"]
        row = dict(step_calls=49, substeps=75, step_us_total=1001)
        self.assertEqual(parse_blocks(payloads, "AD", 1, row, 30)[1]["sent"], 0)
        for old, new in (("501000", "502000"), ("24 ", "25 "), ("D 37", "E 37"),
                         ("29 0", "28 1"), ("D 37", "D 36"), ("0 D", "1 D")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                parse_blocks([payloads[0], payloads[1].replace(old, new)], "AD", 1, row, 30)
        with self.assertRaises(ValueError):
            parse_blocks(payloads, "DA", 1, row, 30)


class EventEvidence(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        module = self.root / "test.so"
        module.write_bytes(b"fixture")
        row = dict(success=True, module_preloaded=True, scene="1504", warmup_ticks=180,
                   progress_ticks=90, check_initial_alive=1504, check_end_alive=1504,
                   substeps=180, predict_calls=180, bullet_module=str(module), module_sha256=sha(module),
                   snapshot_sha256="test", step_calls=100, step_us_per_substep=1000,
                   server_tps=30, cpu_ms_per_tick=1, process_exit_code=-9, world_manifolds=0)
        (self.root / "android_stress_results.json").write_text(json.dumps({"runs": [row]}))
        (self.root / "logs").mkdir()
        self.log = self.root / "logs/stock-round0.log"
        self.text = "DS_CONTACT_REGISTERED 64\nJEVENTS 4 0 180 4000\nJLIVE_DONE 180\nDS_CONTACT_CALLS 30\n"
        self.log.write_text(self.text)

    def test_control(self):
        result = read(self.root, "1504", "4", True)
        self.assertEqual((result["sent"], result["CALLS"]), (4000, 30))

    def test_bad_evidence(self):
        for old, new in (("CALLS 30", "CALLS 0"), ("4 0 180", "4 1 179"), ("4 0 180", "4 0 179"),
                         ("DONE 180", "DONE 179"), ("JEVENTS", "JTAKE_ERROR input\nJEVENTS")):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                self.log.write_text(self.text.replace(old, new))
                read(self.root, "1504", "4", True)

    def test_wrong_module(self):
        (self.root / "test.so").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            read(self.root, "1504", "4", True)


if __name__ == "__main__":
    unittest.main()
