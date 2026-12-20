"""Serial hosted comparison. Run from the repository root with fresh output paths."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from stress_world import check

MODES = {"stock": None, "1": 1, "4": 4, "auto": 0}
SCENES = {"1504": ("world", "0,0", 180, 300), "1060": ("auto1060/world.snapshot", "-16,-16", 60, 150)}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(folder, scene, mode, control=False):
    row, = json.loads((folder / "android_stress_results.json").read_text())["runs"]
    _, _, warmup, ticks = SCENES[scene]
    check(row["success"] and row["module_preloaded"] and row["scene"] == scene and
          row["warmup_ticks"] == warmup and row["progress_ticks"] == (90 if control else ticks) and
          row["check_initial_alive"] == row["check_end_alive"] == int(scene) and
          row["substeps"] == row["predict_calls"] > 0 and sha(Path(row["bullet_module"])) == row["module_sha256"],
          str(folder))
    log = folder / "logs/stock-round0.log"
    text = log.read_text(errors="replace")
    result = {k: row[k] for k in ("module_sha256", "snapshot_sha256", "step_calls", "substeps",
                                  "step_us_per_substep", "server_tps", "cpu_ms_per_tick",
                                  "progress_ticks", "check_end_alive", "process_exit_code")}
    result["log_sha256"] = sha(log)
    check(not re.search(r"^(?:JTAKE|JLIVE_ERROR|JTRACE_ERROR)", text, re.M), "overlay error")
    events = re.findall(r"^JEVENTS (\d+) (\d+) (\d+) (\d+)$", text, re.M)
    if mode == "stock":
        check(not events and row["world_manifolds"] > 0, "not stock")
    else:
        event, = events
        budget, single, multi, sent = map(int, event)
        check(budget == MODES[mode] and single + multi == row["substeps"] and sent > 0 and
              (budget != 1 or not multi) and (budget != 4 or not single) and row["world_manifolds"] == 0 and
              re.findall(r"^JLIVE_DONE (\d+)$", text, re.M) == [str(row["substeps"])], "events")
        result.update(single=single, multi=multi, sent=sent)
    if control:
        for key in ("REGISTERED", "CALLS"):
            value, = re.findall(r"DS_CONTACT_" + key + r"\s+(\d+)", text)
            result[key] = int(value)
        check(0 < result["REGISTERED"] <= 64 and result["CALLS"] > 0, "Lua control")
    else:
        check("DS_CONTACT_REGISTERED" not in text, "instrumented timed run")
    return result


def launcher(control):
    if not control:
        return ["tests/android/stress_ab.py"]
    return ["-c", """import stress_ab as s,sys
m=s.stress_scenes
m.MEASURE_START=s.contact_control("1504")+m.MEASURE_START
m.MEASURE_STOP='print("DS_CONTACT_CALLS",rawget(_G,"DS_CONTACT_CONTROL").calls)\\n'+m.MEASURE_STOP
sys.exit(s.main())"""]


def run(root, scene, mode, index, control=False):
    snapshot, spawn, warmup, ticks = SCENES[scene]
    module = root / mode / "libbullet282_stock.so"
    folder = root / f"{scene}-{mode}-{index}"
    args = [sys.executable, "-B", *launcher(control)]
    print(folder, flush=True)
    subprocess.run([*args, "--arms", "stock", "--stock-module", str(module), "--scene", scene,
                    "--snapshot", "builds/fixture-v2/" + snapshot, "--fixed-spawn=" + spawn,
                    "--warmup-ticks", str(warmup), "--ticks", str(90 if control else ticks),
                    "--menu-timeout", "60", "--output", str(folder)],
                   env=dict(os.environ, ORCA_BACKGROUND_LAUNCH="1", PYTHONPATH="tests/android"), check=True)
    return read(folder, scene, mode, control)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    if sys.argv[2:] == ["--control"]:
        print(run(root, "1504", "4", "control", True))
    else:
        for scene in SCENES:
            for index, modes in enumerate((list(MODES), list(reversed(MODES)))):
                for mode in modes:
                    run(root, scene, mode, index)
