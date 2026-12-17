#!/usr/bin/env python3
"""Android 2.3.1 A/B stress fixture using tests/performance stress scenes.

Reuses the deterministic scene scripts and measurement protocol from
tests/performance/stress_scenes.py, but drives the Android client entry
(fixture.lua + fixture_console preload) instead of the desktop dedicated
server. No repository Mod binary or LuaJIT runtime is installed: the game
replays one serialized hosted world in a fresh Android root per process,
enters gameplay, spawns the fixed stress scene, and measures it in process.

The treatment arm preloads our Bullet 2.82 module alongside the console
fixture preload; the baseline arm does not. By default the module is built
from bullet282_module.cc (parallel predictUnconstraintMotion); pass
--bullet-module (or DST_ANDROID_BULLET_MODULE) to preload an external Android
arm64 full replacement with the synchronized measurement protocol.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
PERF = TESTS / "performance"
for _path in (HERE, TESTS, PERF):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import ab  # noqa: E402
import results  # noqa: E402
import enter_game  # noqa: E402
import stress_scenes  # noqa: E402

ARMS = ("baseline", "stock", "stock_repeat", "bullet282")
DEFAULT_ARMS = "baseline,bullet282"
DEFAULT_OUTPUT = Path("builds/android-stress-ab")
BULLET_MODULE_ENV = "DST_ANDROID_BULLET_MODULE"
STOCK_MODULE_ENV = "DST_ANDROID_STOCK_MODULE"
BULLET_MODULE_SRC = HERE / "bullet282_module.cc"
STOCK_BUILDER = HERE / "build_bullet282_full.py"
EM_AARCH64 = 183

STATS = ("dt", "wall", "tick")
PHASES = ("predict", "collision", "islands", "solve", "integrate")
BULLET_METRIC_MARKER = "[bullet282-metrics]"
BULLET_METRICS = (
    "native_wall_s", "substeps", "substeps_per_step", "step_us_per_substep",
    "manifolds_mean", "active_mean", "max_bodies", "predict_ns_per_body",
    *(f"{phase}_{field}" for phase in PHASES for field in ("submissions", "tasks")),
    "predict_calls", "predict_calls_per_s", "predict_bodies_mean",
    "predict_us_mean", "predict_us_max", "predict_us_pct",
    "step_calls", "step_us_mean", "step_us_max", "step_us_total",
    "physics_us_pct", "collision_us_mean", "collision_pct",
    "islands_us_mean", "islands_pct", "solve_us_mean", "solve_pct",
    "integrate_us_mean", "integrate_pct", "predict_pct_of_step",
    "world_dynamic_bodies", "world_active_bodies", "world_sleeping_bodies",
    "world_wants_deactivation", "world_disabled_bodies", "world_ccd_bodies",
    "world_manifolds", "world_constraints", "world_predictive_manifolds",
    "solver_iterations", "solver_mode", "min_solver_batch",
    "use_continuous", "speculative",
)
METRICS = (
    "frames", "ticks", "tick_delta", "progress_ticks", "dt_sum_ms", "wall_s", "cpu_s",
    "server_tps", "updates_per_s", "ticks_per_s",
    "cpu_ms_per_tick", "cpu_ms_per_update",
    *(f"{prefix}_{suffix}" for prefix in STATS for suffix in (
        "n", "mean_ms", "p95_ms", "p99_ms", "max_ms", "over_30ms", "over_100ms")),
    *BULLET_METRICS,
)
COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene", "expected_entities",
    "world_seed", "bullet_module", "module_sha256", "module_preloaded",
    "check_initial_alive", "check_initial_missing",
    "check_start_alive", "check_end_alive", "check_end_missing", "snapshot_sha256",
    "session", "origin", "process_exit_code",
    *METRICS, "log", "error",
)


def build_bullet_module(out_dir: Path) -> Path:
    obj = out_dir / "bullet282_module.o"
    so = out_dir / "libbullet282.so"
    clangxx = shutil.which("clang++") or "/usr/bin/clang++"
    subprocess.run(
        [clangxx, "--target=aarch64-linux-android21", "-std=c++17", "-fPIC", "-O2",
         "-fno-exceptions", "-fno-rtti", "-w", "-c", str(BULLET_MODULE_SRC),
         "-o", str(obj)],
        check=True,
    )
    subprocess.run([enter_game.find_lld(), "-shared", "-o", str(so), str(obj)],
                   check=True)
    return so


def build_stock_module(out_dir: Path) -> Path:
    subprocess.run(
        [sys.executable, str(STOCK_BUILDER), "--output", str(out_dir)],
        check=True,
    )
    return out_dir / "libbullet282_stock.so"


def validate_arm64_elf(path: Path) -> str:
    data = path.read_bytes()[:20]
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"bullet module is not an ELF file: {path}")
    if data[4] != 2 or data[5] != 1:
        raise RuntimeError(f"bullet module is not 64-bit little-endian ELF: {path}")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != EM_AARCH64:
        raise RuntimeError(
            f"bullet module is not AArch64 (e_machine={machine}): {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_bullet_metric_lines(text: str) -> list[dict]:
    lines = []
    for line in text.splitlines():
        if BULLET_METRIC_MARKER not in line:
            continue
        tail = line.split(BULLET_METRIC_MARKER, 1)[1].strip()
        row = {}
        for token in tail.split():
            key, sep, value = token.partition("=")
            if key == "profile":
                row[key] = value
            elif sep and value.lstrip("-").isdigit():
                row[key] = int(value)
        if "t_sec" in row and "t_nsec" in row:
            row["time"] = row["t_sec"] + row["t_nsec"] / 1e9
            lines.append(row)
    lines.sort(key=lambda row: row["time"])
    return lines


def derive_bullet_metrics(lines: list[dict], started_at: float,
                          stopped_at: float, wall_s: float, profile=None) -> dict:
    if profile:
        if len(lines) != 1 or lines[0].get("profile") != profile:
            raise ValueError(f"expected exactly one {profile} measurement")
        end = lines[0]
        required = ("step_us_total", "predict_us_total", "collision_us_total",
                    "island_us_total", "solve_us_total", "integrate_us_total",
                    "predict_us_max", "step_us_max", "manifolds_total", "active_total")
        if any(key not in end or end[key] < 0 for key in required):
            raise ValueError("incomplete native timing data")
        duration = end["window_ns"] / 1e9
        if end["invalid"] or duration <= 0 or abs(wall_s - duration) > 0.05:
            raise ValueError("invalid native world or mismatched Lua/native window")
        if not end["step_calls"] or not end["calls"] or not end["bodies_total"]:
            raise ValueError("no complete physics samples")
        for phase in PHASES:
            if end[f"{phase}_calls"] != end["calls"]:
                raise ValueError(f"inconsistent substep coverage: {phase}")
            submissions = end[f"{phase}_submissions"]
            if profile == "stock" and submissions:
                raise ValueError("stock unexpectedly submitted parallel work")
            tasks = end[f"{phase}_tasks"]
            if submissions < 0 or tasks < 2 * submissions or (tasks and not submissions):
                raise ValueError("incomplete parallel task counters")
        if profile == "parallel" and end["max_bodies"] >= 512 and not end["predict_submissions"]:
            raise ValueError("parallel prediction did not run")
        wall_s = duration
        base = {}
    else:
        # Older prediction-only module: only use complete in-window intervals.
        inside = [row for row in lines if started_at <= row["time"] <= stopped_at]
        if len(inside) < 2:
            return {}
        base, end = inside[0], inside[-1]
        wall_s = end["time"] - base["time"]
    calls_delta = end.get("calls", 0) - base.get("calls", 0)
    bodies_delta = end.get("bodies_total", 0) - base.get("bodies_total", 0)
    us_delta = end.get("predict_us_total", 0) - base.get("predict_us_total", 0)
    step_calls_delta = end.get("step_calls", 0) - base.get("step_calls", 0)
    step_us_delta = end.get("step_us_total", 0) - base.get("step_us_total", 0)
    phase_totals = {
        name: end.get(f"{key}_us_total", 0) - base.get(f"{key}_us_total", 0)
        for name, key in (
            ("collision", "collision"), ("islands", "island"),
            ("solve", "solve"), ("integrate", "integrate"),
        )
    }
    result = {
        "predict_calls": calls_delta,
        "native_wall_s": wall_s,
        "predict_us_max": end.get("predict_us_max") if profile else None,
        "step_calls": step_calls_delta,
        "step_us_max": end.get("step_us_max") if profile else None,
        "step_us_total": step_us_delta,
        "world_dynamic_bodies": end.get("dynamic"),
        "world_active_bodies": end.get("active"),
        "world_sleeping_bodies": end.get("sleeping"),
        "world_wants_deactivation": end.get("wants_deact"),
        "world_disabled_bodies": end.get("disabled"),
        "world_ccd_bodies": end.get("ccd"),
        "world_manifolds": end.get("manifolds"),
        "world_constraints": end.get("constraints"),
        "world_predictive_manifolds": end.get("predictive"),
        "solver_iterations": end.get("iterations"),
        "solver_mode": end.get("solver_mode"),
        "min_solver_batch": end.get("min_batch"),
        "use_continuous": end.get("use_ccd"),
        "speculative": end.get("speculative"),
    }
    if profile:
        result.update(substeps=calls_delta, substeps_per_step=calls_delta / step_calls_delta,
                      step_us_per_substep=step_us_delta / calls_delta,
                      manifolds_mean=end["manifolds_total"] / calls_delta,
                      active_mean=end["active_total"] / calls_delta,
                      max_bodies=end["max_bodies"], predict_ns_per_body=us_delta * 1000 / bodies_delta)
        for phase in PHASES:
            for field in ("submissions", "tasks", "calls"):
                key = f"{phase}_{field}"
                result[key] = end[key]
    if calls_delta > 0:
        result["predict_us_mean"] = us_delta / calls_delta
        result["predict_bodies_mean"] = bodies_delta / calls_delta
        if wall_s and wall_s > 0:
            result["predict_calls_per_s"] = calls_delta / wall_s
            result["predict_us_pct"] = (us_delta / 1e6) / wall_s * 100.0
    if step_calls_delta > 0:
        result["step_us_mean"] = step_us_delta / step_calls_delta
        if wall_s and wall_s > 0:
            result["physics_us_pct"] = (step_us_delta / 1e6) / wall_s * 100.0
        for name, total in phase_totals.items():
            key = "island" if name == "islands" and not profile else name
            phase_calls = end.get(f"{key}_calls", 0) - base.get(f"{key}_calls", 0)
            if phase_calls > 0:
                result[f"{name}_us_mean"] = total / phase_calls
            if step_us_delta > 0:
                result[f"{name}_pct"] = total / step_us_delta * 100.0
        if step_us_delta > 0:
            result["predict_pct_of_step"] = us_delta / step_us_delta * 100.0
    return result


def parse_check(text: str, scene: str, marker: str) -> dict:
    for line in reversed(text.splitlines()):
        if marker not in line or "RemoteCommandInput" in line:
            continue
        tail = line.split(marker, 1)[1].strip()
        if not tail:
            continue
        # Reuse the shared parser by feeding it the expected marker spelling.
        return stress_scenes.parse_check_line(marker + "\t" + tail, scene, marker)
    return {}


def stage_world(args, root, capture):
    mode = "capture" if capture else "replay"
    if not capture:
        snapshot = args.snapshot.read_bytes()
        if hashlib.sha256(snapshot).hexdigest() != args.snapshot_sha256:
            raise RuntimeError("world snapshot changed during experiment")
        (root / enter_game.FIXTURE_MOUNT_SUBPATH).mkdir(parents=True, exist_ok=True)
        save_path(root).write_bytes(snapshot)
    enter_game.stage_lua(root, "dst_bullet_snapshot.lua", (HERE / "world_snapshot.lua").read_text())
    enter_game.stage_lua(root, enter_game.FIXTURE_LUA_NAME,
                         f'rawset(_G,"DST_SNAPSHOT_MODE","{mode}")\n' +
                         Path(enter_game.FIXTURE_LUA_SRC).read_text())


def save_path(root):
    return (root / enter_game.FIXTURE_MOUNT_SUBPATH).parent / "client_save" / "dst_bullet_world"


def scene_spawn(scene, fixed_spawn):
    old = "local wx,wy,wz = TheWorld.components.playerspawner:GetAnySpawnPoint()"
    if scene["spawn"].count(old) != 1:
        raise ValueError("missing stress scene origin")
    coords = ",".join(map(str, fixed_spawn)) if fixed_spawn else ""
    origin = (HERE / "scene_origin.lua").read_text()
    return scene["spawn"].replace(old, f"""
local wx,wy,wz = (function(...)
{origin}
end)({coords})
assert(TheWorld.ismastersim and ThePlayer and ThePlayer.HUD)
print("DS_WORLD_ACTIVE", TheWorld.meta.session_identifier, TheWorld.meta.seed, wx, wz)
""")


def validate_pair(rows):
    if not all(r.get("success") for r in rows):
        return "incomplete pair"
    for key in ("snapshot_sha256", "session", "origin", "scene", "world_seed"):
        if any(r[key] != rows[0][key] for r in rows):
            return f"mismatched {key}"
    for key, tolerance in (("check_start_alive", .01), ("check_end_alive", .01),
                           ("predict_bodies_mean", .03), ("manifolds_mean", .10),
                           ("active_mean", .05)):
        values = [r[key] for r in rows if key in r]
        if values and max(values) - min(values) > max(1, min(values) * tolerance):
            return f"workload mismatch: {key}={values}"
    for key in ("check_start", "check_end"):
        states = [r[key] for r in rows]
        if len({s["phase"] for s in states}) > 1:
            return f"world phase mismatch: {key}"
        if "fighting" in states[0]:
            counts = [s["fighting"] for s in states]
            if max(counts) - min(counts) > max(5, min(counts) * .1):
                return f"combat mismatch: {key}={counts}"
    return None


def run_arm(args, label: str, round_idx: int) -> dict:
    capture = label == "capture"
    stock = label in ("stock", "stock_repeat")
    profile = "stock" if stock else ("parallel" if label == "bullet282" and args.full else None)
    scene = stress_scenes.scene_scripts(args.scene)
    result = {
        "label": label,
        "arm": label,
        "round": round_idx,
        "warmup": False,
        "success": False,
        "scene": args.scene,
        "expected_entities": scene["expected"],
        "bullet_module": None,
        "module_sha256": None,
        "module_preloaded": False,
        "world_seed": args.seed,
        "fixed_spawn": list(args.fixed_spawn) if args.fixed_spawn else None,
    }
    work = tempfile.mkdtemp(prefix=f"dst-android-stress-{label}-")
    root = Path(work) / "android"
    log_path = args.output / "logs" / f"{label}-round{round_idx}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    result["log"] = str(log_path)
    logf = None
    proc = None
    caffeinate = None
    try:
        # APFS clone: never stage Lua or allow SaveGame to write into the user's root.
        subprocess.run(["cp", "-cR", args.android_root, str(root)], check=True)
        stage_world(args, root, capture)
        module = None
        if label == "bullet282":
            if not args.bullet_module:
                raise RuntimeError(
                    f"bullet282 arm requires --bullet-module or {BULLET_MODULE_ENV}")
            module = Path(os.path.abspath(os.path.expanduser(args.bullet_module)))
            if not module.is_file():
                raise RuntimeError(f"bullet module not found: {module}")
        elif stock:
            if not args.stock_module:
                raise RuntimeError(
                    f"stock arm requires --stock-module or {STOCK_MODULE_ENV}")
            module = Path(os.path.abspath(os.path.expanduser(args.stock_module)))
            if not module.is_file():
                raise RuntimeError(f"stock module not found: {module}")
        if module is not None:
            result["bullet_module"] = str(module)
            result["module_sha256"] = validate_arm64_elf(module)
            if result["module_sha256"] != args.module_hashes[label]:
                raise RuntimeError("module changed during experiment")

        preload = enter_game.build_preload(work, world_seed=args.seed)
        preloads = [preload]
        if module is not None:
            preloads.append(str(module))

        suffix = f"{label}_{round_idx}"
        begin = "DST_BULLET_MEASURE(true)\n" if profile else ""
        end = "DST_BULLET_MEASURE(false)\n" if profile else ""
        end += 'print("DS_WINDOW_TICKS",TheSim:GetTick()-rawget(_G,"DS_PERF_MEASURE").k0)\n'
        start = scene["check"].replace("DS_PERF_CHECK", "DS_PERF_CHECK_START", 1)
        start += "\n" + begin + stress_scenes.MEASURE_START
        if args.ticks:
            start += (f'\nTheWorld:DoTaskInTime({args.ticks} * FRAMES, function() '
                      f'dofile("dst_android_stress_measure_stop_{suffix}.lua") end)')
        scripts = {
            "spawn": scene_spawn(scene, args.fixed_spawn),
            "measure_start": start,
            "measure_stop": end + stress_scenes.MEASURE_STOP,
            "check_init": scene["check"].replace(
                "DS_PERF_CHECK", "DS_PERF_CHECK_INIT", 1),
            "check_end": scene["check"].replace(
                "DS_PERF_CHECK", "DS_PERF_CHECK_END", 1),
        }
        names = {}
        for key, content in scripts.items():
            name = f"dst_android_stress_{key}_{suffix}.lua"
            names[key] = name
            enter_game.stage_lua(root, name, content)

        env = dict(os.environ)
        for key in ("MACAPK_PRELOAD_SO", "MACAPK_PRELOAD_AFTER"):
            env.pop(key, None)
        env["MACAPK_PRELOAD_SO"] = ":".join(preloads)
        env["MACAPK_PRELOAD_AFTER"] = "libDontStarve.so"
        env["MACAPK_MOUSE_POINTER"] = "0"
        env["MACAPK_PAUSE_WHEN_HIDDEN"] = "0"

        if not args.no_wake:
            caffeinate = subprocess.Popen(
                ["caffeinate", "-u", "-t",
                 str(int(args.menu_timeout + args.game_timeout + args.window +
                         args.warmup + 60))],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(2)

        logf = open(log_path, "xb")
        proc = subprocess.Popen(
            [args.runtime, "--apk", args.apk, "--android-root", str(root)],
            stdin=subprocess.PIPE, stdout=logf, stderr=subprocess.STDOUT,
            env=env,
        )

        if module is not None:
            mapped = re.escape(str(module))
            if not enter_game.wait_for(
                    log_path, r"\[arm64-native\] preload: mapped " + mapped, 20):
                raise RuntimeError(
                    f"bullet module was not preloaded: {module}; log tail:\n" +
                    "\n".join(enter_game.read_log(log_path).splitlines()[-12:]))
            result["module_preloaded"] = True

        if not enter_game.wait_for(
                log_path, r"\[android-fixture\] world seed hooked", 5):
            raise RuntimeError("world seed hook did not install")
        result["screen"] = enter_game.drive_to_gameplay(
            proc, log_path, args.menu_timeout, args.game_timeout)
        text = enter_game.read_log(log_path)
        if result["screen"] != "HUD" or not re.search(
                rf"Engine Seed: .* = {args.seed}\b", text):
            raise RuntimeError("host did not enter HUD with expected seed")
        if capture:
            receipt = re.search(r"DS_WORLD_CAPTURED\s+(\w+)\s+(\d+)", text)
            if not receipt or not save_path(root).is_file():
                raise RuntimeError("world was not captured")
            data = save_path(root).read_bytes()
            if len(data) != int(receipt[2]) + 11:
                raise RuntimeError("incomplete world snapshot")
            with args.snapshot.open("xb") as out:
                out.write(data)
            result.update(success=True, session=receipt[1])
            return result
        if not re.search(rf"DS_WORLD_REPLAYED\s+{args.session}\s+", text):
            raise RuntimeError("snapshot was not consumed before PopulateWorld")
        if profile:
            for marker in (f"installed profile={profile} ", "world vtable predict slot is module code",
                           "stepSimulation hit", "predictUnconstraintMotion hit"):
                if "[bullet-full-replace] " + marker not in text:
                    raise RuntimeError(f"missing module receipt {marker}")
        elif module and "[bullet282-module] predict hook active" not in text:
            raise RuntimeError("lightweight prediction module inactive")
        result.update(snapshot_sha256=args.snapshot_sha256, session=args.session)

        enter_game.send_console_line(proc, f'dofile("{names["spawn"]}")')
        if not enter_game.wait_for(
                log_path, r"DS_PERF_SPAWNED[^\n]*", args.spawn_timeout):
            raise RuntimeError(
                "stress scene spawn did not finish; log tail:\n" +
                "\n".join(enter_game.read_log(log_path).splitlines()[-16:]))
        text = enter_game.read_log(log_path)
        active = re.search(r"DS_WORLD_ACTIVE\s+(\w+)\s+(\d+)\s+(\S+)\s+(\S+)", text)
        if not active or active[1] != args.session or int(active[2]) != args.seed:
            raise RuntimeError("active world does not match snapshot")
        result["origin"] = [float(active[3]), float(active[4])]
        if not re.search(rf"DS_PERF_SPAWNED\s+{scene['expected']}\b", text):
            raise RuntimeError("unexpected spawn count")
        check_initial = {}
        enter_game.send_console_line(proc, f'dofile("{names["check_init"]}")')
        if enter_game.wait_for(log_path, r"DS_PERF_CHECK_INIT[^\n]*", 30):
            check_initial = parse_check(
                enter_game.read_log(log_path), args.scene, "DS_PERF_CHECK_INIT")
        result["check_initial"] = check_initial
        result["check_initial_alive"] = check_initial.get("alive")
        result["check_initial_missing"] = check_initial.get("missing")
        if check_initial.get("alive") != scene["expected"]:
            raise RuntimeError("scene incomplete after spawn")

        time.sleep(args.warmup)
        enter_game.send_console_line(proc, f'dofile("{names["measure_start"]}")')
        if not enter_game.wait_for(log_path, r"DS_PERF_MEASURE_START\b", 30):
            raise RuntimeError(
                "measurement start did not run; log tail:\n" +
                "\n".join(enter_game.read_log(log_path).splitlines()[-16:]))
        measure_started_at = time.time()
        if not args.ticks:
            time.sleep(args.window)
            enter_game.send_console_line(proc, f'dofile("{names["measure_stop"]}")')
        if not enter_game.wait_for(log_path, r"DS_PERF_MEASURE_STOP\b", max(30, args.ticks / 5)):
            raise RuntimeError(
                "measurement stop did not run; log tail:\n" +
                "\n".join(enter_game.read_log(log_path).splitlines()[-16:]))
        measure_stopped_at = time.time()
        text = enter_game.read_log(log_path)
        result["check_start"] = parse_check(text, args.scene, "DS_PERF_CHECK_START")
        result["check_start_alive"] = result["check_start"].get("alive")
        metrics = stress_scenes.parse_measure_payload(text)
        if not metrics or not metrics.get("frames"):
            raise RuntimeError(
                "missing DS_PERF_MEASURE_STOP metrics; log tail:\n" +
                "\n".join(enter_game.read_log(log_path).splitlines()[-16:]))
        result.update(metrics)
        progress = re.search(r"DS_WINDOW_TICKS\s+(\d+)", text)
        if not progress:
            raise RuntimeError("missing simulation progress")
        result["progress_ticks"] = int(progress[1])
        if args.ticks and result["progress_ticks"] != args.ticks:
            raise RuntimeError(f"requested {args.ticks} ticks, ran {result['progress_ticks']}")
        if "[bullet-parallel] pool initialization failed" in text:
            raise RuntimeError("parallel pool unavailable")
        result.update(derive_bullet_metrics(
            parse_bullet_metric_lines(text),
            measure_started_at, measure_stopped_at,
            metrics.get("wall_s", 0.0), profile,
        ))

        check_end = {}
        enter_game.send_console_line(proc, f'dofile("{names["check_end"]}")')
        if enter_game.wait_for(log_path, r"DS_PERF_CHECK_END[^\n]*", 30):
            check_end = parse_check(
                enter_game.read_log(log_path), args.scene, "DS_PERF_CHECK_END")
        result["check_end"] = check_end
        result["check_end_alive"] = check_end.get("alive")
        result["check_end_missing"] = check_end.get("missing")
        if not check_initial or not check_end:
            raise RuntimeError("stress scene check output missing from log")
        for check in (result["check_start"], check_end):
            if (check.get("alive", 0) < scene["expected"] * .99 or
                    check["alive"] + check.get("missing", -1) != scene["expected"]):
                raise RuntimeError("scene lost entities before or during measurement")
        if not metrics.get("tick_delta", 0) or not metrics.get("wall_s", 0):
            raise RuntimeError("simulation made no progress")
        result["success"] = True
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        if proc is not None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                result["process_exit_code"] = proc.wait(timeout=5)
            except Exception:
                pass
            try:
                proc.stdin.close()
            except Exception:
                pass
        if logf is not None:
            logf.close()
        if caffeinate is not None:
            try:
                caffeinate.kill()
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", default=os.path.expanduser(enter_game.DEFAULT_APK))
    parser.add_argument("--android-root",
                        default=os.path.expanduser(enter_game.DEFAULT_ROOT))
    parser.add_argument("--runtime",
                        default=os.path.expanduser(enter_game.DEFAULT_RUNTIME))
    parser.add_argument("--bullet-module",
                        default=os.environ.get(BULLET_MODULE_ENV),
                        help="Android arm64 ELF preloaded for the bullet282 arm; "
                             "built from bullet282_module.cc when omitted")
    parser.add_argument("--stock-module",
                        default=os.environ.get(STOCK_MODULE_ENV),
                        help="Android arm64 ELF for the stock full-replacement arm; "
                             "built from 3rd/bullet282 when omitted")
    parser.add_argument("--arms", default=DEFAULT_ARMS,
                        help="comma list from: baseline,stock,stock_repeat,bullet282")
    parser.add_argument("--scene", choices=tuple(stress_scenes.SCENES),
                        default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--seed", type=int, default=123456,
                        help="fixed worldgen seed for the Android stress world")
    parser.add_argument("--fixed-spawn", default=None,
                        metavar="X,Z",
                        help="require this dry origin (default: deterministic dry patch)")
    parser.add_argument("--snapshot", type=Path, help="trusted captured fixture world to replay")
    parser.add_argument("--ticks", type=int, default=0, help="stop after simulation ticks instead of seconds")
    parser.add_argument("--warmup", type=float, default=10.0,
                        help="seconds to settle before measurement")
    parser.add_argument("--window", type=float, default=15.0,
                        help="measurement window seconds")
    parser.add_argument("--menu-timeout", type=float, default=45.0)
    parser.add_argument("--game-timeout", type=float, default=180.0)
    parser.add_argument("--spawn-timeout", type=float, default=300.0)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--no-wake", action="store_true",
                        help="do not run caffeinate -u to wake the display")
    args = parser.parse_args()
    args.full = bool(args.bullet_module)
    if (args.rounds < 1 or args.ticks < 0 or args.window <= 0 or args.warmup < 0 or
            not all(map(math.isfinite, (args.window, args.warmup))) or not 0 < args.seed < 2**31):
        parser.error("invalid rounds, ticks, window, warmup or seed")

    arms = [item.strip() for item in args.arms.split(",") if item.strip()]
    if not arms:
        parser.error("at least one arm is required")
    unknown = [arm for arm in arms if arm not in ARMS]
    if unknown:
        parser.error(f"unknown arm(s): {', '.join(unknown)}")
    if len(set(arms)) != len(arms):
        parser.error("duplicate arm(s)")
    if "bullet282" in arms and not args.bullet_module and not BULLET_MODULE_SRC.is_file():
        parser.error("bullet282 arm requires --bullet-module or "
                     f"{BULLET_MODULE_ENV} (missing {BULLET_MODULE_SRC})")
    need_stock = bool({"stock", "stock_repeat"}.intersection(arms))
    if need_stock and not args.stock_module and not STOCK_BUILDER.is_file():
        parser.error("stock arm requires --stock-module or "
                     f"{STOCK_MODULE_ENV} (missing {STOCK_BUILDER})")

    for label, path in (("APK", args.apk), ("android-root", args.android_root),
                        ("runtime", args.runtime)):
        if not os.path.exists(path):
            parser.error(f"{label} not found: {path}")
    args.output = args.output.resolve()
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("use a fresh output directory to preserve previous measurements")
    args.output.mkdir(parents=True, exist_ok=True)

    module_sha256 = None
    if "bullet282" in arms and not args.bullet_module:
        try:
            args.bullet_module = str(build_bullet_module(args.output))
        except (OSError, subprocess.CalledProcessError) as exc:
            parser.error(f"failed to build {BULLET_MODULE_SRC.name}: {exc}")
    if need_stock and not args.stock_module:
        try:
            args.stock_module = str(build_stock_module(args.output / "bullet282-stock"))
        except (OSError, subprocess.CalledProcessError) as exc:
            parser.error(f"failed to build {STOCK_BUILDER.name}: {exc}")
    if args.bullet_module:
        module_path = Path(os.path.abspath(os.path.expanduser(args.bullet_module)))
        if not module_path.is_file():
            parser.error(f"bullet module not found: {module_path}")
        try:
            module_sha256 = validate_arm64_elf(module_path)
        except RuntimeError as exc:
            parser.error(str(exc))
        args.bullet_module = str(module_path)
    stock_sha256 = None
    if args.stock_module:
        stock_path = Path(os.path.abspath(os.path.expanduser(args.stock_module)))
        if not stock_path.is_file():
            parser.error(f"stock module not found: {stock_path}")
        try:
            stock_sha256 = validate_arm64_elf(stock_path)
        except RuntimeError as exc:
            parser.error(str(exc))
        args.stock_module = str(stock_path)

    if args.fixed_spawn is not None:
        try:
            sx, sz = args.fixed_spawn.split(",", 1)
            args.fixed_spawn = (float(sx), float(sz))
            if not all(map(math.isfinite, args.fixed_spawn)):
                raise ValueError()
        except ValueError:
            parser.error("--fixed-spawn expects X,Z (for example 0,0)")

    if not args.snapshot:
        args.snapshot = args.output / "world.snapshot"
        capture = run_arm(args, "capture", 0)
        if not capture["success"]:
            parser.error(f"snapshot capture failed: {capture['error']}; {capture['log']}")
    data = args.snapshot.read_bytes()
    session = re.search(rb'\bsession_identifier="([A-F0-9]{16})"', data)
    if not session or not data.startswith(b"KLEI     1 return {"):
        parser.error("expected a trusted uncompressed fixture snapshot")
    args.session = session[1].decode()
    args.snapshot_sha256 = hashlib.sha256(data).hexdigest()
    args.module_hashes = dict(stock=stock_sha256, stock_repeat=stock_sha256,
                              bullet282=module_sha256)
    arm_env = {arm: {} for arm in arms}
    metadata = {
        "tool": "android_stress_ab",
        "scene": args.scene,
        "seed": args.seed,
        "arms": arms,
        "rounds": args.rounds,
        "window": args.window,
        "warmup": args.warmup,
        "apk": args.apk,
        "android_root": args.android_root,
        "runtime": args.runtime,
        "bullet_module": args.bullet_module,
        "bullet_module_sha256": module_sha256,
        "stock_module": args.stock_module,
        "stock_module_sha256": stock_sha256,
        "entry": "tests/android fixture.lua + fixture_console preload",
        "world": "isolated Android roots, shared replayed world snapshot",
        "snapshot": str(args.snapshot.resolve()), "snapshot_sha256": args.snapshot_sha256,
        "session": args.session, "fixed_spawn": args.fixed_spawn, "ticks": args.ticks,
        "bullet_module_source": None if args.full else str(BULLET_MODULE_SRC),
    }
    records = ab.run_ab(
        arms, args.rounds,
        lambda label, round_idx, _env: run_arm(args, label, round_idx),
        arm_env=arm_env, output=args.output, metadata=metadata,
        metrics=METRICS, columns=COLUMNS,
        filename="android_stress_results.json",
        csv_filename="android_stress_results.csv",
    )

    for index in range(args.rounds):
        pair = [r for r in records if r["round"] == index]
        reason = validate_pair(pair)
        if reason:
            print(f"round {index} excluded: {reason}")
            for row in pair:
                row.setdefault("error", reason)
                row["success"] = False
    results.write_results(args.output, metadata, records, arms, metrics=METRICS, columns=COLUMNS,
                          filename="android_stress_results.json", csv_filename="android_stress_results.csv")
    print("\n=== SUMMARY ===")
    for label in arms:
        rows = [r for r in records if r.get("arm") == label and r.get("success")]
        if not rows:
            print(label, "no successful rounds")
            continue
        print(
            label,
            "server_tps=", [round(r.get("server_tps", 0.0), 2) for r in rows],
            "wall_mean/p99/max/>=30ms=", [
                (round(r.get("wall_mean_ms", 0.0), 2),
                 round(r.get("wall_p99_ms", 0.0), 2),
                 round(r.get("wall_max_ms", 0.0), 2),
                 int(r.get("wall_over_30ms", 0)))
                for r in rows
            ],
            "dt_mean/p99/max=", [
                (round(r.get("dt_mean_ms", 0.0), 2),
                 round(r.get("dt_p99_ms", 0.0), 2),
                 round(r.get("dt_max_ms", 0.0), 2))
                for r in rows
            ],
            "cpu_ms/tick=", [
                round(r.get("cpu_ms_per_tick", 0.0), 2) for r in rows],
            "alive=", [r.get("check_end_alive") for r in rows],
        )
        if label == "bullet282" and any(r.get("step_calls") for r in rows):
            print(
                label,
                "predict_us_mean/max=", [
                    (round(r.get("predict_us_mean", 0.0), 1),
                     round(r.get("predict_us_max", 0.0), 1))
                    for r in rows
                ],
                "predict%=", [round(r.get("predict_us_pct", 0.0), 2) for r in rows],
                "bodies(active/sleep/ccd)=", [
                    (r.get("world_dynamic_bodies"),
                     r.get("world_active_bodies"),
                     r.get("world_sleeping_bodies"),
                     r.get("world_ccd_bodies"))
                    for r in rows
                ],
                "manifolds/constraints/predictive=", [
                    (r.get("world_manifolds"),
                     r.get("world_constraints"),
                     r.get("world_predictive_manifolds"))
                    for r in rows
                ],
                "physics_us/step=", [
                    round(r.get("step_us_mean", 0.0), 1) for r in rows
                ],
                "phase us(collision/islands/solve/integrate/predict)=", [
                    tuple(round(r.get(f"{name}_us_mean", 0.0), 1)
                          for name in ("collision", "islands", "solve",
                                       "integrate", "predict"))
                    for r in rows
                ],
                "phase%(collision/islands/solve/integrate/predict)=", [
                    tuple(round(r.get("predict_pct_of_step" if name == "predict" else f"{name}_pct", 0.0), 1)
                          for name in ("collision", "islands", "solve",
                                       "integrate", "predict"))
                    for r in rows
                ],
            )
    return 1 if any(not r.get("success") for r in records) else 0


if __name__ == "__main__":
    sys.exit(main())
