#!/usr/bin/env python3
"""End-to-end CPU/tick and update-rate A/B for the ported ccall/direct bridge."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starvejit import runtime  # noqa: E402
from starvejit.scenes import MSTART, MSTOP, SCENES, scene_scripts  # noqa: E402

FEATURE_METRICS = (
    "updates_per_s", "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update",
    "avg_frame_ms", "max_frame_ms", "over_100ms",
)
FEATURE_COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene", "ccall", "direct",
    "expected_entities", "ticks", "sim_s", "frames", "wall_s", "updates_per_s",
    "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update", "avg_frame_ms",
    "max_frame_ms", "over_100ms", "direct_bridge_registered", "server_exit_code",
    "error",
)


def parse_stop_line(text: str) -> list[float]:
    for line in reversed(text.splitlines()):
        if "SJ_M_STOP" not in line:
            continue
        tail = line.split("SJ_M_STOP", 1)[1].strip()
        try:
            values = [float(x) for x in tail.split()]
        except ValueError:
            continue
        if len(values) >= 12:
            return values
    return []


def run_arm(args, game: Path, base_world: Path, plugin_root: Path, work_root: Path,
            vm: Path | None, arm: str, round_idx: int) -> dict:
    scene = scene_scripts(args.scene)
    result = {
        "arm": arm,
        "label": arm,
        "round": round_idx,
        "warmup": False,
        "success": False,
        "scene": args.scene,
        "ccall": runtime.ARM_ENV[arm][0],
        "direct": runtime.ARM_ENV[arm][1],
        "expected_entities": scene["expected"],
    }
    with runtime.arm_session(
        game, base_world, plugin_root, work_root, arm, round_idx, "ab", vm=vm,
    ) as run:
        proc = run.proc
        result["ccall"] = run.ccall
        result["direct"] = run.direct
        proc.send_lua(scene["spawn"])
        runtime.wait_for(proc, "SJ_SPAWNED\t", 300, "spawn timeout")
        result["check_initial"] = runtime.run_check(
            proc, scene["check"], args.scene, "SJ_CHECK_INIT"
        )
        time.sleep(args.warmup)
        proc.send_lua(MSTART)
        runtime.wait_for(proc, "SJ_M_START\t", 30, "measure start failed")
        time.sleep(args.window)
        proc.send_lua(MSTOP)
        runtime.wait_for(proc, "SJ_M_STOP\t", 120, "measure stop failed")
        time.sleep(1)
        result["check_end"] = runtime.run_check(
            proc, scene["check"], args.scene, "SJ_CHECK_END"
        )
        proc.send_lua("c_shutdown(false)")
        time.sleep(2)
        result["direct_bridge_registered"] = runtime.registration_counts(proc.logs)
        result["server_exit_code"] = proc.exit_code()
        values = parse_stop_line(proc.logs.joined())
    if len(values) < 12:
        raise RuntimeError(f"missing SJ_M_STOP fields: {values}")
    (ticks, sim_s, frames, total_ms, max_ms, over100,
     _now, _tick, wall_s, _clk_ms, _last_ms, cpu_s) = values[:12]
    result.update({
        "ticks": ticks,
        "sim_s": sim_s,
        "frames": frames,
        "wall_s": wall_s,
        "updates_per_s": frames / wall_s if wall_s else 0.0,
        "ticks_per_s": ticks / wall_s if wall_s else 0.0,
        "cpu_ms_per_tick": cpu_s * 1000.0 / ticks if ticks else 0.0,
        "cpu_ms_per_update": cpu_s * 1000.0 / frames if frames else 0.0,
        "avg_frame_ms": total_ms / frames if frames else 0.0,
        "max_frame_ms": max_ms,
        "over_100ms": int(over100),
        "verification": run.verification,
        "success": True,
    })
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    runtime.add_common_arguments(parser)
    parser.add_argument("--arms", default="off,direct,ccall,full",
                        help="comma list of off,direct,ccall,full")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--window", type=float, default=15.0)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--scene", choices=tuple(SCENES), default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    args = parser.parse_args()

    try:
        arms = runtime.parse_arms(args.arms)
    except ValueError as exc:
        parser.error(str(exc))
    game, base_world, work_root, plugin_root, vm = runtime.prepare_run(args, "ab")

    metadata = {
        "tool": "starvejit.feature_ab",
        "scene": args.scene,
        "world_seed": args.world_seed,
        "arms": arms,
        "rounds": args.rounds,
        "window": args.window,
        "warmup": args.warmup,
        "game_dir": str(game),
        "base_world": str(base_world),
        "work_root": str(work_root),
        "plugin_root": str(plugin_root),
        "vm": str(vm) if vm else None,
        "mod_src": str(runtime.MOD_SRC),
        "mod_folder": runtime.FOLDER,
        "platform": platform.platform(),
        "python": sys.version,
        "limits": "StarveJIT benchmark; JIT is enabled through the game-mod install; confirm with jit_check.py",
    }

    results = []
    for round_idx in range(args.rounds):
        order = arms if round_idx % 2 == 0 else list(reversed(arms))
        for arm in order:
            print(f"=== feature arm={arm} round={round_idx}", flush=True)
            try:
                res = run_arm(args, game, base_world, plugin_root, work_root,
                              vm, arm, round_idx)
                results.append(res)
                print("RESULT", json.dumps(res), flush=True)
            except Exception as exc:
                err = {
                    "arm": arm, "label": arm, "round": round_idx,
                    "warmup": False, "success": False, "error": str(exc),
                }
                results.append(err)
                print("ERROR", json.dumps(err), flush=True)

    runtime.write_benchmark_results(
        work_root, metadata, results, arms,
        metrics=FEATURE_METRICS, columns=FEATURE_COLUMNS,
        filename="feature_results.json", csv_filename="feature_results.csv",
    )

    print("\n=== SUMMARY ===")
    for arm in arms:
        rows = [r for r in results if r.get("arm") == arm and "error" not in r]
        if not rows:
            continue
        print(
            arm,
            "updates/s=", [round(r["updates_per_s"], 2) for r in rows],
            "ticks/s=", [round(r["ticks_per_s"], 2) for r in rows],
            "cpu_ms/tick=", [round(r["cpu_ms_per_tick"], 2) for r in rows],
        )
    return 1 if any("error" in r for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
