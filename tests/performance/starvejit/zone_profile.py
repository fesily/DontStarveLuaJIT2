#!/usr/bin/env python3
"""Engine frame-profiler A/B for the ported ccall / direct-bridge features.

Runs the stress scene on the DST Linux dedicated server with the repo Mod
installed as a game mod (so JIT is actually enabled), then measures the
Update subtree zones from TheSim:ToggleFrameProfiler()'s profile.json.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starvejit import parse_profile as PP  # noqa: E402
from starvejit import runtime  # noqa: E402
from starvejit.scenes import SCENES, scene_scripts  # noqa: E402

ZONE_PATHS = {
    "Update": "Update",
    "luaUpdate": "Update/Simulation::luaUpdate",
    "LuaBrain": "Update/Simulation::luaUpdate/LuaBrain",
    "components": "Update/Simulation::luaUpdate/updating components",
    "scheduler": "Update/Simulation::luaUpdate/scheduler",
    "OnTick": "Update/Simulation::luaUpdate/scheduler/scheduler:OnTick",
    "LuaSG": "Update/Simulation::luaUpdate/LuaSG",
    "Physics": "Update/Physics",
}

ZONE_METRICS = (
    "Update", "luaUpdate", "LuaBrain", "components", "scheduler",
    "LuaSG", "Physics", "frames",
)
ZONE_COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene", "ccall", "direct",
    "expected_entities", "Update", "luaUpdate", "LuaBrain", "components",
    "scheduler", "OnTick", "LuaSG", "Physics", "frames",
    "direct_bridge_registered", "server_exit_code", "error",
)


def parse_metrics(profile: Path) -> dict:
    frames = PP.parse(profile)
    if not frames:
        raise RuntimeError(f"no Update frames in {profile}")
    acc = defaultdict(int)
    for frame in frames:
        PP.walk(frame, "Update", acc)
    avg = {name: value / len(frames) / 1000.0 for name, value in acc.items()}
    result = {
        key: round(avg.get(path, 0.0), 3) for key, path in ZONE_PATHS.items()
    }
    result["frames"] = len(frames)
    return result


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
        game, base_world, plugin_root, work_root, arm, round_idx, "zone", vm=vm,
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
        proc.send_lua("TheSim:ToggleFrameProfiler()")
        time.sleep(args.window)
        proc.send_lua("TheSim:ToggleFrameProfiler()")
        time.sleep(3)
        result["check_end"] = runtime.run_check(
            proc, scene["check"], args.scene, "SJ_CHECK_END"
        )
        proc.send_lua("c_shutdown(false)")
        time.sleep(2)
        result["direct_bridge_registered"] = runtime.registration_counts(proc.logs)
        result["server_exit_code"] = proc.exit_code()
        profile = run.work / "persist" / "DoNotStarveTogether" / "profile.json"
        if not profile.exists():
            raise RuntimeError(f"profile.json missing: {profile}")
        result.update(parse_metrics(profile))
        result["profile"] = str(profile)
        result["verification"] = run.verification
        result["success"] = True
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    runtime.add_common_arguments(parser)
    parser.add_argument("--arms", default="off,direct,ccall,full",
                        help="comma list of off,direct,ccall,full")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--window", type=float, default=20.0,
                        help="frame-profiler capture window seconds")
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--scene", choices=tuple(SCENES), default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    args = parser.parse_args()

    try:
        arms = runtime.parse_arms(args.arms)
    except ValueError as exc:
        parser.error(str(exc))
    game, base_world, work_root, plugin_root, vm = runtime.prepare_run(args, "zone")

    metadata = {
        "tool": "starvejit.zone_profile",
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
            print(f"=== zone arm={arm} round={round_idx}", flush=True)
            try:
                res = run_arm(args, game, base_world, plugin_root, work_root,
                              vm, arm, round_idx)
                results.append(res)
                print("RESULT", json.dumps(res), flush=True)
            except Exception as exc:  # keep other arms running for diagnostics
                err = {
                    "arm": arm, "label": arm, "round": round_idx,
                    "warmup": False, "success": False, "error": str(exc),
                }
                results.append(err)
                print("ERROR", json.dumps(err), flush=True)

    runtime.write_benchmark_results(
        work_root, metadata, results, arms,
        metrics=ZONE_METRICS, columns=ZONE_COLUMNS,
        filename="zone_results.json", csv_filename="zone_results.csv",
    )

    print("\n=== SUMMARY (mean ms/Update) ===")
    header = ("arm", "rounds", "frames", "Update", "luaUpdate", "LuaBrain",
              "components", "scheduler", "LuaSG", "Physics", "registered", "alive")
    print("\t".join(header))
    for arm in arms:
        rows = [r for r in results if r.get("arm") == arm and "error" not in r]
        if not rows:
            continue
        def mean(key):
            return round(sum(r.get(key, 0.0) for r in rows) / len(rows), 2)
        regs = [n for r in rows for n in r.get("direct_bridge_registered", [])]
        alive = [r.get("check_end", {}).get("alive", "-") for r in rows]
        print("\t".join([
            arm, str(len(rows)), str(round(mean("frames"))),
            f"{mean('Update'):.2f}", f"{mean('luaUpdate'):.2f}",
            f"{mean('LuaBrain'):.2f}", f"{mean('components'):.2f}",
            f"{mean('scheduler'):.2f}", f"{mean('LuaSG'):.2f}",
            f"{mean('Physics'):.2f}", str(max(regs) if regs else "-"),
            "/".join(str(x) for x in alive),
        ]))

    errors = [r for r in results if "error" in r]
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
