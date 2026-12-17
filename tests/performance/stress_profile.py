#!/usr/bin/env python3
"""Engine frame-profiler A/B for stress scenes."""

from __future__ import annotations

import argparse
import platform
import sys
import time
from pathlib import Path

PERF_DIR = Path(__file__).resolve().parent
TESTS_DIR = PERF_DIR.parent
for _path in (PERF_DIR, TESTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import ab  # noqa: E402
import frame_profile  # noqa: E402
import session  # noqa: E402
import stress_scenes  # noqa: E402

ZONE_METRICS = frame_profile.ZONE_METRICS
ZONE_COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene",
    "expected_entities", "Update", "luaUpdate", "LuaBrain", "components",
    "scheduler", "OnTick", "LuaSG", "Physics", "frames",
    "server_exit_code", "error",
)


def run_arm(args, game: Path, base_world: Path, plugin_root: Path, work_root: Path,
            vm: Path | None, label: str, round_idx: int, env: dict[str, str]) -> dict:
    scene = stress_scenes.scene_scripts(args.scene)
    result = {
        "label": label,
        "arm": label,
        "round": round_idx,
        "warmup": False,
        "success": False,
        "scene": args.scene,
        "expected_entities": scene["expected"],
    }
    with session.modded_server_session(
        game, base_world, plugin_root, work_root,
        tag="zone", round_idx=round_idx, label=label,
        extra_env=env, vm=vm,
    ) as (_ex, proc, _work, persist):
        proc.send_lua(scene["spawn"])
        session.wait_for(proc, "DS_PERF_SPAWNED\t", 300, "spawn timeout")
        result["check_initial"] = stress_scenes.run_check(
            proc, scene["check"], args.scene, "DS_PERF_CHECK_INIT"
        )
        result.update(frame_profile.capture(
            proc, persist, warmup=args.warmup, window=args.window,
        ))
        result["check_end"] = stress_scenes.run_check(
            proc, scene["check"], args.scene, "DS_PERF_CHECK_END"
        )
        proc.send_lua("c_shutdown(false)")
        time.sleep(2)
        result["server_exit_code"] = proc.exit_code()
        result["success"] = True
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    session.add_benchmark_arguments(parser)
    parser.add_argument("--arms", default="baseline",
                        help="comma list of arm labels (default: baseline)")
    parser.add_argument("--arm-env", action="append", default=[],
                        metavar="LABEL=KEY=VALUE[,KEY=VALUE]",
                        help="add or override an arm's environment variables")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--window", type=float, default=20.0,
                        help="frame-profiler capture window seconds")
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--scene", choices=tuple(stress_scenes.SCENES), default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    args = parser.parse_args()

    try:
        arm_env = ab.parse_arm_envs(args.arm_env)
        arms = ab.parse_arms(args.arms, arm_env)
    except ValueError as exc:
        parser.error(str(exc))
    game, base_world, work_root, plugin_root, vm = session.prepare_benchmark_run(args, "zone")

    metadata = {
        "tool": "stress_profile",
        "scene": args.scene,
        "world_seed": args.world_seed,
        "arms": arms,
        "arm_env": {label: arm_env[label] for label in arms},
        "rounds": args.rounds,
        "window": args.window,
        "warmup": args.warmup,
        "game_dir": str(game),
        "base_world": str(base_world),
        "work_root": str(work_root),
        "plugin_root": str(plugin_root),
        "vm": str(vm) if vm else None,
        "mod_src": str(session.MOD_SRC),
        "mod_folder": session.MOD_FOLDER,
        "platform": platform.platform(),
        "python": sys.version,
    }

    results = ab.run_ab(
        arms, args.rounds,
        lambda label, round_idx, env: run_arm(
            args, game, base_world, plugin_root, work_root, vm, label, round_idx, env),
        arm_env=arm_env, output=work_root, metadata=metadata,
        metrics=ZONE_METRICS, columns=ZONE_COLUMNS,
        filename="zone_results.json", csv_filename="zone_results.csv",
    )

    print("\n=== SUMMARY (mean ms/Update) ===")
    header = ("arm", "rounds", "frames", "Update", "luaUpdate", "LuaBrain",
              "components", "scheduler", "LuaSG", "Physics", "alive")
    print("\t".join(header))
    for label in arms:
        rows = [r for r in results if r.get("arm") == label and "error" not in r]
        if not rows:
            continue

        def mean(key):
            return round(sum(r.get(key, 0.0) for r in rows) / len(rows), 2)

        alive = [r.get("check_end", {}).get("alive", "-") for r in rows]
        print("\t".join([
            label, str(len(rows)), str(round(mean("frames"))),
            f"{mean('Update'):.2f}", f"{mean('luaUpdate'):.2f}",
            f"{mean('LuaBrain'):.2f}", f"{mean('components'):.2f}",
            f"{mean('scheduler'):.2f}", f"{mean('LuaSG'):.2f}",
            f"{mean('Physics'):.2f}", "/".join(str(x) for x in alive),
        ]))

    return 1 if any("error" in r for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
