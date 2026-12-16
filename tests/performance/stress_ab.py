#!/usr/bin/env python3
"""End-to-end CPU/tick and update-rate A/B for stress scenes."""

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
import session  # noqa: E402
import stress_scenes  # noqa: E402

FEATURE_METRICS = (
    "updates_per_s", "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update",
    "avg_frame_ms", "max_frame_ms", "over_100ms",
)
FEATURE_COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene",
    "expected_entities", "ticks", "sim_s", "frames", "wall_s", "updates_per_s",
    "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update", "avg_frame_ms",
    "max_frame_ms", "over_100ms", "server_exit_code", "error",
)


def parse_stop_line(text: str) -> list[float]:
    for line in reversed(text.splitlines()):
        if "DS_PERF_MEASURE_STOP" not in line:
            continue
        tail = line.split("DS_PERF_MEASURE_STOP", 1)[1].strip()
        try:
            values = [float(x) for x in tail.split()]
        except ValueError:
            continue
        if len(values) >= 12:
            return values
    return []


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
        tag="ab", round_idx=round_idx, label=label,
        extra_env=env, vm=vm,
    ) as (_ex, proc, _work, _persist):
        proc.send_lua(scene["spawn"])
        session.wait_for(proc, "DS_PERF_SPAWNED\t", 300, "spawn timeout")
        result["check_initial"] = stress_scenes.run_check(
            proc, scene["check"], args.scene, "DS_PERF_CHECK_INIT"
        )
        time.sleep(args.warmup)
        proc.send_lua(stress_scenes.MEASURE_START)
        session.wait_for(proc, "DS_PERF_MEASURE_START\t", 30, "measure start failed")
        time.sleep(args.window)
        proc.send_lua(stress_scenes.MEASURE_STOP)
        session.wait_for(proc, "DS_PERF_MEASURE_STOP\t", 120, "measure stop failed")
        time.sleep(1)
        result["check_end"] = stress_scenes.run_check(
            proc, scene["check"], args.scene, "DS_PERF_CHECK_END"
        )
        proc.send_lua("c_shutdown(false)")
        time.sleep(2)
        result["server_exit_code"] = proc.exit_code()
        values = parse_stop_line(proc.logs.joined())
    if len(values) < 12:
        raise RuntimeError(f"missing DS_PERF_MEASURE_STOP fields: {values}")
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
        "success": True,
    })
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
    parser.add_argument("--window", type=float, default=15.0)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--scene", choices=tuple(stress_scenes.SCENES), default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    args = parser.parse_args()

    try:
        arm_env = ab.parse_arm_envs(args.arm_env)
        arms = ab.parse_arms(args.arms, arm_env)
    except ValueError as exc:
        parser.error(str(exc))
    game, base_world, work_root, plugin_root, vm = session.prepare_benchmark_run(args, "ab")

    metadata = {
        "tool": "stress_ab",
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
        metrics=FEATURE_METRICS, columns=FEATURE_COLUMNS,
        filename="feature_results.json", csv_filename="feature_results.csv",
    )

    print("\n=== SUMMARY ===")
    for label in arms:
        rows = [r for r in results if r.get("arm") == label and "error" not in r]
        if not rows:
            continue
        print(
            label,
            "updates/s=", [round(r["updates_per_s"], 2) for r in rows],
            "ticks/s=", [round(r["ticks_per_s"], 2) for r in rows],
            "cpu_ms/tick=", [round(r["cpu_ms_per_tick"], 2) for r in rows],
        )
    return 1 if any("error" in r for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
