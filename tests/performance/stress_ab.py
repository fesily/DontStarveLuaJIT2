#!/usr/bin/env python3
"""End-to-end CPU/tick and update-rate A/B for stress scenes."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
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
from harness import network  # noqa: E402
from harness.game_dir import find_client_exe  # noqa: E402
from harness.mods import injected_mod  # noqa: E402

CLIENT_PROBE_FOLDER = "ds_perf_client_probe"
CLIENT_FORCE_MODS = "plugin_lc_probe;stress_test_bot;ds_perf_client_probe"
SERVER_STATS = (
    "dt", "wall", "tick",
)
FEATURE_METRICS = (
    "server_tps", "updates_per_s", "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update",
    *(f"{prefix}_{suffix}" for prefix in SERVER_STATS for suffix in (
        "n", "mean_ms", "p95_ms", "p99_ms", "max_ms", "over_30ms", "over_100ms")),
    "client_fps", "client_wall_s",
    *(f"client_{prefix}_{suffix}" for prefix in ("dt", "wall") for suffix in (
        "n", "mean_ms", "p95_ms", "p99_ms", "max_ms", "over_30ms", "over_100ms")),
)
FEATURE_COLUMNS = (
    "label", "arm", "round", "warmup", "success", "scene", "expected_entities",
    "frames", "ticks", "tick_delta", "dt_sum_ms", "wall_s", "cpu_s",
    "server_tps", "updates_per_s", "ticks_per_s", "cpu_ms_per_tick", "cpu_ms_per_update",
    *(f"{prefix}_{suffix}" for prefix in SERVER_STATS for suffix in (
        "n", "mean_ms", "p95_ms", "p99_ms", "max_ms", "over_30ms", "over_100ms")),
    "client_frames", "client_wall_s", "client_fps",
    *(f"client_{prefix}_{suffix}" for prefix in ("dt", "wall") for suffix in (
        "n", "mean_ms", "p95_ms", "p99_ms", "max_ms", "over_30ms", "over_100ms")),
    "server_exit_code", "client_exit_code", "error",
)


def parse_stop_line(text: str) -> dict:
    return stress_scenes.parse_measure_payload(text)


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
    ) as (ex, proc, work, _persist):
        proc.send_lua(scene["spawn"])
        session.wait_for(proc, "DS_PERF_SPAWNED\t", 300, "spawn timeout")
        result["check_initial"] = stress_scenes.run_check(
            proc, scene["check"], args.scene, "DS_PERF_CHECK_INIT"
        )
        client = None
        with ExitStack() as client_stack:
            if args.client:
                if find_client_exe(game) is None:
                    raise RuntimeError("DST client binary not found for --client")
                client_stack.enter_context(injected_mod(
                    game, TESTS_DIR / "plugin_client/probe_mod", "plugin_lc_probe"))
                client_stack.enter_context(injected_mod(
                    game, TESTS_DIR / "stress_test_mod", "stress_test_bot",
                    files=("modinfo.lua", "modmain.lua")))
                client_stack.enter_context(injected_mod(
                    game, PERF_DIR / "stress_client_mod", CLIENT_PROBE_FOLDER))
                client_env = session.benchmark_env(plugin_root, vm, env)
                client_env.update({
                    "STRESS_LAN_OFFLINE": "1",
                    "STRESS_CONNECT_IP": "127.0.0.1",
                    "STRESS_CONNECT_PORT": str(ex.server_port),
                    "STRESS_SKIP_MOD_WARNING": "1",
                    "STRESS_CHARACTER": "wilson",
                    "DS_PERF_CLIENT_MEASURE": "1",
                    "DS_PERF_CLIENT_WARMUP": str(args.warmup),
                    "DS_PERF_CLIENT_WINDOW": str(args.window),
                })
                client = network.start_client(
                    game, CLIENT_FORCE_MODS, client_env,
                    persist_root=work / "client")
                client_stack.callback(client.stop)
                if not network.wait_tokens(
                    client, ("LG_CLIENT_WORLD_READY", "LG_CLIENT_PLAYER_ACTIVE"),
                    args.client_timeout,
                ):
                    raise RuntimeError("client did not become ready")
            time.sleep(args.warmup)
            proc.send_lua(stress_scenes.MEASURE_START)
            session.wait_for(proc, "DS_PERF_MEASURE_START\t", 30, "measure start failed")
            time.sleep(args.window)
            proc.send_lua(stress_scenes.MEASURE_STOP)
            session.wait_for(proc, "DS_PERF_MEASURE_STOP\t", 120, "measure stop failed")
            server_metrics = parse_stop_line(proc.logs.joined())
            if not server_metrics:
                raise RuntimeError("missing DS_PERF_MEASURE_STOP metrics")
            result.update(server_metrics)
            if client is not None:
                if not network.wait_tokens(
                    client, ("DS_PERF_CLIENT_MEASURE_STOP",),
                    args.window + args.warmup + args.client_timeout,
                ):
                    raise RuntimeError("client measurement timeout")
                payload = client.token_bodies.get("DS_PERF_CLIENT_MEASURE_STOP", "")
                client_metrics = stress_scenes.parse_measure_payload(
                    "[lc_probe] TOKEN DS_PERF_CLIENT_MEASURE_STOP " + payload,
                    "DS_PERF_CLIENT_MEASURE_STOP",
                )
                if not client_metrics or "error" in client_metrics:
                    raise RuntimeError(f"client measurement failed: {client_metrics}")
                result.update({f"client_{key}": value for key, value in client_metrics.items()})
                result["client_exit_code"] = client.stop()
            time.sleep(1)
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
    parser.add_argument("--window", type=float, default=15.0)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--scene", choices=tuple(stress_scenes.SCENES), default="1504",
                        help="stress scene (1504 sustained or 1060 burst)")
    parser.add_argument("--client", action="store_true",
                        help="also launch a visible client and record client frame metrics")
    parser.add_argument("--client-timeout", type=float, default=180.0,
                        help="client readiness/measurement timeout seconds")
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
        "client": bool(args.client),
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
            "server_tps=", [round(r["server_tps"], 2) for r in rows],
            "wall_mean/p99/max/>=30ms=", [
                (round(r["wall_mean_ms"], 2), round(r["wall_p99_ms"], 2),
                 round(r["wall_max_ms"], 2), int(r["wall_over_30ms"]))
                for r in rows
            ],
            "tick_mean/p99/max/>=30ms=", [
                (round(r["tick_mean_ms"], 2), round(r["tick_p99_ms"], 2),
                 round(r["tick_max_ms"], 2), int(r["tick_over_30ms"]))
                for r in rows
            ],
            "cpu_ms/tick=", [round(r["cpu_ms_per_tick"], 2) for r in rows],
        )
        if args.client:
            print(
                label,
                "client_fps=", [round(r.get("client_fps", 0.0), 2) for r in rows],
                "client_wall_mean/p99/max/>=30ms=", [
                    (round(r.get("client_wall_mean_ms", 0.0), 2),
                     round(r.get("client_wall_p99_ms", 0.0), 2),
                     round(r.get("client_wall_max_ms", 0.0), 2),
                     int(r.get("client_wall_over_30ms", 0)))
                    for r in rows
                ],
            )
    return 1 if any("error" in r for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
