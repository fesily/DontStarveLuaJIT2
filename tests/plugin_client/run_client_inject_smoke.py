#!/usr/bin/env python3
"""Verify client injection in a loopback session or a client-hosted world."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness import network  # noqa: E402
from harness.game_dir import find_client_exe, find_server_exe, resolve_game_dir  # noqa: E402
from harness.skip import map_exit, skip_code  # noqa: E402

T_INJECT = float(os.environ.get("LC_T_INJECT", os.environ.get("LG_T_INJECT", "90")))
T_WORLD = float(os.environ.get("LC_T_WORLD", os.environ.get("LG_T_WORLD", "300")))
T_HOLD = float(os.environ.get("LC_T_HOLD", os.environ.get("LG_T_HOLD", "30")))
T_HOST = float(os.environ.get("LC_T_HOST", "120"))
T_PLAYER = float(os.environ.get("LC_T_PLAYER", os.environ.get("LG_T_PLAYER", "180")))
T_DEDICATED_READY = float(os.environ.get("LC_T_DEDICATED_READY", "180"))


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def verify_profile_tokens(client: network.LogProcess, profile_name: str) -> bool:
    from plugin_client.mod_config import load_profile

    expected = load_profile(profile_name)
    if not expected:
        print(f"[lc] profile {profile_name} is empty (defaults)")
        return True

    got = dict(sample.split("=", 1) for sample in client.token_values.get("LG_CLIENT_CONFIG", [])
               if "=" in sample)
    if not got:
        eprint("[lc] no LG_CLIENT_CONFIG tokens")
        return False

    ok = True
    for key, value in expected.items():
        if key not in got:
            # Some profile keys are not sampled by the probe.
            continue
        actual = got[key]
        expected_text = str(value).lower() if isinstance(value, bool) else str(value)
        actual_text = actual.lower() if isinstance(value, bool) else actual
        if actual_text != expected_text:
            eprint(f"[lc] config mismatch {key}: expected={expected_text!r} got={actual!r}")
            ok = False
        else:
            print(f"[lc] config ok {key}={actual}")
    return ok


def report_timings(
    mode: str,
    started_at: float,
    ready_at: float | None,
    success: bool,
    server: network.LogProcess | None,
    client: network.LogProcess | None,
    output: Path | None,
) -> None:
    record = {
        "schema_version": 1,
        "mode": mode,
        "success": success,
        "server_launch_to_world_seconds": server.elapsed_until(network.READY) if server else None,
        "client_launch_to_inject_seconds": client.elapsed_until("LG_CLIENT_INJECT_OK") if client else None,
        "client_launch_to_world_seconds": client.elapsed_until("LG_CLIENT_WORLD_READY") if client else None,
        "workflow_to_ready_seconds": ready_at - started_at if ready_at is not None else None,
        "test_total_seconds": time.perf_counter() - started_at,
        "hold_seconds": T_HOLD,
    }
    print("[lc] TIMINGS " + json.dumps(record, sort_keys=True))
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def wait_for_injection(client: network.LogProcess, profile: str | None) -> bool:
    if not network.wait_tokens(
        client, ("LG_CLIENT_MOD_LOADED", "LG_CLIENT_INJECT_OK", "LG_CLIENT_PLUGINS_OK"), T_INJECT,
    ):
        if "LG_CLIENT_INJECT_SCRUBBED" in client.tokens:
            eprint("[lc] injector tables scrubbed (expected), no injector log marker")
        return False
    return not profile or verify_profile_tokens(client, profile)


def run_smoke(
    game: Path, mode: str, cluster: str, profile: str | None, timings_json: Path | None,
) -> int:
    loopback = mode == "p1b"
    server = client = None
    started_at = ready_at = None
    success = False
    try:
        with network.client_executor(game, loopback=loopback) as executor:
            if executor is None:
                return 1
            started_at = time.perf_counter()
            if loopback:
                server, port = executor.start_local_server(cluster)
                if not network.wait_dedicated_ready(server, T_DEDICATED_READY):
                    return 1
                client = executor.client("plugin_lc_probe;stress_test_bot", {
                    "STRESS_LAN_OFFLINE": "1",
                    "STRESS_CONNECT_IP": "127.0.0.1",
                    "STRESS_CONNECT_PORT": str(port),
                    "STRESS_SKIP_MOD_WARNING": "1",
                })
            else:
                host_env = {
                    "LC_HOST_MODE": "1",
                    "LC_HOST_SLOT": os.environ.get("LC_HOST_SLOT", "1"),
                }
                if os.environ.get("LC_HOST_FORCE_EMPTY"):
                    host_env["LC_HOST_FORCE_EMPTY"] = os.environ["LC_HOST_FORCE_EMPTY"]
                client = executor.client("plugin_lc_probe", host_env)

            if not wait_for_injection(client, profile):
                return 1
            if not network.wait_tokens(client, ("LG_CLIENT_WORLD_READY",), T_WORLD):
                if "LG_CLIENT_HOST_FAIL" in client.tokens:
                    eprint(f"[lc] host fail: {client.token_bodies.get('LG_CLIENT_HOST_FAIL')}")
                return 1
            ready_at = client.started_at + client.elapsed_until("LG_CLIENT_WORLD_READY")

            if not loopback and "LG_CLIENT_HOST_OK" not in client.tokens:
                if not network.wait_tokens(client, ("LG_CLIENT_HOST_OK",), min(T_HOST, 60)):
                    if "LG_CLIENT_HOST_FAIL" in client.tokens:
                        eprint(f"[lc] host fail: {client.token_bodies.get('LG_CLIENT_HOST_FAIL')}")
                    else:
                        eprint("[lc] missing LG_CLIENT_HOST_OK")
                    return 1

            # WORLD_READY only proves the sim loaded; the client can sit on
            # the loading widget forever if the spawn path is wrong.
            if not network.wait_tokens(client, ("LG_CLIENT_PLAYER_ACTIVE",), T_PLAYER):
                eprint("[lc] client never entered the world (missing LG_CLIENT_PLAYER_ACTIVE)")
                return 1

            print(f"[lc] holding stable for {T_HOLD}s...")
            hold_end = time.monotonic() + T_HOLD
            while time.monotonic() < hold_end:
                if not client.alive() or client.fatal:
                    eprint("[lc] lost stability during hold")
                    return 1
                if server is not None and not server.alive():
                    eprint("[lc] dedicated died during hold")
                    return 1
                time.sleep(0.5)

            print("[lc] LG_CLIENT_STABLE (orchestrator)")
            print(f"[lc] PASS client inject smoke ({'P1b' if loopback else 'host'})")
            success = True
            return 0
    finally:
        if started_at is not None:
            report_timings(mode, started_at, ready_at, success, server, client, timings_json)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", default=os.environ.get("LC_CLUSTER", "LGPluginTest"))
    parser.add_argument("--game-dir", type=Path)
    parser.add_argument(
        "--mode", choices=("p1b", "host", "offline"), default=os.environ.get("LC_MODE", "p1b"),
        help="p1b=dedicated+loopback, host=client-host single process, offline=alias of host",
    )
    parser.add_argument("--profile", default=os.environ.get("LC_PROFILE"),
                        help="Apply tests/plugin_client/profiles/<name>.json before launch")
    parser.add_argument("--timings-json", type=Path, default=os.environ.get("LC_TIMINGS_JSON"),
                        help="Write startup milestones and total test time as JSON")
    args = parser.parse_args()

    game = args.game_dir or resolve_game_dir(client=True)
    if game is None or not find_client_exe(game):
        return skip_code("DST client binary not found (set DST_GAME_DIR to enable L-C)")
    mode = "host" if args.mode == "offline" else args.mode
    if mode == "p1b" and not find_server_exe(game):
        return skip_code("DST dedicated binary not found for loopback mode")

    print(f"[lc] game_dir={game}")
    print(f"[lc] mode={args.mode}")
    if args.profile:
        from plugin_client.mod_config import apply_profile, load_saved_options, resolve_config_path

        cfg_path = resolve_config_path()
        print(f"[lc] applying profile={args.profile} -> {cfg_path}")
        apply_profile(args.profile)
        print(f"[lc] saved options sample: {load_saved_options(cfg_path)}")

    return run_smoke(game, mode, args.cluster, args.profile, args.timings_json)


if __name__ == "__main__":
    sys.exit(map_exit(main()))
