#!/usr/bin/env python3
"""Live private-client service tests: client ping + real asynchronous fork save.

All state (HOME, KLEI_ROOT, TMPDIR, persistent storage roots, UGC root, mod
staging) lives under --state-root and --game-dir; nothing points at the real
user profile, real Klei saves or the real Workshop tree.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
REPO = TESTS_DIR.parent
for _path in (TESTS_DIR, SELF):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from harness.cluster import write_offline_cluster  # noqa: E402
from harness.mods import injected_mod, write_test_params  # noqa: E402
from harness.network import LogProcess  # noqa: E402
from harness.ports import free_udp_port  # noqa: E402
from live_support import (  # noqa: E402
    build_env,
    check_maps,
    copy_tree_no_links,
    ensure_real_dir,
    launch_server,
    parse_kv,
    run_preflight,
    tail,
    verify_normal_mod_globals,
    verify_private_unsafedata,
    verify_vm_replacement,
    write_launch_plan,
)

MOD_FOLDER = "workshop-3444078585"
PROBE_SERVICE = SELF / "service_probe"
PROBE_STOCK = SELF / "probe_mod"
PROBE_CLIENT = TESTS_DIR / "plugin_client" / "probe_mod"
STRESS_BOT = TESTS_DIR / "stress_test_mod"
CLIENT_FORCE_MODS = "plugin_lc_probe;stress_test_bot"
ALL_SCENARIOS = ("client_ping", "fork_save")


def reset_dir(path: Path) -> None:
    if path.exists() or path.is_symlink():
        if path.is_symlink() or path.is_file():
            path.unlink()
        else:
            shutil.rmtree(path)
    ensure_real_dir(path)


def clear_unsafedata(game_dir: Path) -> None:
    unsafed = game_dir / "data" / "unsafedata"
    if unsafed.is_symlink() or not unsafed.is_dir():
        raise RuntimeError(f"private data/unsafedata missing or symlink: {unsafed}")
    for entry in list(unsafed.iterdir()):
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def prepare_dist(source_dist: Path, work_root: Path, scenario: str) -> Path:
    dist = work_root / "dists" / scenario
    copy_tree_no_links(source_dist, dist)
    return dist


def server_overrides(*, trigger_fork_save: bool) -> str:
    return (
        "return {\n"
        f'  ["{MOD_FOLDER}"] = {{ enabled = true, configuration_options = {{ '
        "EnablePhysicsJolt = false, EnableClientPing = true, EnableForkSave = true } },\n"
        f'  ["service_probe"] = {{ enabled = true, configuration_options = {{ '
        f"TriggerForkSave = {'true' if trigger_fork_save else 'false'} }} }},\n"
        '  ["plugin_lg_probe"] = { enabled = true }\n'
        "}\n"
    )


def write_overrides(shard_log: Path, content: str) -> None:
    shard_log.parent.joinpath("modoverrides.lua").write_text(content, encoding="utf-8")
    shard_log.parent.parent.joinpath("modoverrides.lua").write_text(content, encoding="utf-8")


def wait_text(proc, predicate, timeout: float, *, poll=0.2) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        alive_getter = getattr(proc, "alive", None)
        if alive_getter is not None and not alive_getter():
            return predicate()
        exit_getter = getattr(proc, "exit_code", None)
        if exit_getter is not None and exit_getter() is not None:
            return predicate()
        if time.monotonic() >= deadline:
            return predicate()
        time.sleep(poll)


def wait_client_tokens(client: LogProcess, names: tuple[str, ...], timeout: float) -> bool:
    pending = set(names)
    deadline = time.monotonic() + timeout
    while True:
        for token in pending.intersection(client.tokens):
            pending.remove(token)
        if not pending:
            return True
        if client.fatal or not client.alive():
            return pending.issubset(client.tokens)
        if time.monotonic() >= deadline:
            return pending.issubset(client.tokens)
        time.sleep(0.25)


def parse_token_fields(text: str, token: str) -> dict[str, str] | None:
    pattern = re.compile(
        r"TOKEN " + re.escape(token) + r"(?![A-Za-z0-9_])(?: ([^\r\n]*))?"
    )
    match = None
    for candidate in pattern.finditer(text):
        match = candidate
    if match is None:
        return None
    return parse_kv(match.group(1) or "")


def require_contains(text: str, needle: str, label: str, errors: list[str]) -> None:
    if needle not in text:
        errors.append(f"missing {label}: {needle}")


def verify_common_service_tokens(text: str) -> list[str]:
    errors: list[str] = []
    if "[plugin] lua test.service_probe loaded" not in text:
        errors.append("service_probe plugin Lua face did not load")
    for token, fields in (
        ("SVC_PLUGIN_LOADED", {"ping": "function", "poll": "function"}),
        ("SVC_GLOBALS_HIDDEN", {"leaked": "none"}),
        ("SVC_POLL_LOAD", {"status": "idle"}),
    ):
        parsed = parse_token_fields(text, token)
        if parsed is None:
            errors.append(f"missing {token} token")
            continue
        for key, expected in fields.items():
            if parsed.get(key) != expected:
                errors.append(f"{token} {key}={parsed.get(key)!r}, expected {expected!r}")
    vm = parse_token_fields(text, "SVC_VM")
    if vm is None:
        errors.append("missing SVC_VM token")
    else:
        if vm.get("has_luajit") != "true" or vm.get("require_jit_ok") != "true":
            errors.append(f"SVC_VM does not prove LuaJIT: {vm}")
        version = vm.get("version_num", "")
        if not version.isdigit() or int(version) < 20000:
            errors.append(f"SVC_VM version_num={version!r}")
        if vm.get("global_jit_nil") != "true" or vm.get("global_ffi_nil") != "true":
            errors.append("SVC_VM global jit/ffi not hidden")
    errors.extend(verify_vm_replacement(text))
    errors.extend(verify_normal_mod_globals(text))
    return errors


def server_env_and_argv(*, game_dir: Path, dist: Path, scenario_root: Path, home: Path,
                        tmp: Path, persist_root: Path, cluster: str, ugc_root: Path,
                        log_level: str) -> tuple[dict[str, str], list[str]]:
    env = build_env(
        game_dir=game_dir, dist=dist, scenario_root=scenario_root,
        home=home, tmp=tmp, log_level=log_level,
    )
    exe = game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64"
    argv = [
        str(exe), "-offline",
        "-persistent_storage_root", str(persist_root),
        "-conf_dir", "DoNotStarveTogether",
        "-cluster", cluster,
        "-shard", "Master",
        "-ugc_directory", str(ugc_root),
    ]
    return env, argv


def run_client_ping(
    *, game_dir: Path, source_dist: Path, state_root: Path, evidence: Path,
    preflight: Path | None, log_level: str, steam_client_lib: Path | None,
    steam_pid_file: Path | None, display: str | None, xdg_runtime_dir: str | None,
) -> bool:
    print("[runner] ===== client_ping =====", flush=True)
    scenario = "client_ping"
    dist = prepare_dist(source_dist, evidence / "work", scenario)
    server_state = state_root / scenario / "server"
    client_state = state_root / scenario / "client"
    server_root = server_state / "klei-root"
    client_root = client_state / "klei-root"
    for path in (server_root, server_state / "home", server_state / "tmp",
                 client_root, client_state / "home", client_state / "tmp"):
        reset_dir(path)
    clear_unsafedata(game_dir)
    server_persist = server_root / "persist"
    server_ugc = server_state / "ugc"
    ensure_real_dir(server_ugc / "content" / "322330")
    cluster = "LiveClientPing"
    port = free_udp_port(11998)
    shard_log = write_offline_cluster(server_persist, cluster, "Master", port)
    cluster_ini = shard_log.parent.parent / "cluster.ini"
    cluster_ini.write_text(
        cluster_ini.read_text(encoding="utf-8").replace(
            "pause_when_empty = true", "pause_when_empty = false"),
        encoding="utf-8",
    )
    write_overrides(shard_log, server_overrides(trigger_fork_save=False))

    errors: list[str] = []
    server_maps_path = evidence / "logs" / f"{scenario}_server_proc_maps.txt"
    client_maps_path = evidence / "logs" / f"{scenario}_client_proc_maps.txt"
    for path in (server_maps_path, client_maps_path):
        if path.exists():
            path.unlink()
    with ExitStack() as stack:
        stack.enter_context(injected_mod(game_dir, dist, MOD_FOLDER))
        stack.enter_context(injected_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(injected_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        client_probe_dest = stack.enter_context(
            injected_mod(game_dir, PROBE_CLIENT, "plugin_lc_probe"))
        stress_dest = stack.enter_context(
            injected_mod(game_dir, STRESS_BOT, "stress_test_bot",
                         files=("modinfo.lua", "modmain.lua")))
        fixture_params = {
            "STRESS_LAN_OFFLINE": "1",
            "STRESS_CONNECT_IP": "127.0.0.1",
            "STRESS_CONNECT_PORT": str(port),
            "STRESS_SKIP_MOD_WARNING": "1",
        }
        for dest in (client_probe_dest, stress_dest):
            write_test_params(dest, fixture_params)

        env, argv = server_env_and_argv(
            game_dir=game_dir, dist=dist, scenario_root=server_root,
            home=server_state / "home", tmp=server_state / "tmp",
            persist_root=server_persist, cluster=cluster, ugc_root=server_ugc,
            log_level=log_level,
        )
        server_plan = evidence / "logs" / "launch_plans" / f"{scenario}_server.launch_plan.json"
        write_launch_plan(
            server_plan, scenario=f"{scenario}_server",
            exe=game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
            cwd=game_dir / "bin64", argv=argv, env=env, staged_dist=dist,
        )
        run_preflight(preflight, server_plan,
                      evidence / "logs" / "preflight" / f"{scenario}_server.log")
        server_log_files = [
            shard_log,
            game_dir / "bin64" / "DontStarveInjector_server.log",
            game_dir / "bin64" / "DontStarveInjector_server_master.log",
            game_dir / "bin64" / "DontStarveInjector_server_caves.log",
        ]
        server = launch_server(
            argv=argv, cwd=game_dir / "bin64", env=env, log_files=server_log_files,
        )
        client: LogProcess | None = None
        server_code = -1
        try:
            if not server.wait_for("SVC_WORLD_READY", 240.0):
                errors.append("dedicated server never became world ready")
            else:
                # Private client environment: isolated HOME/KLEI_ROOT/TMPDIR,
                # explicit private persistent root and private UGC root.
                client_persist = client_state / "persist"
                client_ugc = client_state / "ugc"
                ensure_real_dir(client_persist)
                ensure_real_dir(client_ugc / "content" / "322330")
                client_env = build_env(
                    game_dir=game_dir, dist=dist, scenario_root=client_root,
                    home=client_state / "home", tmp=client_state / "tmp",
                    log_level=log_level,
                )
                client_env["AppVersionDevPatch"] = "1"
                client_env["DS_LUAJIT_TEST_STEAM_ACCOUNT_ID"] = "424242"
                if display:
                    client_env["DISPLAY"] = display
                    client_env["SDL_VIDEODRIVER"] = "x11"
                if xdg_runtime_dir:
                    client_env["XDG_RUNTIME_DIR"] = xdg_runtime_dir
                steam_root = client_state / "home" / ".steam"
                ensure_real_dir(steam_root / "steam")
                steam_target = steam_root / "sdk64" / "steamclient.so"
                if steam_client_lib is not None:
                    ensure_real_dir(steam_target.parent)
                    if steam_target.is_symlink():
                        steam_target.unlink()
                    shutil.copy2(steam_client_lib, steam_target)
                if not steam_target.is_file() or steam_target.is_symlink():
                    errors.append(
                        "private client HOME lacks .steam/sdk64/steamclient.so; "
                        "pass --steam-client-lib"
                    )
                steam_pid_target = steam_root / "steam.pid"
                if steam_pid_file is not None:
                    if steam_pid_target.is_symlink():
                        steam_pid_target.unlink()
                    shutil.copy2(steam_pid_file, steam_pid_target)
                if not steam_pid_target.is_file() or steam_pid_target.is_symlink():
                    errors.append(
                        "private client HOME lacks .steam/steam.pid; "
                        "pass --steam-pid-file"
                    )
                else:
                    pid_text = steam_pid_target.read_text(encoding="utf-8",
                                                           errors="replace").strip()
                    if not pid_text.isdigit() or not Path(f"/proc/{pid_text}").is_dir():
                        errors.append(
                            f"private client steam.pid is not a live PID: {pid_text!r}"
                        )
                client_exe = game_dir / "bin64" / "dontstarve_steam_x64"
                if not client_exe.is_file():
                    errors.append(f"client binary missing: {client_exe}")
                client_argv = [
                    str(client_exe),
                    "-debug_random_data",
                    "-offline",
                    f"-force_enable_mods={CLIENT_FORCE_MODS}",
                    "-persistent_storage_root", str(client_persist),
                    "-ugc_directory", str(client_ugc),
                ]
                client_plan = (evidence / "logs" / "launch_plans"
                               / f"{scenario}_client.launch_plan.json")
                write_launch_plan(
                    client_plan, scenario=f"{scenario}_client", exe=client_exe,
                    cwd=game_dir / "bin64", argv=client_argv, env=client_env,
                    staged_dist=dist, role="client",
                )
                run_preflight(preflight, client_plan,
                              evidence / "logs" / "preflight" / f"{scenario}_client.log")
                if not errors:
                    client = LogProcess("client")
                    client.start(client_argv, cwd=game_dir / "bin64",
                                 env=client_env, stdin=subprocess.DEVNULL)
                    if not wait_client_tokens(
                        client,
                        ("LG_CLIENT_MOD_LOADED", "LG_CLIENT_INJECT_OK",
                         "LG_CLIENT_PLUGINS_OK", "LG_CLIENT_WORLD_READY",
                         "LG_CLIENT_PLAYER_ACTIVE"),
                        300.0,
                    ):
                        errors.append(
                            "private client did not reach player active: "
                            f"tokens={sorted(client.tokens)}"
                        )
                    if not server.wait_for("SVC_PING_STABLE", 60.0):
                        errors.append("server never emitted SVC_PING_STABLE for connected client")
                    server.wait_for("TOKEN SVC_PING_ERROR_CONTRAST", 15.0)
                    try:
                        server.capture_maps(server_maps_path)
                        if client is not None and client.alive():
                            client_maps_path.write_text(
                                Path(f"/proc/{client.proc.pid}/maps").read_text(encoding="utf-8"),
                                encoding="utf-8",
                            )
                    except OSError as exc:
                        errors.append(f"proc maps capture failed: {exc}")
                    time.sleep(1.0)
                    if client is None or not client.alive() or client.fatal:
                        errors.append("private client exited or faulted before hold end")
        finally:
            if client is not None:
                client.stop(timeout=2.0)
                client_log = evidence / "logs" / f"{scenario}_client.log"
                client_log.write_text(
                    "\n".join(client.lines)
                    + "\n[runner] client tokens=" + ",".join(sorted(client.tokens)) + "\n",
                    encoding="utf-8",
                )
                injector_log = game_dir / "bin64" / "DontStarveInjector_client.log"
                if injector_log.is_file():
                    shutil.copy2(
                        injector_log,
                        evidence / "logs" / f"{scenario}_client.injector.log",
                    )
            server_code = server.stop(timeout=30.0)
            server.write_log(evidence / "logs" / f"{scenario}_server.log")
            if shard_log.is_file():
                shutil.copy2(shard_log, evidence / "logs" / f"{scenario}_server.server_log.txt")
        server_text = server.logs.joined()
        client_text = "\n".join(client.lines) if client is not None else ""

    if server_code != 0:
        errors.append(f"server exit code={server_code} (expected 0)")
    errors.extend(verify_common_service_tokens(server_text))
    errors.extend(verify_private_unsafedata(game_dir, dist))

    # Prove a real connected player and real RTT semantics.
    player = parse_token_fields(server_text, "SVC_PLAYER_VALID")
    if player is None or not player.get("userid"):
        errors.append("missing SVC_PLAYER_VALID with userid")
    if "LG_CLIENT_PLAYER_ACTIVE" not in client_text:
        errors.append("client probe did not report LG_CLIENT_PLAYER_ACTIVE")
    ping_lines = re.findall(
        r"TOKEN SVC_PING_VALID userid=(\S+) native=(-?\d+) wrapper=(-?\d+) sample=(\d+)",
        server_text,
    )
    if len(ping_lines) < 3:
        errors.append(f"too few valid ping samples: {len(ping_lines)}")
    for userid, native_s, wrapper_s, sample_s in ping_lines:
        native = int(native_s)
        wrapper = int(wrapper_s)
        if native < 0 or native > 60000:
            errors.append(f"valid ping out of range: {native} ms (userid={userid})")
        if wrapper != native:
            errors.append(
                f"wrapper GetClientPing {wrapper} != native {native} for {userid}"
            )
        if player is not None and userid != player.get("userid"):
            errors.append(f"ping userid {userid} != player userid {player.get('userid')}")
    stable = parse_token_fields(server_text, "SVC_PING_STABLE")
    if stable is None:
        errors.append("missing SVC_PING_STABLE")
    else:
        try:
            samples = int(stable.get("samples", "0"))
            low = int(stable.get("min", "-1"))
            high = int(stable.get("max", "-1"))
            if samples < 3 or low < 0 or high < low or high > 60000:
                errors.append(f"bad SVC_PING_STABLE: {stable}")
        except ValueError:
            errors.append(f"non-integer SVC_PING_STABLE: {stable}")
    contrast = parse_token_fields(server_text, "SVC_PING_ERROR_CONTRAST")
    if contrast is None:
        errors.append("missing SVC_PING_ERROR_CONTRAST")
    else:
        for key, expected in (
            ("native_empty", "-1"), ("native_unknown", "-1"),
            ("wrapper_empty", "-1"), ("wrapper_nil", "-1"), ("ok", "true"),
        ):
            if contrast.get(key) != expected:
                errors.append(
                    f"SVC_PING_ERROR_CONTRAST {key}={contrast.get(key)!r}, expected {expected!r}"
                )
    if "[net.stats] client=" not in server_text:
        errors.append("network.stats never announced a client RTT")
    if not server_maps_path.is_file() or not client_maps_path.is_file():
        errors.append("proc maps not captured for client_ping")
    else:
        server_maps = server_maps_path.read_text(encoding="utf-8")
        client_maps = client_maps_path.read_text(encoding="utf-8")
        errors.extend(check_maps(
            server_maps, dist=dist, game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
        errors.extend(check_maps(
            client_maps, dist=dist, game_dir=game_dir,
            expect_jolt_file_libs=False,
            extra_allowed_roots=(client_state, client_root),
        ))
    if "LG_CLIENT_INJECT_SCRUBBED" not in client_text:
        errors.append("client normal mod did not report scrubbed injector globals")
    if "LG_CLIENT_INJECT_LEAK" in client_text:
        errors.append("client normal mod saw leaked injector globals")
    if "Steam must be running" in client_text:
        errors.append("private client failed SteamAPI_Init")

    if errors:
        print(f"[runner] {scenario}: FAIL ({len(errors)} errors)")
        for error in errors:
            print(f"  - {error}")
        if client_text:
            print("[runner] client log tail:")
            print(tail(client_text, 4000))
        return False
    print(f"[runner] {scenario}: PASS exit={server_code}")
    return True


def find_session_snapshots(persist_root: Path, cluster: str) -> tuple[str | None, list[Path]]:
    save = persist_root / "DoNotStarveTogether" / cluster / "Master" / "save"
    session_root = save / "session"
    if not session_root.is_dir():
        return None, []
    sessions = [p for p in session_root.iterdir() if p.is_dir()]
    if len(sessions) != 1:
        return None, []
    session_id = sessions[0].name
    snapshots = sorted(
        [p for p in sessions[0].iterdir() if p.is_file() and not p.name.endswith(".meta")],
        key=lambda p: p.stat().st_mtime_ns,
    )
    return session_id, snapshots


def run_fork_save(
    *, game_dir: Path, source_dist: Path, state_root: Path, evidence: Path,
    preflight: Path | None, log_level: str,
) -> bool:
    print("[runner] ===== fork_save =====", flush=True)
    scenario = "fork_save"
    dist = prepare_dist(source_dist, evidence / "work", scenario)
    server_state = state_root / scenario / "server"
    scenario_root = server_state / "klei-root"
    for path in (scenario_root, server_state / "home", server_state / "tmp"):
        reset_dir(path)
    clear_unsafedata(game_dir)
    persist_root = scenario_root / "persist"
    ugc_root = server_state / "ugc"
    ensure_real_dir(ugc_root / "content" / "322330")
    cluster = "LiveForkSave"
    shard_log = write_offline_cluster(persist_root, cluster, "Master", free_udp_port(11998))
    cluster_ini = shard_log.parent.parent / "cluster.ini"
    cluster_ini.write_text(
        cluster_ini.read_text(encoding="utf-8").replace(
            "pause_when_empty = true", "pause_when_empty = false"),
        encoding="utf-8",
    )
    write_overrides(shard_log, server_overrides(trigger_fork_save=True))
    env, argv = server_env_and_argv(
        game_dir=game_dir, dist=dist, scenario_root=scenario_root,
        home=server_state / "home", tmp=server_state / "tmp",
        persist_root=persist_root, cluster=cluster, ugc_root=ugc_root,
        log_level=log_level,
    )
    errors: list[str] = []
    log_files = [
        shard_log,
        game_dir / "bin64" / "DontStarveInjector_server.log",
        game_dir / "bin64" / "DontStarveInjector_server_master.log",
        game_dir / "bin64" / "DontStarveInjector_server_caves.log",
    ]
    session_id: str | None = None
    snapshot_path: Path | None = None
    with ExitStack() as stack:
        stack.enter_context(injected_mod(game_dir, dist, MOD_FOLDER))
        stack.enter_context(injected_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(injected_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        plan_path = evidence / "logs" / "launch_plans" / f"{scenario}.launch_plan.json"
        write_launch_plan(
            plan_path, scenario=scenario,
            exe=game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
            cwd=game_dir / "bin64", argv=argv, env=env, staged_dist=dist,
        )
        run_preflight(preflight, plan_path,
                      evidence / "logs" / "preflight" / f"{scenario}.log")
        server = launch_server(
            argv=argv, cwd=game_dir / "bin64", env=env, log_files=log_files,
        )
        exit_code = -1
        try:
            if not server.wait_for("SVC_WORLD_READY", 240.0):
                errors.append("world never became ready")
            else:
                if not server.wait_for("TOKEN SVC_FORK_SAVE_CALLBACK", 90.0):
                    errors.append("fork save callback never completed")
                time.sleep(1.0)
        finally:
            exit_code = server.stop(timeout=30.0)
            server.write_log(evidence / "logs" / f"{scenario}.log")
            if shard_log.is_file():
                shutil.copy2(shard_log, evidence / "logs" / f"{scenario}.server_log.txt")
        text = server.logs.joined()
    if exit_code != 0:
        errors.append(f"server exit code={exit_code} (expected 0)")
    errors.extend(verify_common_service_tokens(text))
    errors.extend(verify_private_unsafedata(game_dir, dist))
    for needle, label in (
        ("[fork_save] SaveGame result: parent", "parent fork decision"),
        ("[fork_save] parent: SaveGame deferred, waiting for child process", "deferred wait"),
        ("[fork_save] parent: child finished, running postsave", "child completion"),
        ("Serializing world: session/", "child world serialization"),
    ):
        require_contains(text, needle, label, errors)
    if not re.search(r"\[fork_save\] forked child (?:pid=\d+|\d+)", text):
        errors.append("missing real forked child pid log")
    require_contains(text, "[fork_save] child save complete, exiting", "child save exit log", errors)
    require_contains(text, "exited with status 0", "child exit status 0 log", errors)
    if "TOKEN SVC_POLL_STATUS status=running" not in text:
        errors.append("fork save poll never observed running status")
    if "TOKEN SVC_POLL_COMPLETED status=idle" not in text:
        errors.append("fork save poll never observed completion status")
    for token, fields in (
        ("SVC_FORK_SAVE_BEGIN", {"pre_poll": "idle"}),
        ("SVC_FORK_SAVE_CALLBACK", {"poll": "idle", "done": "true"}),
    ):
        parsed = parse_token_fields(text, token)
        if parsed is None:
            errors.append(f"missing {token}")
        else:
            for key, expected in fields.items():
                if parsed.get(key) != expected:
                    errors.append(f"{token} {key}={parsed.get(key)!r}, expected {expected!r}")
    ret = parse_token_fields(text, "SVC_FORK_SAVE_RETURN")
    if ret is None or ret.get("ok") != "true":
        errors.append(f"fork save trigger failed: {ret}")
    elif ret.get("poll") not in ("running", "idle"):
        errors.append(f"unexpected immediate poll status: {ret}")
    world_session = parse_token_fields(text, "SVC_WORLD_SESSION")
    if world_session is None or not world_session.get("id") or world_session.get("id") == "none":
        errors.append("missing world session identifier")
    else:
        session_id = world_session["id"]

    actual_session, snapshots = find_session_snapshots(persist_root, cluster)
    if actual_session is None:
        errors.append("save/session directory missing after fork save")
    elif session_id and actual_session != session_id:
        errors.append(f"save session {actual_session} != world session {session_id}")
    if not snapshots:
        errors.append("no snapshot files written by fork save")
    else:
        snapshot_path = snapshots[-1]
        raw = snapshot_path.read_bytes()
        if len(raw) < 1024:
            errors.append(f"snapshot too small: {snapshot_path} ({len(raw)} bytes)")
        elif b"local savedata" not in raw[:4096]:
            errors.append(f"snapshot not readable save data: {snapshot_path}")
        meta = snapshot_path.with_name(snapshot_path.name + ".meta")
        if not meta.is_file() or meta.stat().st_size == 0:
            errors.append(f"snapshot metadata missing or empty: {meta}")
    shardindex = persist_root / "DoNotStarveTogether" / cluster / "Master" / "save" / "shardindex"
    shardindex_time = shardindex.with_name("shardindex_time")
    if not shardindex.is_file() or shardindex.stat().st_size == 0:
        errors.append("shardindex missing after fork save")
    if not shardindex_time.is_file() or shardindex_time.stat().st_size == 0:
        errors.append("shardindex_time missing after fork save")

    if errors:
        print(f"[runner] {scenario}: FAIL ({len(errors)} errors)")
        for error in errors:
            print(f"  - {error}")
        return False

    # Reload the saved world in a fresh process with the same private persist root.
    write_overrides(shard_log, server_overrides(trigger_fork_save=False))
    reload_plan = evidence / "logs" / "launch_plans" / f"{scenario}_reload.launch_plan.json"
    write_launch_plan(
        reload_plan, scenario=f"{scenario}_reload",
        exe=game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
        cwd=game_dir / "bin64", argv=argv, env=env, staged_dist=dist,
    )
    run_preflight(preflight, reload_plan,
                  evidence / "logs" / "preflight" / f"{scenario}_reload.log")
    reload_errors: list[str] = []
    with ExitStack() as stack:
        stack.enter_context(injected_mod(game_dir, dist, MOD_FOLDER))
        stack.enter_context(injected_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(injected_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        reload = launch_server(
            argv=argv, cwd=game_dir / "bin64", env=env, log_files=log_files,
        )
        reload_code = -1
        try:
            ready = reload.wait_for("SVC_WORLD_READY", 240.0)
            if not ready:
                reload_errors.append("reloaded world never became ready")
        finally:
            reload_code = reload.stop(timeout=30.0)
            reload.write_log(evidence / "logs" / f"{scenario}_reload.log")
            if shard_log.is_file():
                shutil.copy2(shard_log, evidence / "logs" / f"{scenario}_reload.server_log.txt")
        reload_text = reload.logs.joined()
    if reload_code != 0:
        reload_errors.append(f"reload server exit code={reload_code} (expected 0)")
    if "[core.vm] signature + ReplaceLuaModule OK vm=luajit" not in reload_text:
        reload_errors.append("reload process did not replace the VM with LuaJIT")
    reload_errors.extend(verify_common_service_tokens(reload_text))
    loaded = re.search(r"Loading world: session/([^/\r\n]+)/(\S+)", reload_text)
    if loaded is None:
        reload_errors.append("reload process did not load a saved world (Loading world:)")
    else:
        if session_id and loaded.group(1) != session_id:
            reload_errors.append(
                f"reload loaded session {loaded.group(1)} != saved {session_id}"
            )
        loaded_snapshot = (persist_root / "DoNotStarveTogether" / cluster / "Master"
                           / "save" / "session" / loaded.group(1) / loaded.group(2))
        if not loaded_snapshot.is_file() or loaded_snapshot.stat().st_size == 0:
            reload_errors.append(
                f"reload referenced missing/empty snapshot: {loaded_snapshot}"
            )
        elif b"local savedata" not in loaded_snapshot.read_bytes()[:4096]:
            reload_errors.append(f"reload snapshot is not readable save data: {loaded_snapshot}")
        if snapshot_path is not None and loaded_snapshot not in snapshots:
            reload_errors.append(
                f"reload loaded snapshot outside saved set: {loaded.group(2)}"
            )
    reload_session = parse_token_fields(reload_text, "SVC_WORLD_SESSION")
    if reload_session is None or (session_id and reload_session.get("id") != session_id):
        reload_errors.append(f"reload world session mismatch: {reload_session} vs {session_id}")
    if reload_errors:
        print(f"[runner] {scenario}_reload: FAIL ({len(reload_errors)} errors)")
        for error in reload_errors:
            print(f"  - {error}")
        return False
    print(f"[runner] {scenario}: PASS exit={exit_code} reload_exit={reload_code} "
          f"session={session_id} snapshot={snapshot_path.name if snapshot_path else '?'}")
    return True


def resolve_args(args: argparse.Namespace) -> tuple[
        Path, Path, Path, Path, Path | None, Path | None, Path | None]:
    game_dir = args.game_dir.resolve()
    dist = args.dist_unpacked.resolve()
    evidence = args.evidence_root.resolve()
    state_root = args.state_root.resolve()
    if not game_dir.is_dir() or game_dir.is_symlink():
        raise SystemExit(f"game dir unavailable or symlink: {game_dir}")
    if not dist.is_dir() or dist.is_symlink():
        raise SystemExit(f"dist-unpacked unavailable or symlink: {dist}")
    if evidence.is_symlink():
        raise SystemExit(f"evidence root symlink: {evidence}")
    if state_root.is_symlink():
        raise SystemExit(f"state root symlink: {state_root}")
    evidence.mkdir(parents=True, exist_ok=True)
    state_root.mkdir(parents=True, exist_ok=True)
    preflight = args.preflight.resolve() if args.preflight else None
    if preflight is not None and not preflight.is_file():
        raise SystemExit(f"preflight script missing: {preflight}")
    steam_lib = args.steam_client_lib.resolve() if args.steam_client_lib else None
    if steam_lib is not None and not steam_lib.is_file():
        raise SystemExit(f"steam client library missing: {steam_lib}")
    steam_pid = args.steam_pid_file.resolve() if args.steam_pid_file else None
    if steam_pid is not None and not steam_pid.is_file():
        raise SystemExit(f"steam pid file missing: {steam_pid}")
    return game_dir, dist, evidence, state_root, preflight, steam_lib, steam_pid


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--game-dir", type=Path, required=True)
    ap.add_argument("--dist-unpacked", type=Path, required=True)
    ap.add_argument("--evidence-root", type=Path, required=True)
    ap.add_argument("--state-root", type=Path, required=True)
    ap.add_argument("--scenario", choices=("all",) + ALL_SCENARIOS, default="all")
    ap.add_argument("--preflight", type=Path, default=None)
    ap.add_argument("--steam-client-lib", type=Path, default=None,
                    help="read-only path to steamclient.so copied into the private HOME")
    ap.add_argument("--steam-pid-file", type=Path, default=None,
                    help="read-only path to the live Steam steam.pid copied into the private HOME")
    ap.add_argument("--display", default=None,
                    help="explicit X11 DISPLAY for the private client process")
    ap.add_argument("--xdg-runtime-dir", default=None)
    ap.add_argument("--log-level", default="info")
    args = ap.parse_args(argv)
    game_dir, source_dist, evidence, state_root, preflight, steam_lib, steam_pid = resolve_args(args)
    selected = ALL_SCENARIOS if args.scenario == "all" else (args.scenario,)
    failed: list[str] = []
    for scenario in selected:
        try:
            if scenario == "client_ping":
                ok = run_client_ping(
                    game_dir=game_dir, source_dist=source_dist,
                    state_root=state_root, evidence=evidence, preflight=preflight,
                    log_level=args.log_level, steam_client_lib=steam_lib,
                    steam_pid_file=steam_pid,
                    display=args.display, xdg_runtime_dir=args.xdg_runtime_dir,
                )
            else:
                ok = run_fork_save(
                    game_dir=game_dir, source_dist=source_dist,
                    state_root=state_root, evidence=evidence, preflight=preflight,
                    log_level=args.log_level,
                )
        except Exception as exc:
            import traceback
            traceback.print_exc()
            print(f"[runner] {scenario}: EXCEPTION {exc}")
            ok = False
        if not ok:
            failed.append(scenario)
    print(f"[runner] SUMMARY: {len(selected) - len(failed)}/{len(selected)} passed; failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
