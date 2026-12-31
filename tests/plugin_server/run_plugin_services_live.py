#!/usr/bin/env python3
"""Isolated server-only plugin service tests: external client ping + fork save.

No host Steam/Steam IPC and no client launch happens here.  ``client_ping``
starts a fresh offline-LAN dedicated server on fixed UDP 10999 (the DST
offline LAN-only range is 10998..11018), writes readiness JSON with a unique
non-sensitive ``run_id``, prints ``SVC_SERVER_READY port=<port> build=<version>``
and waits up to ``--join-timeout`` (default 1800s) for an independently
launched external client to connect.  It validates the same real player in both
``TheNet:GetClientTable`` and ``AllPlayers``, >=3 native/wrapper RTT samples
and error contrast server-side, then prints only per-table SHA-256 userid
summaries (``run_id:userid``, UTF-8, no newline), ``SVC_PING_STABLE`` /
``SVC_PING_ERROR_CONTRAST`` and keeps the server alive for ``--exit-grace``
(default 60s) so the external client can leave normally.  Raw userid values
stay only in local raw server evidence; messages report hashes.  External
client evidence is paired separately and absence is never reported as a pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import time
from contextlib import ExitStack
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
for _path in (TESTS_DIR, SELF):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from harness.cluster import write_offline_cluster  # noqa: E402
from isolation import (  # noqa: E402
    IsolationError,
    _raw_abs_no_symlinks,
    require_sandbox_roots,
    safe_clear_unsafedata,
    safe_copy_file,
    safe_copy_tree_no_links,
    safe_mkdir,
    safe_reset_dir,
    safe_unlink,
    safe_write_text,
    scan_tree_no_links,
    stage_private_mod,
)
from live_support import (  # noqa: E402
    build_env,
    check_maps,
    launch_server,
    parse_kv,
    run_preflight,
    verify_normal_mod_globals,
    verify_private_unsafedata,
    verify_vm_replacement,
    write_launch_plan,
)

MOD_FOLDER = "workshop-3444078585"
PROBE_SERVICE = SELF / "service_probe"
PROBE_STOCK = SELF / "probe_mod"
ALL_SCENARIOS = ("client_ping", "fork_save")
LAN_PORT_MIN = 10998
LAN_PORT_MAX = 11018
DEFAULT_FIXED_PORT = 10999


def free_lan_udp_port() -> int:
    """Pick a bindable UDP port in DST's offline LAN-only range."""
    for port in range(LAN_PORT_MIN, LAN_PORT_MAX + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.bind(("0.0.0.0", port))
            except OSError:
                continue
            return port
    raise IsolationError(
        f"no free UDP port in offline LAN range [{LAN_PORT_MIN}, {LAN_PORT_MAX}]"
    )


def userid_summary_hash(run_id: str, userid: str) -> str:
    payload = f"{run_id}:{userid}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def parse_actual_lan_port(text: str) -> int | None:
    matches = re.findall(r"Lan Server Started on port:\s*(\d+)", text)
    if not matches:
        return None
    return int(matches[-1])


def _process_socket_inodes(pid: int) -> set[str]:
    inodes: set[str] = set()
    fd_dir = Path(f"/proc/{pid}/fd")
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[len("socket:["):-1])
    return inodes


def process_has_udp_port(pid: int, port: int, timeout: float = 10.0) -> bool:
    """Verify the server process owns a UDP socket bound to ``port``."""
    port_hex = f"{port:04X}"
    deadline = time.monotonic() + timeout
    while True:
        try:
            inodes = _process_socket_inodes(pid)
            for table in ("udp", "udp6"):
                path = Path(f"/proc/{pid}/net/{table}")
                if not path.is_file():
                    continue
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                    fields = line.split()
                    if len(fields) < 10:
                        continue
                    local = fields[1]
                    local_port = local.rsplit(":", 1)[-1].upper()
                    if local_port == port_hex and fields[9] in inodes:
                        return True
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def prepare_dist(source_dist: Path, work_root: Path, scenario: str,
                 evidence_root: Path) -> Path:
    dist = work_root / "dists" / scenario
    safe_copy_tree_no_links(source_dist, dist, evidence_root, f"dist {scenario}")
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


def write_overrides(shard_log: Path, content: str, state_root: Path) -> None:
    safe_write_text(shard_log.parent / "modoverrides.lua", state_root, "state",
                    content, "shard modoverrides")
    safe_write_text(shard_log.parent.parent / "modoverrides.lua", state_root, "state",
                    content, "cluster modoverrides")


def clean_stale_server_logs(game_dir: Path) -> None:
    for path in (game_dir / "bin64").glob("DontStarveInjector_server*.log"):
        safe_unlink(path, game_dir, "game", "stale injector server log")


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


def prepare_server_scenario(
    *,
    scenario: str,
    game_dir: Path,
    source_dist: Path,
    state_root: Path,
    evidence: Path,
    port: int,
    cluster: str,
    trigger_fork_save: bool,
    log_level: str,
    fixed_port: bool,
) -> dict:
    work_root = evidence / "work"
    safe_mkdir(work_root, evidence, "evidence", "work root")
    dist = prepare_dist(source_dist, work_root, scenario, evidence)
    server_state = state_root / scenario / "server"
    safe_reset_dir(server_state, state_root, "state", f"state {scenario}")
    server_root = server_state / "klei-root"
    home = server_state / "home"
    tmp = server_state / "tmp"
    for path in (server_root, home, tmp):
        safe_mkdir(path, state_root, "state", f"state {scenario} dir")
    safe_clear_unsafedata(game_dir)
    clean_stale_server_logs(game_dir)
    persist_root = server_root / "persist"
    safe_mkdir(persist_root, state_root, "state", "persist root")
    actual_port = port if fixed_port else free_lan_udp_port()
    shard_log = write_offline_cluster(persist_root, cluster, "Master", actual_port)
    cluster_ini = shard_log.parent.parent / "cluster.ini"
    safe_write_text(
        cluster_ini, state_root, "state",
        cluster_ini.read_text(encoding="utf-8").replace(
            "pause_when_empty = true", "pause_when_empty = false"),
        "cluster.ini",
    )
    cluster_text = cluster_ini.read_text(encoding="utf-8")
    if "offline_server = true" not in cluster_text:
        raise IsolationError(f"cluster.ini is not offline LAN only: {cluster_ini}")
    write_overrides(shard_log, server_overrides(trigger_fork_save=trigger_fork_save),
                    state_root)
    ugc_root = server_state / "ugc"
    safe_mkdir(ugc_root / "content" / "322330", state_root, "state", "private ugc content")
    scan_tree_no_links(persist_root, "fresh persist config")
    env, argv = server_env_and_argv(
        game_dir=game_dir, dist=dist, scenario_root=server_root, home=home, tmp=tmp,
        persist_root=persist_root, cluster=cluster, ugc_root=ugc_root,
        log_level=log_level,
    )
    return {
        "dist": dist,
        "state": server_state,
        "persist_root": persist_root,
        "shard_log": shard_log,
        "argv": argv,
        "env": env,
        "ugc_root": ugc_root,
        "port": actual_port,
        "cluster": cluster,
    }


def gate_launch(info: dict, *, scenario: str, game_dir: Path, evidence: Path,
                state_root: Path, protected_snapshot: Path) -> None:
    plan_path = evidence / "logs" / "launch_plans" / f"{scenario}.launch_plan.json"
    write_launch_plan(
        plan_path, scenario=scenario,
        exe=game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
        cwd=game_dir / "bin64", argv=info["argv"], env=info["env"],
        staged_dist=info["dist"], game_dir=game_dir, evidence_root=evidence,
        state_root=state_root,
    )
    preflight_log = evidence / "logs" / "preflight" / f"{scenario}.log"
    run_preflight(plan_path, preflight_log, evidence, protected_snapshot)
    info["plan_path"] = plan_path
    info["preflight_log"] = preflight_log


def require_fixed_udp_port(port: int) -> None:
    if not LAN_PORT_MIN <= port <= LAN_PORT_MAX:
        raise IsolationError(
            f"fixed port {port} is outside DST offline LAN range "
            f"[{LAN_PORT_MIN}, {LAN_PORT_MAX}] (no fallback)"
        )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("0.0.0.0", port))
        except OSError as exc:
            raise IsolationError(
                f"fixed port {port} is unavailable (no fallback): {exc}"
            ) from exc


def capture_maps(server, maps_path: Path, evidence: Path) -> str:
    text = Path(f"/proc/{server.pid}/maps").read_text(encoding="utf-8")
    safe_write_text(maps_path, evidence, "evidence", text, "proc maps")
    return text


def verify_client_ping_evidence(text: str, *, player: dict | None,
                                sources: dict | None, stable: dict | None,
                                contrast: dict | None, maps_text: str,
                                info: dict, game_dir: Path) -> list[str]:
    errors: list[str] = []
    if player is None or not player.get("userid"):
        errors.append("missing SVC_PLAYER_VALID with userid")
    if sources is None:
        errors.append("missing SVC_PLAYER_SOURCES (clienttable/allplayers)")
    else:
        client_table = sources.get("clienttable", "")
        all_players = sources.get("allplayers", "")
        if not client_table or not all_players:
            errors.append("missing exact userid from clienttable or AllPlayers")
        elif client_table != all_players:
            errors.append("clienttable userid != AllPlayers userid")
        if sources.get("matched") != "true":
            errors.append(f"SVC_PLAYER_SOURCES matched={sources.get('matched')!r}")
        if player is not None and client_table != player.get("userid"):
            errors.append("clienttable userid != SVC_PLAYER_VALID userid")
    ping_lines = re.findall(
        r"TOKEN SVC_PING_VALID userid=(\S+) native=(-?\d+) wrapper=(-?\d+) sample=(\d+)",
        text,
    )
    if len(ping_lines) < 3:
        errors.append(f"too few valid ping samples: {len(ping_lines)}")
    for userid, native_s, wrapper_s, _sample_s in ping_lines:
        native = int(native_s)
        wrapper = int(wrapper_s)
        if native < 0 or native > 60000:
            errors.append(f"valid ping out of range: {native} ms")
        if wrapper != native:
            errors.append(f"wrapper GetClientPing {wrapper} != native {native}")
        if player is not None and userid != player.get("userid"):
            errors.append("ping sample userid != player userid")
    if stable is None:
        errors.append("missing SVC_PING_STABLE")
    else:
        try:
            samples = int(stable.get("samples", "0"))
            low = int(stable.get("min", "-1"))
            high = int(stable.get("max", "-1"))
            if samples < 3 or low < 0 or high < low or high > 60000:
                errors.append("bad SVC_PING_STABLE sample range/count")
            if player is not None and stable.get("userid") != player.get("userid"):
                errors.append("SVC_PING_STABLE userid mismatch")
        except ValueError:
            errors.append("non-integer SVC_PING_STABLE")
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
    if "[net.stats] client=" not in text:
        errors.append("network.stats never announced a client RTT")
    if not maps_text:
        errors.append("proc maps not captured for client_ping")
    else:
        errors.extend(check_maps(
            maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    return errors


def run_client_ping(
    *, game_dir: Path, source_dist: Path, state_root: Path, evidence: Path,
    protected_snapshot: Path, log_level: str, port: int, join_timeout: float,
    exit_grace: float,
) -> bool:
    scenario = "client_ping"
    run_id = "run_" + secrets.token_hex(8)
    print(f"[runner] ===== {scenario} (server-only external client join; port={port} "
          f"run_id={run_id}) =====", flush=True)
    try:
        require_fixed_udp_port(port)
        info = prepare_server_scenario(
            scenario=scenario, game_dir=game_dir, source_dist=source_dist,
            state_root=state_root, evidence=evidence, port=port, cluster="LiveClientPing",
            trigger_fork_save=False, log_level=log_level, fixed_port=True,
        )
    except (IsolationError, OSError, ValueError) as exc:
        print(f"[runner] {scenario}: FAIL setup refused: {exc}", flush=True)
        return False
    errors: list[str] = []
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    ready_path = evidence / "logs" / f"{scenario}_server_ready.json"
    result_path = evidence / "logs" / f"{scenario}_result.json"
    for path in (maps_path, ready_path, result_path):
        if os.path.lexists(path):
            safe_unlink(path, evidence, "evidence", "stale result file")
    version_path = game_dir / "version.txt"
    version_checked = _raw_abs_no_symlinks(version_path, "game version.txt")
    if not version_checked.is_file() or version_checked.is_symlink():
        print(f"[runner] {scenario}: FAIL game version file missing: {version_path}")
        return False
    build = version_checked.read_text(encoding="utf-8", errors="replace").strip()
    if not build.isdigit():
        print(f"[runner] {scenario}: FAIL non-numeric game version: {build!r}")
        return False
    maps_text = ""
    player = stable = contrast = sources = None
    server_code = -1
    ready_printed = False
    hashes: dict[str, str] = {}
    summary: dict = {
        "schema": 1,
        "scenario": scenario,
        "run_id": run_id,
        "port": info["port"],
        "build": build,
        "cluster": info["cluster"],
        "fresh_world": True,
        "offline_lan_only": True,
        "external_client_evidence_paired": False,
        "server_side_passed": False,
    }
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(stage_private_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(stage_private_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        gate_launch(info, scenario=scenario, game_dir=game_dir, evidence=evidence,
                    state_root=state_root, protected_snapshot=protected_snapshot)
        server = launch_server(argv=info["argv"], cwd=game_dir / "bin64",
                               env=info["env"])
        try:
            if not server.wait_for("SVC_WORLD_READY", 240.0):
                errors.append("dedicated server never became world ready")
            elif not server.wait_for("Telling Client our new session identifier", 60.0):
                errors.append("dedicated server never reached client-connectable session")
            elif not server.wait_for("Lan Server Started on port", 60.0):
                errors.append("dedicated server never announced actual LAN port")
            else:
                server.logs.poll_files()
                current = server.logs.joined()
                actual_port = parse_actual_lan_port(current)
                if actual_port is None:
                    errors.append("missing actual LAN server port in server log")
                elif actual_port != info["port"]:
                    errors.append(
                        f"actual LAN server port mismatch: requested={info['port']} "
                        f"actual={actual_port}"
                    )
                elif not process_has_udp_port(server.pid, info["port"], 10.0):
                    errors.append(
                        f"server process owns no UDP socket bound to port {info['port']}"
                    )
                else:
                    deadline_epoch = time.time() + join_timeout
                    deadline_utc = time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(deadline_epoch))
                    readiness = {
                        "schema": 2,
                        "status": "ready",
                        "scenario": scenario,
                        "run_id": run_id,
                        "port": info["port"],
                        "actual_log_port": actual_port,
                        "process_udp_verified": True,
                        "fresh_world": True,
                        "build": build,
                        "cluster": info["cluster"],
                        "offline_lan_only": True,
                        "server_pid": server.pid,
                        "join_timeout_seconds": join_timeout,
                        "join_deadline_utc": deadline_utc,
                    }
                    safe_write_text(ready_path, evidence, "evidence",
                                    json.dumps(readiness, indent=2, sort_keys=True) + "\n",
                                    "server readiness")
                    print(f"SVC_RUN_ID run_id={run_id}", flush=True)
                    print(f"SVC_SERVER_READY port={info['port']} build={build}", flush=True)
                    print(f"[client_ping] offline LAN ready; join_timeout={join_timeout:.0f}s "
                          f"deadline={deadline_utc} run_id={run_id}", flush=True)
                    ready_printed = True
                    summary["actual_log_port"] = actual_port
                    summary["process_udp_verified"] = True
                    try:
                        maps_text = capture_maps(server, maps_path, evidence)
                    except OSError as exc:
                        errors.append(f"maps capture failed: {exc}")
                    if not server.wait_for("TOKEN SVC_PING_STABLE", join_timeout):
                        errors.append(
                            f"external client join timed out after {join_timeout:.0f}s "
                            f"(port={info['port']} build={build})"
                        )
                    else:
                        server.wait_for("TOKEN SVC_PING_ERROR_CONTRAST", 15.0)
                        server.logs.poll_files()
                        live_text = server.logs.joined()
                        live_sources = parse_token_fields(live_text, "SVC_PLAYER_SOURCES")
                        live_stable = parse_token_fields(live_text, "SVC_PING_STABLE")
                        live_contrast = parse_token_fields(live_text, "SVC_PING_ERROR_CONTRAST")
                        if live_sources:
                            client_table = live_sources.get("clienttable", "")
                            all_players = live_sources.get("allplayers", "")
                            if client_table and all_players and client_table == all_players:
                                client_hash = userid_summary_hash(run_id, client_table)
                                all_hash = userid_summary_hash(run_id, all_players)
                                hashes = {
                                    "userid_sha256": client_hash,
                                    "clienttable_userid_sha256": client_hash,
                                    "allplayers_userid_sha256": all_hash,
                                }
                                summary["hashes"] = hashes
                                print(
                                    f"SVC_USERID_HASH run_id={run_id} "
                                    f"clienttable={hashes['clienttable_userid_sha256']} "
                                    f"allplayers={hashes['allplayers_userid_sha256']} "
                                    "matched=true",
                                    flush=True,
                                )
                        if live_stable:
                            print(
                                "SVC_PING_STABLE "
                                f"userid_hash={hashes.get('userid_sha256', 'unavailable')} "
                                f"min={live_stable.get('min')} max={live_stable.get('max')} "
                                f"samples={live_stable.get('samples')}",
                                flush=True,
                            )
                        if live_contrast:
                            contrast_keys = (
                                "native_empty", "native_unknown", "wrapper_empty",
                                "wrapper_nil", "ok",
                            )
                            print(
                                "SVC_PING_ERROR_CONTRAST "
                                + " ".join(
                                    f"{key}={live_contrast.get(key)}" for key in contrast_keys
                                ),
                                flush=True,
                            )
                        print(f"[client_ping] holding {exit_grace:.0f}s for external client exit",
                              flush=True)
                        grace_deadline = time.monotonic() + exit_grace
                        while time.monotonic() < grace_deadline:
                            if not server.alive():
                                errors.append("server died during external client exit grace")
                                break
                            time.sleep(1.0)
        finally:
            server_code = server.stop(timeout=30.0)
            server.logs.poll_files()
            text = server.logs.joined()
            safe_write_text(evidence / "logs" / f"{scenario}.log", evidence,
                            "evidence", text + "\n", "server log")
            if info["shard_log"].is_file():
                safe_copy_file(info["shard_log"],
                               evidence / "logs" / f"{scenario}.server_log.txt",
                               evidence, "evidence", "shard log")
            for log_path in (game_dir / "bin64").glob("DontStarveInjector_server*.log"):
                safe_copy_file(log_path,
                               evidence / "logs" / f"{scenario}.{log_path.name}",
                               evidence, "evidence", "injector log")
            if not maps_text and os.path.lexists(maps_path):
                maps_text = maps_path.read_text(encoding="utf-8")

    if server_code != 0:
        errors.append(f"server exit code={server_code} (expected 0)")
    errors.extend(verify_common_service_tokens(text))
    errors.extend(verify_private_unsafedata(game_dir, info["dist"]))
    player = parse_token_fields(text, "SVC_PLAYER_VALID")
    sources = parse_token_fields(text, "SVC_PLAYER_SOURCES")
    stable = parse_token_fields(text, "SVC_PING_STABLE")
    contrast = parse_token_fields(text, "SVC_PING_ERROR_CONTRAST")
    if not ready_printed:
        errors.append("SVC_SERVER_READY was not reached")
    errors.extend(verify_client_ping_evidence(
        text, player=player, sources=sources, stable=stable, contrast=contrast,
        maps_text=maps_text, info=info, game_dir=game_dir,
    ))
    if sources:
        client_table = sources.get("clienttable", "")
        all_players = sources.get("allplayers", "")
        if client_table and all_players and client_table == all_players:
            client_hash = userid_summary_hash(run_id, client_table)
            all_hash = userid_summary_hash(run_id, all_players)
            hashes = {
                "userid_sha256": client_hash,
                "clienttable_userid_sha256": client_hash,
                "allplayers_userid_sha256": all_hash,
            }
    summary.update({
        "ready_printed": ready_printed,
        "server_exit_code": server_code,
        "server_side_passed": not errors,
        "external_client_evidence_paired": False,
        "hashes": hashes,
        "ping_samples": len(re.findall(
            r"TOKEN SVC_PING_VALID userid=\S+ native=-?\d+ wrapper=-?\d+ sample=\d+",
            text,
        )),
        "stable_samples": stable.get("samples") if stable else None,
        "stable_min": stable.get("min") if stable else None,
        "stable_max": stable.get("max") if stable else None,
        "contrast_ok": contrast.get("ok") if contrast else None,
        "errors": list(errors),
    })
    safe_write_text(result_path, evidence, "evidence",
                    json.dumps(summary, indent=2, sort_keys=True) + "\n",
                    "client ping result")
    if errors:
        print(f"[runner] {scenario}: FAIL ({len(errors)} errors)")
        for error in errors:
            print(f"  - {error}")
        if not stable:
            print(f"[runner] {scenario}: external client evidence NOT paired; "
                  "do not report client_ping as passed", flush=True)
        return False
    print(f"[runner] {scenario}: PASS server_side=true external_client_evidence=separate "
          f"exit={server_code} port={info['port']} build={build} run_id={run_id} "
          f"userid_sha256={hashes.get('userid_sha256', 'unavailable')}", flush=True)
    return True


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fork_save_bundle_paths(persist_root: Path, cluster: str,
                           session_id: str, snapshot_name: str) -> dict[str, Path]:
    save = persist_root / "DoNotStarveTogether" / cluster / "Master" / "save"
    session_dir = save / "session" / session_id
    return {
        "snapshot": session_dir / snapshot_name,
        "meta": session_dir / f"{snapshot_name}.meta",
        "shardindex": save / "shardindex",
        "shardindex_time": save / "shardindex_time",
    }


def read_fork_save_bundle(persist_root: Path, cluster: str, session_id: str,
                          snapshot_name: str) -> tuple[dict[str, dict], list[str]]:
    errors: list[str] = []
    bundle: dict[str, dict] = {}
    if (not session_id or not snapshot_name
            or session_id in (".", "..") or snapshot_name in (".", "..")
            or "/" in snapshot_name or "\\" in snapshot_name):
        return bundle, ["invalid bound fork-save session/snapshot name"]
    paths = fork_save_bundle_paths(persist_root, cluster, session_id, snapshot_name)
    for label, path in paths.items():
        if not path.is_file() or path.is_symlink():
            errors.append(f"fork-save {label} missing or symlink: {path}")
            continue
        raw = path.read_bytes()
        if not raw:
            errors.append(f"fork-save {label} empty: {path}")
            continue
        if label == "snapshot":
            if len(raw) < 1024:
                errors.append(f"fork-save snapshot too small: {path} ({len(raw)} bytes)")
            elif b"local savedata" not in raw[:4096]:
                errors.append(f"fork-save snapshot not readable save data: {path}")
        elif label in ("meta", "shardindex", "shardindex_time") and len(raw) == 0:
            errors.append(f"fork-save {label} empty: {path}")
        bundle[label] = {
            "path": str(path),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return bundle, errors


def copy_persist_tree_no_links(source_root: Path, dest_root: Path,
                               evidence: Path) -> tuple[dict, list[str]]:
    """Preserve the private persist tree while the first server is alive."""
    errors: list[str] = []
    manifest: dict[str, dict] = {}
    try:
        scan_tree_no_links(source_root, "fork-save persist source")
        safe_reset_dir(dest_root, evidence, "evidence", "preserved fork-save persist")
        for path in sorted(source_root.rglob("*")):
            rel = path.relative_to(source_root)
            target = dest_root / rel
            if path.is_dir():
                safe_mkdir(target, evidence, "evidence", "preserved persist dir")
            elif path.is_file():
                safe_copy_file(path, target, evidence, "evidence",
                               "preserved persist file")
                raw = target.read_bytes()
                manifest[rel.as_posix()] = {
                    "size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            else:
                errors.append(f"preserved persist special entry: {path}")
        scan_tree_no_links(dest_root, "preserved fork-save persist")
    except (IsolationError, OSError, ValueError) as exc:
        errors.append(f"preserving private persist tree failed: {exc}")
    return manifest, errors


def restore_persist_tree_no_links(preserved_root: Path, target_root: Path,
                                  evidence: Path, state_root: Path) -> list[str]:
    """Restore the preserved private persist tree before reloading."""
    errors: list[str] = []
    try:
        scan_tree_no_links(preserved_root, "preserved fork-save persist")
        safe_reset_dir(target_root, state_root, "state", "restore fork-save persist")
        for path in sorted(preserved_root.rglob("*")):
            rel = path.relative_to(preserved_root)
            target = target_root / rel
            if path.is_dir():
                safe_mkdir(target, state_root, "state", "restored persist dir")
            elif path.is_file():
                safe_copy_file(path, target, state_root, "state",
                               "restored persist file")
            else:
                errors.append(f"preserved persist special entry: {path}")
        scan_tree_no_links(target_root, "restored fork-save persist")
    except (IsolationError, OSError, ValueError) as exc:
        errors.append(f"restoring private persist tree failed: {exc}")
    return errors


def analyze_fork_save_window(text: str) -> tuple[dict, list[str]]:
    """Bind exactly one session/snapshot from BEGIN..CALLBACK and prove order."""
    errors: list[str] = []
    result: dict = {}
    begins = list(re.finditer(r"TOKEN SVC_FORK_SAVE_BEGIN(?![A-Za-z0-9_])", text))
    callbacks = list(re.finditer(r"TOKEN SVC_FORK_SAVE_CALLBACK(?![A-Za-z0-9_])", text))
    if len(begins) != 1:
        errors.append(f"expected exactly one SVC_FORK_SAVE_BEGIN, got {len(begins)}")
    if len(callbacks) != 1:
        errors.append(f"expected exactly one SVC_FORK_SAVE_CALLBACK, got {len(callbacks)}")
    if errors:
        return result, errors
    begin, callback = begins[0], callbacks[0]
    if begin.start() >= callback.start():
        return result, ["SVC_FORK_SAVE_BEGIN did not precede SVC_FORK_SAVE_CALLBACK"]
    window = text[begin.end():callback.start()]
    result["window"] = window
    result["begin_pos"] = begin.start()
    result["callback_pos"] = callback.start()
    event_positions = {
        "begin": begin.start(),
        "callback": callback.start(),
    }
    serializations = re.findall(
        r"Serializing world: session/([^/\r\n\s]+)/([^\s/\r\n]+)", window)
    if len(serializations) != 1:
        errors.append(
            "expected exactly one Serializing world between BEGIN and CALLBACK, "
            f"got {serializations!r}")
        return result, errors
    session_id, snapshot_name = serializations[0]
    if snapshot_name in (".", ".."):
        return result, [f"unsafe fork-save snapshot name: {snapshot_name!r}"]
    result["session"] = session_id
    result["snapshot"] = snapshot_name
    ser_match = re.search(
        r"Serializing world: session/" + re.escape(session_id) + "/"
        + re.escape(snapshot_name), window)
    if ser_match is None:
        errors.append("bound Serializing world line disappeared from window")
    else:
        event_positions["serializing"] = begin.end() + ser_match.start()
    required_events = (
        ("forked_child", r"\[fork_save\] forked child (?:pid=)?(\d+) for save", "forked child pid log"),
        ("child_save_complete", r"\[fork_save\] child save complete, exiting", "child save complete"),
        ("child_exit", r"\[fork_save\] child (\d+) exited with status 0", "child exit status 0"),
        ("parent_finished", r"\[fork_save\] parent: child finished, running postsave",
         "parent child finished"),
    )
    child_pid = None
    exit_pid = None
    for key, pattern, label in required_events:
        matches = list(re.finditer(pattern, window))
        if not matches:
            errors.append(f"missing {label} in BEGIN..CALLBACK window")
            continue
        match = matches[-1]
        event_positions[key] = begin.end() + match.start()
        if key == "forked_child":
            if len(matches) != 1:
                errors.append(f"expected one forked child log, got {len(matches)}")
            child_pid = match.group(1)
        elif key == "child_exit":
            if len(matches) != 1:
                errors.append(f"expected one child exit log, got {len(matches)}")
            exit_pid = match.group(1)
    if child_pid is not None and exit_pid is not None and child_pid != exit_pid:
        errors.append(
            f"forked child pid {child_pid} != exited child pid {exit_pid} (same PID required)")
    result["child_pid"] = child_pid
    poll_running = list(re.finditer(r"TOKEN SVC_POLL_STATUS status=running", window))
    poll_idle = list(re.finditer(r"TOKEN SVC_POLL_STATUS status=idle", window))
    poll_completed = list(re.finditer(r"TOKEN SVC_POLL_COMPLETED status=idle", window))
    if not poll_running:
        errors.append("poll never observed running status in BEGIN..CALLBACK window")
    else:
        event_positions["poll_running"] = begin.end() + poll_running[-1].start()
    if not poll_idle:
        errors.append("poll never observed idle status in BEGIN..CALLBACK window")
    else:
        event_positions["poll_idle"] = begin.end() + poll_idle[-1].start()
    if len(poll_completed) != 1:
        errors.append(
            f"expected exactly one SVC_POLL_COMPLETED status=idle, got {len(poll_completed)}")
    else:
        event_positions["poll_completed"] = begin.end() + poll_completed[0].start()
    return_token = re.search(r"TOKEN SVC_FORK_SAVE_RETURN ok=true poll=running", window)
    if return_token is None:
        errors.append("missing SVC_FORK_SAVE_RETURN ok=true poll=running in window")
    else:
        event_positions["return"] = begin.end() + return_token.start()
    checks = (
        ("forked_child", "serializing"),
        ("serializing", "child_save_complete"),
        ("forked_child", "child_exit"),
        ("child_exit", "parent_finished"),
        ("poll_running", "poll_idle"),
        ("poll_idle", "poll_completed"),
        ("forked_child", "poll_running"),
    )
    for left, right in checks:
        if left in event_positions and right in event_positions \
                and event_positions[left] >= event_positions[right]:
            errors.append(f"fork-save event order violation: {left} must precede {right}")
    result["event_positions"] = event_positions
    result["poll_running_count"] = len(poll_running)
    result["poll_idle_count"] = len(poll_idle)
    result["poll_completed_count"] = len(poll_completed)
    return result, errors


def verify_reload_loaded_world(
    text: str, *, persist_root: Path, cluster: str,
    expected_session: str, expected_snapshot: str,
    expected_snapshot_sha256: str,
) -> tuple[dict, list[str]]:
    errors: list[str] = []
    loaded = list(re.finditer(r"Loading world: session/([^/\r\n\s]+)/([^\s/\r\n]+)", text))
    if len(loaded) != 1:
        errors.append(f"expected exactly one Loading world line, got {len(loaded)}")
        return {}, errors
    session_id = loaded[0].group(1)
    snapshot_name = loaded[0].group(2)
    result = {
        "session": session_id,
        "snapshot": snapshot_name,
        "snapshot_sha256": None,
    }
    if session_id != expected_session:
        errors.append(
            f"reload loaded session {session_id} != expected {expected_session}")
    if snapshot_name != expected_snapshot:
        errors.append(
            f"reload loaded snapshot {snapshot_name} != expected {expected_snapshot} "
            f"(same-session different snapshot is a failure)")
    if session_id == expected_session and snapshot_name == expected_snapshot:
        path = fork_save_bundle_paths(
            persist_root, cluster, session_id, snapshot_name)["snapshot"]
        if not path.is_file() or path.is_symlink():
            errors.append(f"reload loaded snapshot missing or symlink: {path}")
        else:
            raw = path.read_bytes()
            if len(raw) < 1024 or b"local savedata" not in raw[:4096]:
                errors.append(f"reload loaded snapshot not readable save data: {path}")
            digest = hashlib.sha256(raw).hexdigest()
            result["snapshot_sha256"] = digest
            if expected_snapshot_sha256 and digest != expected_snapshot_sha256:
                errors.append(
                    f"reload loaded snapshot SHA256 {digest} != original "
                    f"{expected_snapshot_sha256}")
    return result, errors


def run_fork_save(
    *, game_dir: Path, source_dist: Path, state_root: Path, evidence: Path,
    protected_snapshot: Path, log_level: str, base_port: int,
) -> bool:
    print("[runner] ===== fork_save =====", flush=True)
    scenario = "fork_save"
    try:
        info = prepare_server_scenario(
            scenario=scenario, game_dir=game_dir, source_dist=source_dist,
            state_root=state_root, evidence=evidence, port=base_port,
            cluster="LiveForkSave", trigger_fork_save=True, log_level=log_level,
            fixed_port=False,
        )
    except (IsolationError, OSError, ValueError) as exc:
        print(f"[runner] {scenario}: FAIL setup refused: {exc}", flush=True)
        return False
    persist_root = info["persist_root"]
    shard_log = info["shard_log"]
    errors: list[str] = []
    session_id: str | None = None
    snapshot_name: str | None = None
    bundle_hashes: dict[str, dict] = {}
    first_binding: dict = {}
    first_binding_errors: list[str] = []
    first_bundle_hashes: dict[str, dict] = {}
    first_bundle_errors: list[str] = []
    preserved_root = evidence / "logs" / f"{scenario}_persist_preserved"
    preserved_manifest: dict[str, dict] = {}
    preserved_errors: list[str] = []
    post_stop_hashes: dict[str, dict] = {}
    post_stop_changes: list[str] = []
    restored_hashes: dict[str, dict] = {}
    final_hashes: dict[str, dict] = {}
    final_changes: list[str] = []
    first_text = ""
    first_maps = ""
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    if os.path.lexists(maps_path):
        safe_unlink(maps_path, evidence, "evidence", "stale maps file")
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(stage_private_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(stage_private_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        gate_launch(info, scenario=scenario, game_dir=game_dir, evidence=evidence,
                    state_root=state_root, protected_snapshot=protected_snapshot)
        server = launch_server(argv=info["argv"], cwd=game_dir / "bin64",
                               env=info["env"])
        exit_code = -1
        try:
            if not server.wait_for("SVC_WORLD_READY", 240.0):
                errors.append("world never became ready")
            else:
                time.sleep(1.0)
                try:
                    first_maps = capture_maps(server, maps_path, evidence)
                except OSError as exc:
                    errors.append(f"first-run maps capture failed: {exc}")
                if not server.wait_for("TOKEN SVC_FORK_SAVE_CALLBACK", 90.0):
                    errors.append("fork save callback never completed")
                else:
                    time.sleep(1.0)
                    server.logs.poll_files()
                    first_text = server.logs.joined()
                    # Read the real bound snapshot/meta/index/hashes at async
                    # completion while this process is still alive.
                    first_binding, first_binding_errors = analyze_fork_save_window(first_text)
                    if first_binding.get("session") and first_binding.get("snapshot"):
                        first_bundle_hashes, first_bundle_errors = read_fork_save_bundle(
                            persist_root, info["cluster"],
                            first_binding["session"], first_binding["snapshot"],
                        )
                        preserved_manifest, preserved_errors = copy_persist_tree_no_links(
                            persist_root, preserved_root, evidence)
        finally:
            # Shutdown may write a newer snapshot/update indices; the preserved
            # copy captured at async completion is restored before reload.
            exit_code = server.stop(timeout=30.0, save=False)
            server.logs.poll_files()
            text = server.logs.joined()
            safe_write_text(evidence / "logs" / f"{scenario}.log", evidence,
                            "evidence", text + "\n", "server log")
            if shard_log.is_file():
                safe_copy_file(shard_log,
                               evidence / "logs" / f"{scenario}.server_log.txt",
                               evidence, "evidence", "shard log")
    if not first_text:
        first_text = text
    if exit_code != 0:
        errors.append(f"server exit code={exit_code} (expected 0)")
    errors.extend(verify_common_service_tokens(text))
    errors.extend(verify_private_unsafedata(game_dir, info["dist"]))
    if first_maps:
        errors.extend(check_maps(
            first_maps, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    for needle, label in (
        ("[fork_save] SaveGame result: parent", "parent fork decision"),
        ("[fork_save] parent: SaveGame deferred, waiting for child process", "deferred wait"),
        ("[fork_save] parent: child finished, running postsave", "child completion"),
        ("Serializing world: session/", "child world serialization"),
    ):
        require_contains(first_text, needle, label, errors)
    if not re.search(r"\[fork_save\] forked child (?:pid=\d+|\d+)", first_text):
        errors.append("missing real forked child pid log")
    require_contains(first_text, "[fork_save] child save complete, exiting",
                     "child save exit log", errors)
    require_contains(first_text, "exited with status 0", "child exit status 0 log", errors)
    if "TOKEN SVC_POLL_STATUS status=running" not in first_text:
        errors.append("fork save poll never observed running status")
    if "TOKEN SVC_POLL_COMPLETED status=idle" not in first_text:
        errors.append("fork save poll never observed completion status")
    for token, fields in (
        ("SVC_FORK_SAVE_BEGIN", {"pre_poll": "idle"}),
        ("SVC_FORK_SAVE_CALLBACK", {"poll": "idle", "done": "true"}),
    ):
        parsed = parse_token_fields(first_text, token)
        if parsed is None:
            errors.append(f"missing {token}")
        else:
            for key, expected in fields.items():
                if parsed.get(key) != expected:
                    errors.append(f"{token} {key}={parsed.get(key)!r}, expected {expected!r}")
    ret = parse_token_fields(first_text, "SVC_FORK_SAVE_RETURN")
    if ret is None or ret.get("ok") != "true":
        errors.append(f"fork save trigger failed: {ret}")
    elif ret.get("poll") not in ("running", "idle"):
        errors.append(f"unexpected immediate poll status: {ret}")
    world_session = parse_token_fields(first_text, "SVC_WORLD_SESSION")
    if world_session is None or not world_session.get("id") or world_session.get("id") == "none":
        errors.append("missing world session identifier")
    else:
        session_id = world_session["id"]
    errors.extend(first_binding_errors)
    binding = first_binding
    if binding.get("session"):
        if session_id and binding["session"] != session_id:
            errors.append(
                f"bound Serializing world session {binding['session']} != world session {session_id}")
        session_id = binding["session"]
        snapshot_name = binding.get("snapshot")
    errors.extend(first_bundle_errors)
    errors.extend(preserved_errors)
    bundle_hashes = first_bundle_hashes
    if session_id and snapshot_name:
        # Shutdown still runs DST's own main-process save (Shutdown -> SaveGame
        # with isshutdown), which may legitimately add a newer snapshot and
        # rewrite shardindex/shardindex_time. The preserved copy captured at
        # async completion is authoritative; record live changes, then restore
        # it before reload and require original bound hashes below.
        post_stop_hashes, post_stop_errors = read_fork_save_bundle(
            persist_root, info["cluster"], session_id, snapshot_name)
        if post_stop_errors:
            post_stop_changes.append("post_stop_unreadable")
        for key in ("snapshot", "meta", "shardindex", "shardindex_time"):
            if bundle_hashes.get(key, {}).get("sha256") != post_stop_hashes.get(key, {}).get("sha256"):
                post_stop_changes.append(key)
    if errors:
        print(f"[runner] {scenario}: FAIL ({len(errors)} errors)")
        for error in errors:
            print(f"  - {error}")
        return False

    # Reload the exact async fork-save snapshot. Restore the full private
    # persist tree preserved at async completion (shutdown may have written a
    # newer snapshot or updated shardindex) and verify the original hashes
    # before starting the reload process.
    restore_errors: list[str] = []
    if session_id and snapshot_name:
        restore_errors.extend(restore_persist_tree_no_links(
            preserved_root, persist_root, evidence, state_root))
        if not restore_errors:
            restored_hashes, restored_bundle_errors = read_fork_save_bundle(
                persist_root, info["cluster"], session_id, snapshot_name)
            restore_errors.extend(restored_bundle_errors)
            for key in ("snapshot", "meta", "shardindex", "shardindex_time"):
                if bundle_hashes.get(key, {}).get("sha256") != restored_hashes.get(key, {}).get("sha256"):
                    restore_errors.append(
                        f"restored fork-save {key} hash != original async snapshot")
    else:
        restore_errors.append("cannot restore persist without bound session/snapshot")
    if restore_errors:
        print(f"[runner] {scenario}: FAIL restore ({len(restore_errors)} errors)")
        for error in restore_errors:
            print(f"  - {error}")
        return False
    safe_clear_unsafedata(game_dir)
    clean_stale_server_logs(game_dir)
    if os.path.lexists(shard_log):
        safe_unlink(shard_log, state_root, "state", "stale fork-save server log")
    write_overrides(shard_log, server_overrides(trigger_fork_save=False), state_root)
    reload_errors: list[str] = []
    reload_maps_path = evidence / "logs" / f"{scenario}_reload_proc_maps.txt"
    if os.path.lexists(reload_maps_path):
        safe_unlink(reload_maps_path, evidence, "evidence", "stale reload maps")
    reload_maps = ""
    reload_ready_text = ""
    reload_loaded: dict = {}
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(stage_private_mod(game_dir, PROBE_SERVICE, "service_probe"))
        stack.enter_context(stage_private_mod(game_dir, PROBE_STOCK, "plugin_lg_probe"))
        gate_launch(info, scenario=f"{scenario}_reload", game_dir=game_dir,
                    evidence=evidence, state_root=state_root,
                    protected_snapshot=protected_snapshot)
        reload = launch_server(argv=info["argv"], cwd=game_dir / "bin64",
                               env=info["env"])
        reload_code = -1
        try:
            ready = reload.wait_for("SVC_WORLD_READY", 240.0)
            if not ready:
                reload_errors.append("reloaded world never became ready")
            else:
                if not reload.wait_for("SVC_WORLD_SESSION", 30.0):
                    reload_errors.append("reloaded world never emitted SVC_WORLD_SESSION")
                reload.logs.poll_files()
                reload_ready_text = reload.logs.joined()
                reload_loaded, load_errors = verify_reload_loaded_world(
                    reload_ready_text,
                    persist_root=persist_root,
                    cluster=info["cluster"],
                    expected_session=session_id or "",
                    expected_snapshot=snapshot_name or "",
                    expected_snapshot_sha256=bundle_hashes.get("snapshot", {}).get("sha256", ""),
                )
                reload_errors.extend(load_errors)
                try:
                    reload_maps = capture_maps(reload, reload_maps_path, evidence)
                except OSError as exc:
                    reload_errors.append(f"reload maps capture failed: {exc}")
        finally:
            reload_code = reload.stop(timeout=30.0, save=False)
            reload.logs.poll_files()
            reload_text = reload.logs.joined()
            safe_write_text(evidence / "logs" / f"{scenario}_reload.log", evidence,
                            "evidence", reload_text + "\n", "reload log")
            if shard_log.is_file():
                safe_copy_file(shard_log,
                               evidence / "logs" / f"{scenario}_reload.server_log.txt",
                               evidence, "evidence", "reload shard log")
    if reload_code != 0:
        reload_errors.append(f"reload server exit code={reload_code} (expected 0)")
    if "[core.vm] signature + ReplaceLuaModule OK vm=luajit" not in reload_text:
        reload_errors.append("reload process did not replace the VM with LuaJIT")
    reload_errors.extend(verify_common_service_tokens(reload_text))
    reload_errors.extend(verify_private_unsafedata(game_dir, info["dist"]))
    reload_session = parse_token_fields(reload_text, "SVC_WORLD_SESSION")
    if reload_session is None or (session_id and reload_session.get("id") != session_id):
        reload_errors.append(f"reload world session mismatch: {reload_session} vs {session_id}")
    if reload_maps:
        reload_errors.extend(check_maps(
            reload_maps, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    if session_id and snapshot_name and bundle_hashes:
        final_hashes, final_errors = read_fork_save_bundle(
            persist_root, info["cluster"], session_id, snapshot_name)
        # The reload may rewrite shardindex/shardindex_time at boot when
        # applying modoverrides (review NB4); record changes and only fail if
        # the bound snapshot or its metadata changed.
        for key in ("snapshot", "meta", "shardindex", "shardindex_time"):
            if bundle_hashes.get(key, {}).get("sha256") != final_hashes.get(key, {}).get("sha256"):
                final_changes.append(key)
        for key in ("snapshot", "meta"):
            if key in final_changes:
                reload_errors.append(
                    f"original fork-save {key} hash changed after reload shutdown")
    result = {
        "session": session_id,
        "snapshot": snapshot_name,
        "child_pid": binding.get("child_pid") if binding else None,
        "bundle_hashes": bundle_hashes,
        "preserved_persist_root": str(preserved_root),
        "preserved_persist_files": len(preserved_manifest),
        "post_stop_changes": post_stop_changes,
        "restored_bundle_hashes": restored_hashes,
        "final_bundle_hashes": final_hashes,
        "final_changes": final_changes,
        "reload_loaded": reload_loaded,
        "first_maps_captured": bool(first_maps),
        "reload_maps_captured": bool(reload_maps),
        "first_run_exit": exit_code,
        "reload_exit": reload_code,
        "errors": list(errors) + list(reload_errors),
        "passed": not errors and not reload_errors,
    }
    safe_write_text(evidence / "logs" / f"{scenario}_result.json", evidence,
                    "evidence", json.dumps(result, indent=2, sort_keys=True) + "\n",
                    "fork save result")
    if reload_errors:
        print(f"[runner] {scenario}_reload: FAIL ({len(reload_errors)} errors)")
        for error in reload_errors:
            print(f"  - {error}")
        return False
    print(f"[runner] {scenario}: PASS exit={exit_code} reload_exit={reload_code} "
          f"session={session_id} snapshot={snapshot_name}")
    return True


def resolve_args(args: argparse.Namespace) -> tuple[
        Path, Path, Path, Path, Path]:
    try:
        protected = _raw_abs_no_symlinks(args.protected_snapshot, "protected snapshot")
        if not protected.is_file() or protected.is_symlink():
            raise IsolationError(f"protected snapshot missing or symlink: {protected}")
        roots = require_sandbox_roots(args.game_dir, args.evidence_root, args.state_root)
        game_dir = roots["game"]
        evidence = roots["evidence"]
        state_root = roots["state"]
        dist = _raw_abs_no_symlinks(args.dist_unpacked, "dist-unpacked")
        canonical = Path(roots["markers"]["evidence"]["dist_root"])
        if dist != canonical:
            raise IsolationError(
                f"--dist-unpacked must be the initialized evidence dist_root {canonical}, got {dist}"
            )
        scan_tree_no_links(dist, "dist-unpacked")
        for required in ("libInjector.so", "plugins", "deps",
                         "bin64/linux/lib64/libInjector.so"):
            if not (dist / required).is_file() and not (dist / required).is_dir():
                raise IsolationError(f"dist-unpacked missing {required}: {dist}")
    except (IsolationError, KeyError, OSError) as exc:
        raise SystemExit(f"isolation refused: {exc}") from exc
    return game_dir, dist, evidence, state_root, protected


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--game-dir", type=Path, required=True)
    ap.add_argument("--dist-unpacked", type=Path, required=True)
    ap.add_argument("--evidence-root", type=Path, required=True)
    ap.add_argument("--state-root", type=Path, required=True)
    ap.add_argument("--protected-snapshot", type=Path, required=True)
    ap.add_argument("--scenario", choices=("all",) + ALL_SCENARIOS, default="all")
    ap.add_argument("--port", type=int, default=DEFAULT_FIXED_PORT,
                    help="fixed client_ping UDP port in DST offline LAN range "
                         f"[{LAN_PORT_MIN}, {LAN_PORT_MAX}]; conflict/mismatch fails with no fallback")
    ap.add_argument("--join-timeout", type=float, default=1800.0,
                    help="seconds to wait for the external client (client_ping)")
    ap.add_argument("--exit-grace", type=float, default=60.0,
                    help="seconds to keep the server alive after SVC_PING_STABLE")
    ap.add_argument("--log-level", default="info")
    args = ap.parse_args(argv)
    if not LAN_PORT_MIN <= args.port <= LAN_PORT_MAX:
        raise SystemExit(
            f"invalid --port {args.port}: DST offline LAN-only servers require "
            f"[{LAN_PORT_MIN}, {LAN_PORT_MAX}]"
        )
    if args.join_timeout <= 0:
        raise SystemExit("--join-timeout must be positive")
    if args.exit_grace < 0:
        raise SystemExit("--exit-grace must be nonnegative")
    game_dir, source_dist, evidence, state_root, protected_snapshot = resolve_args(args)
    selected = ALL_SCENARIOS if args.scenario == "all" else (args.scenario,)
    failed: list[str] = []
    for scenario in selected:
        try:
            if scenario == "client_ping":
                ok = run_client_ping(
                    game_dir=game_dir, source_dist=source_dist,
                    state_root=state_root, evidence=evidence,
                    protected_snapshot=protected_snapshot,
                    log_level=args.log_level, port=args.port,
                    join_timeout=args.join_timeout, exit_grace=args.exit_grace,
                )
            else:
                ok = run_fork_save(
                    game_dir=game_dir, source_dist=source_dist,
                    state_root=state_root, evidence=evidence,
                    protected_snapshot=protected_snapshot,
                    log_level=args.log_level, base_port=args.port,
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
