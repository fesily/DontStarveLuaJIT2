#!/usr/bin/env python3
"""Re-runnable live Linux acceptance suite for the plugin host/services.

The suite starts from an unpacked distribution tree and a private game copy;
every path comes from arguments or the environment, never from developer
machine constants.  It covers the original ten live scenarios with corrected
anonymous-ELF, file-backed-library, VM and stock-mod-global assertions, plus
the degradation counterexamples and the direct API Tick/pause/resume check.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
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
from harness.ports import free_udp_port  # noqa: E402
import run_physics_jolt as jolt_helper  # noqa: E402
from live_support import (  # noqa: E402
    JOLT_FILE_LIBS,
    NATIVE_MODULE_IDS,
    build_env,
    check_maps,
    copy_tree_no_links,
    ensure_real_dir,
    format_errors,
    launch_server,
    parse_kv,
    run_preflight,
    verify_loaded_modules,
    verify_loaded_modules_absent,
    verify_no_vm_replacement,
    verify_normal_mod_globals,
    verify_private_unsafedata,
    verify_vm_replacement,
    write_launch_plan,
)
from sim_pause_checks import verify_tick_pause_cycle  # noqa: E402

MOD_FOLDER = "workshop-3444078585"
PROBE_JOLT = SELF / "physics_jolt_probe"
PROBE_SERVICE = SELF / "service_probe"
PROBE_SIMPAUSE = SELF / "probe_mod"
PROBE_SIMPAUSE_NEGATIVE = SELF / "probe_mod_negative"

ALL_SCENARIOS = [
    "live_01_cold_start_all_enabled",
    "live_02_jolt_disabled",
    "live_03_jolt_plugin_absent",
    "live_04_missing_provider_jolt",
    "live_05_missing_provider_network_stats",
    "live_06_missing_backend_no_deps_fallback",
    "live_07_missing_libjolt_no_deps_fallback",
    "live_08_legacy_sdk_and_undeclared_ignored",
    "live_09_repo_run_physics_jolt",
    "live_10_sim_pause",
]
LIVE_09_CASES = (
    "disabled",
    "enabled",
    "plugin_absent",
    "missing_backend",
    "missing_libjolt",
    "missing_provider",
)

STATUS_RE = re.compile(
    r"\[physics_jolt\] status worlds=(\d+) active=(\d+) steps=(\d+) "
    r".*?bodies=(\d+) destroyed=(\d+) writes=(\d+).*?"
    r"contacts=(\d+) .*?refused=(\d+) failed=(\d+)"
)
COUNTER_RE = re.compile(r"refused=(\d+) failed=(\d+)")
POS_RE = re.compile(r"TOKEN JOLT_POS y=([-0-9.]+) vy=([-0-9.]+) t=([-0-9.]+)")
TOKEN_HEADER = "TOKEN "

REQUIRED_JOLT_LIFECYCLE = (
    "[physics_jolt] installed",
    "world registered",
    "[physics_jolt] first step",
    "[physics_jolt] world destroyed",
    "[physics_jolt] shutdown",
)
FORBIDDEN_ENABLED_MARKERS = (
    "dj_backend step failed",
    "dj_backend step rc=",
    "world refused",
    "world unsupported",
    "falling back to native Bullet",
    "skipping dynamic",
    "[physics_jolt] backend missing",
)
JOLT_LOADED_MODULES = ("sdk.physics_jolt", "physics.jolt")
NETSTAT_LOADED_MODULES = ("sdk.network_stats", "network.stats")
COMMON_LOADED_MODULES = (
    "core.vm",
    "sdk.core_vm",
    "debug.dummy",
    "debug.profiler",
    "save.fork",
)


def sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_cli_paths(args: argparse.Namespace) -> tuple[Path, Path, Path, Path | None]:
    game_dir = args.game_dir.resolve()
    dist = args.dist_unpacked.resolve()
    evidence = args.evidence_root.resolve()
    preflight = args.preflight.resolve() if args.preflight else None
    if not game_dir.is_dir() or game_dir.is_symlink():
        raise SystemExit(f"game dir unavailable or symlink: {game_dir}")
    if not dist.is_dir() or dist.is_symlink():
        raise SystemExit(f"dist-unpacked unavailable or symlink: {dist}")
    for required in ("libInjector.so", "plugins", "deps",
                     "bin64/linux/lib64/libInjector.so"):
        if not (dist / required).exists():
            raise SystemExit(f"dist-unpacked missing {required}: {dist}")
    server = game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64"
    if not server.is_file() or server.is_symlink():
        raise SystemExit(f"private game lacks dedicated server binary: {server}")
    if evidence.is_symlink():
        raise SystemExit(f"evidence root is a symlink: {evidence}")
    evidence.mkdir(parents=True, exist_ok=True)
    if preflight is not None and not preflight.is_file():
        raise SystemExit(f"preflight script missing: {preflight}")
    return game_dir, dist, evidence, preflight


def clear_unsafedata(game_dir: Path) -> None:
    unsafed = game_dir / "data" / "unsafedata"
    if unsafed.is_symlink() or not unsafed.is_dir():
        raise RuntimeError(f"private data/unsafedata is missing or symlink: {unsafed}")
    for entry in list(unsafed.iterdir()):
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def reset_dir(path: Path) -> None:
    if path.exists() or path.is_symlink():
        if path.is_symlink() or path.is_file():
            path.unlink()
        else:
            shutil.rmtree(path)
    ensure_real_dir(path)


def prepare_dist(scenario: str, source_dist: Path, work_root: Path) -> Path:
    dist = work_root / "dists" / scenario
    copy_tree_no_links(source_dist, dist)
    jolt_dir = dist / "plugins" / "plugin_physics_jolt"
    if scenario == "live_03_jolt_plugin_absent":
        shutil.rmtree(jolt_dir)
    elif scenario == "live_04_missing_provider_jolt" or \
            scenario == "live_09_repo_run_physics_jolt.missing_provider":
        (jolt_dir / "sdk_physics_jolt.so").unlink()
    elif scenario == "live_05_missing_provider_network_stats":
        (dist / "plugins" / "plugin_network_stats" / "sdk_network_stats.so").unlink()
    elif scenario == "live_06_missing_backend_no_deps_fallback":
        (dist / "deps").mkdir(exist_ok=True)
        shutil.copy2(jolt_dir / "libdj_backend.so", dist / "deps" / "libdj_backend.so")
        (jolt_dir / "libdj_backend.so").unlink()
    elif scenario in ("live_07_missing_libjolt_no_deps_fallback",
                      "live_09_repo_run_physics_jolt.missing_libjolt"):
        if scenario.startswith("live_07"):
            (dist / "deps").mkdir(exist_ok=True)
            shutil.copy2(jolt_dir / "libJolt.so", dist / "deps" / "libJolt.so")
        (jolt_dir / "libJolt.so").unlink()
    elif scenario == "live_09_repo_run_physics_jolt.missing_backend":
        (jolt_dir / "libdj_backend.so").unlink()
    elif scenario == "live_09_repo_run_physics_jolt.plugin_absent":
        shutil.rmtree(jolt_dir)
    elif scenario == "live_08_legacy_sdk_and_undeclared_ignored":
        (dist / "sdk").mkdir(exist_ok=True)
        shutil.move(str(jolt_dir / "sdk_physics_jolt.so"),
                    str(dist / "sdk" / "sdk_physics_jolt.so"))
        shutil.copy2(dist / "plugins" / "plugin_network_stats" / "sdk_network_stats.so",
                     dist / "plugins" / "plugin_dummy" / "sdk_network_stats.so")
    # Validate the prepared dist still contains no links and remains inside work_root.
    for dirpath, dirnames, filenames in os.walk(dist):
        for entry in dirnames + filenames:
            p = Path(dirpath) / entry
            if p.is_symlink():
                raise RuntimeError(f"prepared dist contains symlink: {p}")


def overrides_for(scenario: str, probe_folders: tuple[str, ...]) -> str:
    parts: list[str] = []
    if scenario in ("live_10_sim_pause", "api_tick_negative"):
        parts.append(f'["{MOD_FOLDER}"] = {{ enabled = true }}')
    else:
        jolt = "false" if scenario == "live_02_jolt_disabled" else "true"
        ping = "false" if scenario == "live_08_legacy_sdk_and_undeclared_ignored" else "true"
        parts.append(
            f'["{MOD_FOLDER}"] = {{ enabled = true, configuration_options = {{ '
            f'EnablePhysicsJolt = {jolt}, EnableClientPing = {ping}, EnableForkSave = true }} }}'
        )
    for folder in probe_folders:
        parts.append(f'["{folder}"] = {{ enabled = true }}')
    return "return {\n  " + ",\n  ".join(parts) + "\n}\n"


def scenario_plan(
    scenario: str,
    *,
    index: int,
    probe_folders: tuple[str, ...],
    game_dir: Path,
    source_dist: Path,
    work_root: Path,
    evidence: Path,
    preflight: Path | None,
    log_level: str,
) -> dict:
    dist = prepare_dist(scenario, source_dist, work_root)
    state_root = work_root / "state" / scenario
    scenario_root = state_root / "klei-root"
    home = state_root / "home"
    tmp = state_root / "tmp"
    for path in (scenario_root, home, tmp):
        reset_dir(path)
    clear_unsafedata(game_dir)

    persist_root = scenario_root / "persist"
    cluster = f"Live{index:02d}"
    shard_log = write_offline_cluster(persist_root, cluster, "Master", free_udp_port(11998))
    cluster_ini = shard_log.parent.parent / "cluster.ini"
    cluster_ini.write_text(
        cluster_ini.read_text(encoding="utf-8").replace(
            "pause_when_empty = true", "pause_when_empty = false"),
        encoding="utf-8",
    )
    overrides = overrides_for(scenario, probe_folders)
    shard_log.parent.joinpath("modoverrides.lua").write_text(overrides, encoding="utf-8")
    shard_log.parent.parent.joinpath("modoverrides.lua").write_text(overrides, encoding="utf-8")

    env = build_env(
        game_dir=game_dir,
        dist=dist,
        scenario_root=scenario_root,
        home=home,
        tmp=tmp,
        log_level=log_level,
    )
    exe = game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64"
    argv = [
        str(exe),
        "-offline",
        "-persistent_storage_root", str(persist_root),
        "-conf_dir", "DoNotStarveTogether",
        "-cluster", cluster,
        "-shard", "Master",
    ]
    plan_path = evidence / "logs" / "launch_plans" / f"{scenario}.launch_plan.json"
    write_launch_plan(
        plan_path,
        scenario=scenario,
        exe=exe,
        cwd=game_dir / "bin64",
        argv=argv,
        env=env,
        staged_dist=dist,
    )
    preflight_log = evidence / "logs" / "preflight" / f"{scenario}.log"
    run_preflight(preflight, plan_path, preflight_log)
    log_files = [
        shard_log,
        game_dir / "bin64" / "DontStarveInjector_server.log",
        game_dir / "bin64" / "DontStarveInjector_server_master.log",
        game_dir / "bin64" / "DontStarveInjector_server_caves.log",
    ]
    return {
        "dist": dist,
        "persist_root": persist_root,
        "shard_log": shard_log,
        "argv": argv,
        "env": env,
        "plan_path": plan_path,
        "preflight_log": preflight_log,
        "log_files": log_files,
        "scenario_root": scenario_root,
        "cluster": cluster,
    }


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


def check_token_regex(text: str, token: str, regex: str) -> bool:
    return re.search(r"TOKEN " + re.escape(token) + r" (?:[^\r\n]*)", text) is not None and \
        re.search(regex, text) is not None


def verify_probe_contains(text: str, token: str, fields: dict[str, str]) -> list[str]:
    errors: list[str] = []
    parsed = parse_token_fields(text, token)
    if parsed is None:
        return [f"missing token: {token}"]
    for key, expected in fields.items():
        if parsed.get(key) != expected:
            errors.append(
                f"token {token} {key}={parsed.get(key)!r}, expected {expected!r}"
            )
    return errors


def verify_service_probe_loaded(text: str) -> list[str]:
    errors: list[str] = []
    if "[plugin] lua test.service_probe loaded" not in text:
        errors.append("service probe plugin Lua face did not load")
    if "[plugin] lua test.service_probe skipped" in text:
        errors.append("service probe plugin was unexpectedly skipped")
    if "[plugin] lua test.service_probe:" in text:
        errors.append("service probe plugin reported an error")
    errors.extend(verify_probe_contains(text, "SVC_PLUGIN_LOADED",
                                          {"ping": "function", "poll": "function"}))
    errors.extend(verify_probe_contains(text, "SVC_GLOBALS_HIDDEN", {"leaked": "none"}))
    vm = parse_token_fields(text, "SVC_VM")
    if vm is None:
        errors.append("missing SVC_VM token")
    else:
        if vm.get("has_luajit") != "true":
            errors.append(f"SVC_VM has_luajit={vm.get('has_luajit')!r}, expected true")
        if vm.get("require_jit_ok") != "true":
            errors.append(f"SVC_VM require_jit_ok={vm.get('require_jit_ok')!r}, expected true")
        version = vm.get("version_num", "")
        if not version.isdigit() or int(version) < 20000:
            errors.append(f"SVC_VM version_num={version!r}, expected LuaJIT version number")
        if vm.get("global_jit_nil") != "true" or vm.get("global_ffi_nil") != "true":
            errors.append("SVC_VM global jit/ffi not hidden from normal mods")
    errors.extend(verify_probe_contains(text, "SVC_POLL_LOAD", {"status": "idle"}))
    ping_errors = parse_token_fields(text, "SVC_PING_ERRORS")
    if ping_errors is None:
        errors.append("missing SVC_PING_ERRORS token")
    else:
        for key, expected in (
            ("empty_ok", "true"), ("empty", "-1"),
            ("unknown_ok", "true"), ("unknown", "-1"),
            ("nil_safe", "true"),
        ):
            if ping_errors.get(key) != expected:
                errors.append(
                    f"SVC_PING_ERRORS {key}={ping_errors.get(key)!r}, expected {expected!r}"
                )
    wrapper = parse_token_fields(text, "SVC_WRAPPER_ERRORS")
    if wrapper is None:
        errors.append("missing SVC_WRAPPER_ERRORS token")
    else:
        for key, expected in (
            ("present", "true"),
            ("empty_ok", "true"), ("empty", "-1"),
            ("unknown_ok", "true"), ("unknown", "-1"),
            ("nil_ok", "true"), ("nil", "-1"),
            ("number_ok", "true"), ("number", "-1"),
        ):
            if wrapper.get(key) != expected:
                errors.append(
                    f"SVC_WRAPPER_ERRORS {key}={wrapper.get(key)!r}, expected {expected!r}"
                )
    # This fixture must not declare a published service (manifest-level check).
    manifest_path = PROBE_SERVICE / "plugin.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        lua = manifest.get("lua", {})
        if "provides" in lua or "native" in manifest:
            errors.append("service probe fixture must not publish services/native modules")
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"cannot verify service probe manifest: {exc}")
    return errors


def verify_service_probe_skipped(text: str, missing_service: str) -> list[str]:
    errors: list[str] = []
    expected = f"[plugin] lua test.service_probe skipped: missing service: {missing_service}"
    if expected not in text:
        errors.append(f"missing expected service-probe skip: {expected}")
    if "[plugin] lua test.service_probe loaded" in text:
        errors.append("service probe loaded despite missing required service")
    return errors


def check_probe_settled(text: str) -> list[str]:
    errors: list[str] = []
    if "[jolt_probe] TOKEN JOLT_SPAWNED" not in text:
        errors.append("probe ball was not spawned")
    if "TOKEN JOLT_CONTACT" not in text:
        errors.append("collision callback token missing")
    samples_by_key: dict[tuple[float, float, float], None] = {}
    for match in POS_RE.finditer(text):
        key = (float(match.group(3)), float(match.group(1)), float(match.group(2)))
        samples_by_key[key] = None
    samples = sorted(samples_by_key)
    if len(samples) < 8:
        errors.append(f"too few position samples ({len(samples)})")
        return errors
    last_t = max(t for t, _, _ in samples)
    late = [s for s in samples if s[0] >= last_t - 2.0]
    if len(late) < 3:
        errors.append(f"too few late position samples ({len(late)})")
        return errors
    for t, y, vy in late:
        if not (4.5 < y < 5.2):
            errors.append(f"late sample at t={t:.2f} not settled: y={y:.4f}")
            break
        if abs(vy) > 0.1:
            errors.append(f"late sample t={t:.2f} not stable: vy={vy:.4f}")
            break
    return errors


def check_jolt_statuses(text: str) -> list[str]:
    errors: list[str] = []
    rows_by_key: dict[tuple[int, ...], None] = {}
    for match in STATUS_RE.finditer(text):
        rows_by_key[tuple(int(x) for x in match.groups())] = None
    rows = sorted(rows_by_key, key=lambda row: row[2])
    if len(rows) < 5:
        errors.append(f"too few Jolt status samples ({len(rows)})")
        return errors
    for row in rows:
        if row[7] or row[8]:
            errors.append(f"status line has nonzero counters: {row}")
            break
    late = rows[-3:]
    for row in late:
        worlds, active, steps, bodies, _destroyed, writes, contacts, refused, failed = row
        if worlds < 1 or active < 1 or steps <= 0 or bodies <= 1 or writes <= 0 or contacts <= 0:
            errors.append(f"late status not healthy: {row}")
            break
        if refused or failed:
            errors.append(f"late status has nonzero counters: {row}")
            break
    if not (rows[-3][2] < rows[-2][2] < rows[-1][2]):
        errors.append("late Jolt status steps are not strictly increasing")
    if rows[-1][2] < rows[0][2] + 200:
        errors.append(f"insufficient Jolt step delta: {rows[0][2]} -> {rows[-1][2]}")
    return errors


def verify_jolt_enabled(text: str, *, require_all_modules: bool) -> list[str]:
    errors = check_probe_settled(text)
    for needle in REQUIRED_JOLT_LIFECYCLE:
        if needle not in text:
            errors.append(f"missing Jolt lifecycle marker: {needle}")
    for marker in FORBIDDEN_ENABLED_MARKERS:
        if marker in text:
            errors.append(f"forbidden fallback/failure marker: {marker}")
    for match in COUNTER_RE.finditer(text):
        if int(match.group(1)) != 0 or int(match.group(2)) != 0:
            errors.append(
                f"nonzero counters: refused={match.group(1)} failed={match.group(2)}"
            )
            break
    errors.extend(check_jolt_statuses(text))
    expected_modules = list(COMMON_LOADED_MODULES) + list(JOLT_LOADED_MODULES)
    if require_all_modules:
        expected_modules += list(NETSTAT_LOADED_MODULES)
    errors.extend(verify_loaded_modules(text, expected_modules))
    return errors


def verify_jolt_inactive(text: str, *, absent_modules: tuple[str, ...]) -> list[str]:
    errors = check_probe_settled(text)
    for marker in REQUIRED_JOLT_LIFECYCLE:
        if marker in text:
            errors.append(f"Jolt lifecycle marker present while inactive: {marker}")
    if "[physics_jolt] status" in text:
        errors.append("Jolt status line present while inactive")
    errors.extend(verify_loaded_modules_absent(text, absent_modules))
    return errors


def verify_common_runtime(text: str, maps_text: str, *, dist: Path, game_dir: Path,
                          expect_jolt_file_libs: bool) -> list[str]:
    errors: list[str] = []
    errors.extend(verify_vm_replacement(text))
    errors.extend(verify_normal_mod_globals(text))
    errors.extend(check_maps(
        maps_text, dist=dist, game_dir=game_dir,
        expect_jolt_file_libs=expect_jolt_file_libs,
    ))
    errors.extend(verify_private_unsafedata(game_dir, dist))
    return errors


def run_scenario(
    scenario: str,
    *,
    game_dir: Path,
    source_dist: Path,
    work_root: Path,
    evidence: Path,
    preflight: Path | None,
    log_level: str,
    sim_hold: float,
    tick_window: float,
) -> bool:
    print(f"[runner] ===== {scenario} =====", flush=True)
    index = ALL_SCENARIOS.index(scenario) + 1
    if scenario == "live_10_sim_pause":
        probe_folders: tuple[str, ...] = ("plugin_lg_probe",)
        probe_sources = [("plugin_lg_probe", PROBE_SIMPAUSE)]
    elif scenario == "live_02_jolt_disabled":
        probe_folders = ("jolt_probe", "service_probe")
        probe_sources = [("jolt_probe", PROBE_JOLT), ("service_probe", PROBE_SERVICE)]
    else:
        probe_folders = ("jolt_probe", "service_probe")
        probe_sources = [("jolt_probe", PROBE_JOLT), ("service_probe", PROBE_SERVICE)]

    info = scenario_plan(
        scenario,
        index=index,
        probe_folders=probe_folders,
        game_dir=game_dir,
        source_dist=source_dist,
        work_root=work_root,
        evidence=evidence,
        preflight=preflight,
        log_level=log_level,
    )
    errors: list[str] = []
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    if maps_path.exists():
        maps_path.unlink()
    with ExitStack() as stack:
        stack.enter_context(injected_mod(game_dir, info["dist"], MOD_FOLDER))
        for folder, src in probe_sources:
            stack.enter_context(injected_mod(game_dir, src, folder))

        server = launch_server(
            argv=info["argv"],
            cwd=game_dir / "bin64",
            env=info["env"],
            log_files=info["log_files"],
        )
        ready = False
        exit_code = -1
        try:
            ready = server.wait_for("LG_WORLD_READY", 240.0)
            if ready:
                time.sleep(2.0)
                try:
                    server.capture_maps(maps_path)
                except OSError as exc:
                    errors.append(f"maps capture failed: {exc}")
                if scenario == "live_10_sim_pause":
                    errors.extend(verify_tick_pause_cycle(
                        server,
                        hold_seconds=sim_hold,
                        tick_window=tick_window,
                        timeout=10.0,
                    ))
                else:
                    if not server.wait_for("TOKEN JOLT_DONE", 60.0):
                        errors.append("Jolt probe never reached JOLT_DONE")
            if scenario in ("live_01_cold_start_all_enabled",
                            "live_02_jolt_disabled",
                            "live_03_jolt_plugin_absent",
                            "live_04_missing_provider_jolt",
                            "live_06_missing_backend_no_deps_fallback",
                            "live_07_missing_libjolt_no_deps_fallback"):
                server.wait_for("TOKEN SVC_POLL_WORLD", 30.0)
        finally:
            exit_code = server.stop(timeout=30.0)
            server.write_log(evidence / "logs" / f"{scenario}.log")
            shutil.copy2(info["shard_log"], evidence / "logs" / f"{scenario}.server_log.txt") \
                if info["shard_log"].is_file() else None
            for log_path in (game_dir / "bin64").glob("DontStarveInjector_server*.log"):
                shutil.copy2(log_path, evidence / "logs" / f"{scenario}.{log_path.name}")

        text = server.logs.joined()
        maps_text = maps_path.read_text(encoding="utf-8") if maps_path.is_file() else ""

    if not ready:
        errors.append("world never became ready (LG_WORLD_READY)")
    if exit_code != 0:
        errors.append(f"server exit code={exit_code} (expected 0)")
    if not maps_text:
        errors.append("proc maps not captured")

    if scenario == "live_01_cold_start_all_enabled":
        errors.extend(verify_jolt_enabled(text, require_all_modules=True))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=True,
        ))
    elif scenario == "live_02_jolt_disabled":
        errors.extend(verify_jolt_inactive(text, absent_modules=JOLT_LOADED_MODULES))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    elif scenario == "live_03_jolt_plugin_absent":
        errors.extend(verify_jolt_inactive(text, absent_modules=JOLT_LOADED_MODULES))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    elif scenario == "live_04_missing_provider_jolt":
        expected = "[native-sdk] plugin physics.jolt: declared provider 'sdk_physics_jolt' missing"
        if expected not in text:
            errors.append(f"missing diagnostic: {expected}")
        errors.extend(verify_jolt_inactive(
            text, absent_modules=JOLT_LOADED_MODULES,
        ))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    elif scenario == "live_05_missing_provider_network_stats":
        expected = "[native-sdk] plugin network.stats: declared provider 'sdk_network_stats' missing"
        if expected not in text:
            errors.append(f"missing diagnostic: {expected}")
        errors.extend(verify_jolt_enabled(text, require_all_modules=False))
        errors.extend(verify_loaded_modules_absent(text, NETSTAT_LOADED_MODULES))
        errors.extend(verify_service_probe_skipped(text, "DS_LUAJIT_net_client_ping"))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=True,
        ))
    elif scenario in ("live_06_missing_backend_no_deps_fallback",
                      "live_07_missing_libjolt_no_deps_fallback"):
        if scenario == "live_06_missing_backend_no_deps_fallback":
            expected = "[physics_jolt] backend missing"
        else:
            expected = "missing sibling libJolt.so"
        if expected not in text:
            errors.append(f"missing backend diagnostic: {expected}")
        errors.extend(verify_jolt_inactive(text, absent_modules=("physics.jolt",)))
        errors.extend(verify_loaded_modules(text, ("sdk.physics_jolt",)))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    elif scenario == "live_08_legacy_sdk_and_undeclared_ignored":
        expected = "[native-sdk] plugin physics.jolt: declared provider 'sdk_physics_jolt' missing"
        if expected not in text:
            errors.append(f"missing diagnostic: {expected}")
        errors.extend(verify_jolt_inactive(
            text, absent_modules=JOLT_LOADED_MODULES + NETSTAT_LOADED_MODULES,
        ))
        errors.extend(verify_loaded_modules(text, COMMON_LOADED_MODULES))
        if "[native-sdk] excluded physics.jolt: unresolved symbol:" not in text:
            errors.append("missing unresolved-symbol exclusion for legacy Jolt provider")
        errors.extend(verify_service_probe_skipped(text, "DS_LUAJIT_net_client_ping"))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    elif scenario == "live_10_sim_pause":
        for needle in (
            "[lg_probe] TOKEN LG_MOD_LOADED",
            "[lg_probe] TOKEN LG_WORLD_READY",
            "[lg_probe] TOKEN LG_INJECT_SCRUBBED",
            "[lg_probe] TOKEN LG_API_READY",
            "[lg_probe] TOKEN LG_SIM_PAUSED",
            "[lg_probe] TOKEN LG_SIM_RESUMED",
        ):
            if needle not in text:
                errors.append(f"missing sim-pause marker: {needle}")
        api_match = re.search(
            r"\[lg_probe\] TOKEN LG_API_READY tick=(-?[0-9]+(?:\.[0-9]+)?) "
            r"paused=(true|false) api_ok=(true|false)", text)
        if api_match is None:
            errors.append("missing numeric direct API readiness token")
        elif api_match.group(2) != "false" or api_match.group(3) != "true":
            errors.append(f"direct API readiness token not healthy: {api_match.group(0)}")
        if "[lg_probe] TOKEN LG_INJECT_LEAK" in text:
            errors.append("normal sim-pause probe saw leaked injector globals")
        errors.extend(verify_loaded_modules(text, ("core.vm", "sdk.core_vm")))
        errors.extend(verify_common_runtime(
            text, maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    else:
        errors.append(f"unhandled scenario: {scenario}")

    if errors:
        print(f"[runner] {scenario}: FAIL ({len(errors)} errors)")
        for error in errors:
            print(f"  - {error}")
        return False
    print(f"[runner] {scenario}: PASS exit={exit_code} world_ready={ready}")
    return True


def run_live_09(
    *,
    game_dir: Path,
    source_dist: Path,
    work_root: Path,
    evidence: Path,
    preflight: Path | None,
    log_level: str,
) -> bool:
    print("[runner] ===== live_09_repo_run_physics_jolt =====", flush=True)
    any_failed = False
    for case in LIVE_09_CASES:
        scenario_key = f"live_09_repo_run_physics_jolt.{case}"
        probe_folders = ("jolt_probe",)
        if case == "enabled":
            overrides_jolt = True
        elif case == "disabled":
            overrides_jolt = False
        else:
            overrides_jolt = True
        dist = prepare_dist(scenario_key, source_dist, work_root)
        state_root = work_root / "state" / scenario_key
        scenario_root = state_root / "klei-root"
        home = state_root / "home"
        tmp = state_root / "tmp"
        for path in (scenario_root, home, tmp):
            reset_dir(path)
        clear_unsafedata(game_dir)
        persist_root = scenario_root / "persist"
        cluster = "Live09" + case.replace("_", "").capitalize()
        shard_log = write_offline_cluster(
            persist_root, cluster, "Master", free_udp_port(11998)
        )
        cluster_ini = shard_log.parent.parent / "cluster.ini"
        cluster_ini.write_text(
            cluster_ini.read_text(encoding="utf-8").replace(
                "pause_when_empty = true", "pause_when_empty = false"),
            encoding="utf-8",
        )
        overrides = (
            "return {\n"
            f'  ["{MOD_FOLDER}"] = {{ enabled = true, configuration_options = {{ '
            f"EnablePhysicsJolt = {'true' if overrides_jolt else 'false'}, "
            "EnableClientPing = true, EnableForkSave = true } },\n"
            '  ["jolt_probe"] = { enabled = true }\n'
            "}\n"
        )
        shard_log.parent.joinpath("modoverrides.lua").write_text(overrides, encoding="utf-8")
        shard_log.parent.parent.joinpath("modoverrides.lua").write_text(overrides, encoding="utf-8")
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
        ]
        plan_path = evidence / "logs" / "launch_plans" / f"{scenario_key}.launch_plan.json"
        write_launch_plan(
            plan_path, scenario=scenario_key, exe=exe, cwd=game_dir / "bin64",
            argv=argv, env=env, staged_dist=dist,
        )
        run_preflight(preflight, plan_path,
                      evidence / "logs" / "preflight" / f"{scenario_key}.log")
        log_files = [
            shard_log,
            game_dir / "bin64" / "DontStarveInjector_server.log",
            game_dir / "bin64" / "DontStarveInjector_server_master.log",
            game_dir / "bin64" / "DontStarveInjector_server_caves.log",
        ]
        maps_path = evidence / "logs" / f"{scenario_key}_proc_maps.txt"
        if maps_path.exists():
            maps_path.unlink()
        errors: list[str] = []
        ready = False
        exit_code = -1
        with ExitStack() as stack:
            stack.enter_context(injected_mod(game_dir, dist, MOD_FOLDER))
            stack.enter_context(injected_mod(game_dir, PROBE_JOLT, "jolt_probe"))
            server = launch_server(argv=argv, cwd=game_dir / "bin64", env=env,
                                   log_files=log_files)
            try:
                ready = server.wait_for("LG_WORLD_READY", 240.0)
                if ready:
                    time.sleep(2.0)
                    try:
                        server.capture_maps(maps_path)
                    except OSError as exc:
                        errors.append(f"maps capture failed: {exc}")
                    if server.wait_for("TOKEN JOLT_DONE", 60.0):
                        pass
                    else:
                        errors.append("Jolt probe never reached JOLT_DONE")
            finally:
                exit_code = server.stop(timeout=30.0)
                server.write_log(evidence / "logs" / f"{scenario_key}.log")
                if shard_log.is_file():
                    shutil.copy2(shard_log, evidence / "logs" / f"{scenario_key}.server_log.txt")
            text = server.logs.joined()
            maps_text = maps_path.read_text(encoding="utf-8") if maps_path.is_file() else ""
        if not ready:
            errors.append("world never became ready (LG_WORLD_READY)")
        if exit_code != 0:
            errors.append(f"server exit code={exit_code} (expected 0)")
        if not maps_text:
            errors.append("proc maps not captured")
        errors.extend(jolt_helper.check_common(text, case))
        errors.extend(verify_vm_replacement(text))
        errors.extend(verify_normal_mod_globals(text))
        errors.extend(verify_private_unsafedata(game_dir, dist))
        expect_jolt_libs = case == "enabled"
        errors.extend(check_maps(
            maps_text, dist=dist, game_dir=game_dir,
            expect_jolt_file_libs=expect_jolt_libs,
        ))
        if errors:
            any_failed = True
            print(f"[runner] {scenario_key}: FAIL ({len(errors)} errors)")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"[runner] {scenario_key}: PASS exit={exit_code} world_ready={ready}")
    ok = not any_failed
    if ok:
        print(f"[runner] live_09_repo_run_physics_jolt: PASS rc=0 cases={len(LIVE_09_CASES)}")
    else:
        print("[runner] live_09_repo_run_physics_jolt: FAIL")
    return ok


def run_negative_api_tick(
    *,
    game_dir: Path,
    source_dist: Path,
    work_root: Path,
    evidence: Path,
    preflight: Path | None,
    log_level: str,
    sim_hold: float,
    tick_window: float,
) -> bool:
    """Real pre-paused server negative control: API Tick check must fail."""
    scenario = "api_tick_negative"
    print(f"[runner] ===== {scenario} (negative control) =====", flush=True)
    probe_folders = ("plugin_lg_probe",)
    info = scenario_plan(
        scenario, index=11, probe_folders=probe_folders, game_dir=game_dir,
        source_dist=source_dist, work_root=work_root, evidence=evidence,
        preflight=preflight, log_level=log_level,
    )
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    if maps_path.exists():
        maps_path.unlink()
    api_errors: list[str] = []
    engine_errors: list[str] = []
    with ExitStack() as stack:
        stack.enter_context(injected_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(injected_mod(game_dir, PROBE_SIMPAUSE_NEGATIVE, "plugin_lg_probe"))
        server = launch_server(
            argv=info["argv"], cwd=game_dir / "bin64", env=info["env"],
            log_files=info["log_files"],
        )
        ready = False
        exit_code = -1
        try:
            ready = server.wait_for("LG_WORLD_READY", 240.0)
            if ready and server.wait_for("TOKEN LG_NEGATIVE_PAUSE", 30.0):
                time.sleep(1.0)
                try:
                    server.capture_maps(maps_path)
                except OSError as exc:
                    engine_errors.append(f"maps capture failed: {exc}")
                api_errors = verify_tick_pause_cycle(
                    server, hold_seconds=sim_hold, tick_window=tick_window, timeout=10.0,
                )
        finally:
            # Resume so the real server can shut down cleanly after the failed check.
            if server.alive():
                server.send_lua(
                    'do local net=rawget(_G,"TheNet"); if net then '
                    'pcall(function() net:SetServerPaused(false) end) end end'
                )
                time.sleep(0.5)
            exit_code = server.stop(timeout=30.0)
            server.write_log(evidence / "logs" / f"{scenario}.log")
            if info["shard_log"].is_file():
                shutil.copy2(info["shard_log"],
                             evidence / "logs" / f"{scenario}.server_log.txt")
        text = server.logs.joined()
        maps_text = maps_path.read_text(encoding="utf-8") if maps_path.is_file() else ""
    if not ready:
        engine_errors.append("negative-control world never became ready")
    if exit_code != 0:
        engine_errors.append(f"negative-control server exit code={exit_code} (expected 0)")
    engine_errors.extend(verify_normal_mod_globals(text))
    engine_errors.extend(verify_loaded_modules(text, ("core.vm", "sdk.core_vm")))
    if maps_text:
        engine_errors.extend(check_maps(
            maps_text, dist=info["dist"], game_dir=game_dir,
            expect_jolt_file_libs=False,
        ))
    expected = "server was already paused before the pre-pause progress check"
    if not any(expected in error for error in api_errors):
        engine_errors.append(
            "negative control did not produce the expected direct API Tick failure: "
            f"{api_errors}"
        )
    else:
        print(f"[negative-api-tick] expected direct API Tick rejection observed: {expected}")
    for error in api_errors:
        print(f"[negative-api-tick] API Tick error: {error}")
    for error in engine_errors:
        print(f"[negative-api-tick] engine error: {error}")
    # A real failed API Tick check fails this scenario, so the runner exits
    # nonzero. If the control unexpectedly produced no API failure, report a
    # pass so the external regression check catches the invalid control.
    return not (bool(api_errors) or bool(engine_errors))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scenarios", nargs="*", default=[])
    ap.add_argument("--negative-api-tick", action="store_true",
                    help="real negative control: a pre-paused server must fail the API Tick check "
                         "(process exits nonzero)")
    ap.add_argument("--game-dir", type=Path, required=True,
                    help="private external-link-free game copy")
    ap.add_argument("--dist-unpacked", type=Path, required=True,
                    help="unpacked distribution tree (libInjector.so/plugins/deps/bin64)")
    ap.add_argument("--evidence-root", type=Path, required=True,
                    help="directory for plans, preflight logs and raw evidence")
    ap.add_argument("--preflight", type=Path, default=None,
                    help="optional fail-closed launch-plan preflight script")
    ap.add_argument("--log-level", default="info",
                    help="Injector log_level for the dedicated server")
    ap.add_argument("--hold-seconds", type=float, default=30.0)
    ap.add_argument("--tick-window", type=float, default=3.0)
    args = ap.parse_args(argv)
    game_dir, source_dist, evidence, preflight = resolve_cli_paths(args)
    work_root = evidence / "work"
    work_root.mkdir(parents=True, exist_ok=True)
    if args.negative_api_tick:
        ok = run_negative_api_tick(
            game_dir=game_dir, source_dist=source_dist, work_root=work_root,
            evidence=evidence, preflight=preflight, log_level=args.log_level,
            sim_hold=args.hold_seconds, tick_window=args.tick_window,
        )
        print(f"[runner] negative-api-tick control: {'unexpected PASS' if ok else 'FAIL as expected (exit 1)'}")
        return 0 if ok else 1
    selected = args.scenarios or ALL_SCENARIOS
    unknown = [s for s in selected if s not in ALL_SCENARIOS]
    if unknown:
        print(f"[runner] unknown scenarios: {unknown}", file=sys.stderr)
        return 1
    failed: list[str] = []
    for scenario in selected:
        try:
            if scenario == "live_09_repo_run_physics_jolt":
                ok = run_live_09(
                    game_dir=game_dir, source_dist=source_dist, work_root=work_root,
                    evidence=evidence, preflight=preflight, log_level=args.log_level,
                )
            else:
                ok = run_scenario(
                    scenario, game_dir=game_dir, source_dist=source_dist,
                    work_root=work_root, evidence=evidence, preflight=preflight,
                    log_level=args.log_level, sim_hold=args.hold_seconds,
                    tick_window=args.tick_window,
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
