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
from harness.ports import free_udp_port  # noqa: E402
import run_physics_jolt as jolt_helper  # noqa: E402
from isolation import (  # noqa: E402
    IsolationError,
    _raw_abs_no_symlinks,
    require_sandbox_roots,
    require_under,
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
    JOLT_FILE_LIBS,
    NATIVE_MODULE_IDS,
    build_env,
    check_maps,
    ensure_real_dir,
    format_errors,
    launch_server,
    parse_kv,
    run_preflight,
    verify_loaded_modules,
    verify_loaded_modules_absent,
    verify_normal_mod_globals,
    verify_private_unsafedata,
    verify_vm_replacement,
    write_launch_plan,
)
from sim_pause_checks import (  # noqa: E402
    collect_pause_diagnostics,
    query_state,
    resume_pause_safely,
    set_net_server_paused,
    verify_tick_pause_cycle,
)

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


def resolve_cli_paths(args: argparse.Namespace) -> tuple[Path, Path, Path, Path]:
    try:
        protected = _raw_abs_no_symlinks(args.protected_snapshot, "protected snapshot")
        if not protected.is_file() or protected.is_symlink():
            raise IsolationError(f"protected snapshot missing or symlink: {protected}")
        roots = require_sandbox_roots(args.game_dir, args.evidence_root)
        game_dir = roots["game"]
        evidence = roots["evidence"]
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
        server = game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64"
        if not server.is_file() or server.is_symlink():
            raise IsolationError(f"private game lacks dedicated server binary: {server}")
    except (IsolationError, KeyError, OSError) as exc:
        raise SystemExit(f"isolation refused: {exc}") from exc
    return game_dir, dist, evidence, protected


def prepare_dist(scenario: str, source_dist: Path, work_root: Path,
                 evidence_root: Path) -> Path:
    dist = work_root / "dists" / scenario
    safe_copy_tree_no_links(source_dist, dist, evidence_root, f"dist {scenario}")
    jolt_dir = dist / "plugins" / "plugin_physics_jolt"
    if scenario in ("live_03_jolt_plugin_absent",
                    "live_09_repo_run_physics_jolt.plugin_absent"):
        isolation_remove_tree_no_links(jolt_dir, evidence_root, "jolt plugin dir")
    elif scenario == "live_04_missing_provider_jolt" or \
            scenario == "live_09_repo_run_physics_jolt.missing_provider":
        safe_unlink(jolt_dir / "sdk_physics_jolt.so", evidence_root, "evidence",
                    "jolt provider")
    elif scenario == "live_05_missing_provider_network_stats":
        safe_unlink(dist / "plugins" / "plugin_network_stats" / "sdk_network_stats.so",
                    evidence_root, "evidence", "network stats provider")
    elif scenario == "live_06_missing_backend_no_deps_fallback":
        safe_mkdir(dist / "deps", evidence_root, "evidence", "dist deps")
        safe_copy_file(jolt_dir / "libdj_backend.so", dist / "deps" / "libdj_backend.so",
                       evidence_root, "evidence", "decoy backend")
        safe_unlink(jolt_dir / "libdj_backend.so", evidence_root, "evidence",
                    "jolt backend")
    elif scenario in ("live_07_missing_libjolt_no_deps_fallback",
                      "live_09_repo_run_physics_jolt.missing_libjolt"):
        if scenario.startswith("live_07"):
            safe_mkdir(dist / "deps", evidence_root, "evidence", "dist deps")
            safe_copy_file(jolt_dir / "libJolt.so", dist / "deps" / "libJolt.so",
                           evidence_root, "evidence", "decoy libJolt")
        safe_unlink(jolt_dir / "libJolt.so", evidence_root, "evidence", "libJolt")
    elif scenario == "live_09_repo_run_physics_jolt.missing_backend":
        safe_unlink(jolt_dir / "libdj_backend.so", evidence_root, "evidence",
                    "jolt backend")
    elif scenario == "live_08_legacy_sdk_and_undeclared_ignored":
        safe_mkdir(dist / "sdk", evidence_root, "evidence", "legacy sdk dir")
        safe_copy_file(jolt_dir / "sdk_physics_jolt.so",
                       dist / "sdk" / "sdk_physics_jolt.so",
                       evidence_root, "evidence", "legacy jolt provider")
        safe_unlink(jolt_dir / "sdk_physics_jolt.so", evidence_root, "evidence",
                    "legacy jolt provider source")
        safe_copy_file(dist / "plugins" / "plugin_network_stats" / "sdk_network_stats.so",
                       dist / "plugins" / "plugin_dummy" / "sdk_network_stats.so",
                       evidence_root, "evidence", "undeclared provider copy")
    scan_tree_no_links(dist, f"prepared dist {scenario}")
    return dist


def isolation_remove_tree_no_links(path: Path, evidence_root: Path, label: str) -> None:
    from isolation import remove_tree_no_links  # noqa: PLC0415

    remove_tree_no_links(path, evidence_root, label)
    if path.exists() or path.is_symlink():
        raise IsolationError(f"{label}: removal failed: {path}")


def clean_stale_server_logs(game_dir: Path) -> None:
    for path in (game_dir / "bin64").glob("DontStarveInjector_server*.log"):
        safe_unlink(path, game_dir, "game", "stale injector server log")
    for name in ("DontStarveInjector_server.log",
                 "DontStarveInjector_server_master.log",
                 "DontStarveInjector_server_caves.log"):
        candidate = game_dir / "bin64" / name
        if os.path.lexists(candidate):
            safe_unlink(candidate, game_dir, "game", "stale injector log")


def gate_launch(info: dict, *, scenario: str, game_dir: Path, evidence: Path,
                protected_snapshot: Path) -> None:
    plan_path = evidence / "logs" / "launch_plans" / f"{scenario}.launch_plan.json"
    write_launch_plan(
        plan_path,
        scenario=scenario,
        exe=game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
        cwd=game_dir / "bin64",
        argv=info["argv"],
        env=info["env"],
        staged_dist=info["dist"],
        game_dir=game_dir,
        evidence_root=evidence,
    )
    preflight_log = evidence / "logs" / "preflight" / f"{scenario}.log"
    run_preflight(plan_path, preflight_log, evidence, protected_snapshot)
    info["plan_path"] = plan_path
    info["preflight_log"] = preflight_log


def overrides_for(scenario: str, probe_folders: tuple[str, ...]) -> str:
    parts: list[str] = []
    if scenario in ("live_10_sim_pause", "api_tick_negative", "live_10_pause_diagnostic"):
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
    log_level: str,
) -> dict:
    dist = prepare_dist(scenario, source_dist, work_root, evidence)
    state_root = work_root / "state" / scenario
    safe_reset_dir(state_root, evidence, "evidence", f"state {scenario}")
    scenario_root = state_root / "klei-root"
    home = state_root / "home"
    tmp = state_root / "tmp"
    for path in (scenario_root, home, tmp):
        safe_mkdir(path, evidence, "evidence", f"state {scenario} dir")
    safe_clear_unsafedata(game_dir)
    clean_stale_server_logs(game_dir)

    persist_root = scenario_root / "persist"
    safe_mkdir(persist_root, evidence, "evidence", "persist root")
    cluster = f"Live{index:02d}"
    shard_log = write_offline_cluster(
        persist_root, cluster, "Master", free_udp_port(10998, 20)
    )
    cluster_ini = shard_log.parent.parent / "cluster.ini"
    safe_write_text(
        cluster_ini, evidence, "evidence",
        cluster_ini.read_text(encoding="utf-8").replace(
            "pause_when_empty = true", "pause_when_empty = false"),
        "cluster.ini",
    )
    overrides = overrides_for(scenario, probe_folders)
    safe_write_text(shard_log.parent / "modoverrides.lua", evidence, "evidence",
                    overrides, "shard modoverrides")
    safe_write_text(shard_log.parent.parent / "modoverrides.lua", evidence, "evidence",
                    overrides, "cluster modoverrides")
    ugc_root = state_root / "ugc"
    safe_mkdir(ugc_root / "content" / "322330", evidence, "evidence", "private ugc content")
    scan_tree_no_links(persist_root, "fresh persist config")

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
        "-ugc_directory", str(ugc_root),
    ]
    return {
        "dist": dist,
        "persist_root": persist_root,
        "shard_log": shard_log,
        "argv": argv,
        "env": env,
        "scenario_root": scenario_root,
        "state_root": state_root,
        "ugc_root": ugc_root,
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
    # Single stdout log source: do not deduplicate samples; a repeated stall
    # sample must stay visible rather than be collapsed away.
    samples = sorted(
        (float(match.group(3)), float(match.group(1)), float(match.group(2)))
        for match in POS_RE.finditer(text)
    )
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
    # Single original stderr [native-sdk] marker source: timestamped spdlog
    # mirrors and progress-prefixed duplicates are excluded at parse time.
    # Every raw status row is kept in order, so a real stalled sample is visible.
    rows = jolt_helper.raw_jolt_status_rows(text)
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
    native_text = "\n".join(jolt_helper.raw_native_sdk_lines(text))
    for needle in REQUIRED_JOLT_LIFECYCLE:
        if needle not in native_text:
            errors.append(f"missing Jolt lifecycle marker: {needle}")
    for marker in FORBIDDEN_ENABLED_MARKERS:
        if marker in native_text:
            errors.append(f"forbidden fallback/failure marker: {marker}")
    for match in COUNTER_RE.finditer(native_text):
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
    native_text = "\n".join(jolt_helper.raw_native_sdk_lines(text))
    for marker in REQUIRED_JOLT_LIFECYCLE:
        if marker in native_text:
            errors.append(f"Jolt lifecycle marker present while inactive: {marker}")
    if jolt_helper.raw_jolt_status_rows(text):
        errors.append("Jolt status line present while inactive")
    errors.extend(verify_loaded_modules_absent(text, absent_modules))
    return errors


SHUTDOWN_FATAL_MARKERS = (
    "pure virtual method called",
    "terminate called without an active exception",
)


def verify_host_shutdown_lifecycle(text: str, *, require_jolt_stderr: bool) -> list[str]:
    errors: list[str] = []
    native_text = "\n".join(jolt_helper.raw_native_sdk_lines(text))
    if "[native-sdk] host shutdown complete: session closed" not in native_text:
        errors.append("missing raw stderr native-sdk host shutdown complete marker")
    if require_jolt_stderr and "[native-sdk] [physics_jolt] shutdown " not in native_text:
        errors.append("missing raw stderr physics_jolt shutdown marker")
    for marker in SHUTDOWN_FATAL_MARKERS:
        if marker in text:
            errors.append(f"forbidden shutdown crash marker: {marker}")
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
    protected_snapshot: Path,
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
        log_level=log_level,
    )
    errors: list[str] = []
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    if os.path.lexists(maps_path):
        safe_unlink(maps_path, evidence, "evidence", "stale maps file")
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        for folder, src in probe_sources:
            stack.enter_context(stage_private_mod(game_dir, src, folder))
        gate_launch(info, scenario=scenario, game_dir=game_dir, evidence=evidence,
                    protected_snapshot=protected_snapshot)

        server = launch_server(
            argv=info["argv"],
            cwd=game_dir / "bin64",
            env=info["env"],
        )
        ready = False
        exit_code = -1
        maps_text = ""
        try:
            ready = server.wait_for("LG_WORLD_READY", 240.0)
            if ready:
                time.sleep(2.0)
                try:
                    maps_text = Path(f"/proc/{server.pid}/maps").read_text(encoding="utf-8")
                    safe_write_text(maps_path, evidence, "evidence", maps_text,
                                    "proc maps")
                except OSError as exc:
                    errors.append(f"maps capture failed: {exc}")
                if scenario == "live_10_sim_pause":
                    diag = collect_pause_diagnostics(server, timeout=10.0)
                    print(f"[live_10] pause api diagnostic: {diag}", flush=True)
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
            if scenario == "live_10_sim_pause":
                resume_pause_safely(server)
            exit_code = server.stop(timeout=30.0)
            server.logs.poll_files()
            safe_write_text(evidence / "logs" / f"{scenario}.log", evidence,
                            "evidence", server.logs.joined() + "\n", "server log")
            if info["shard_log"].is_file():
                safe_copy_file(info["shard_log"],
                               evidence / "logs" / f"{scenario}.server_log.txt",
                               evidence, "evidence", "shard log")
            for log_path in (game_dir / "bin64").glob("DontStarveInjector_server*.log"):
                safe_copy_file(log_path,
                               evidence / "logs" / f"{scenario}.{log_path.name}",
                               evidence, "evidence", "injector log")

        text = server.logs.joined()
        if not maps_text and maps_path.is_file():
            maps_text = maps_path.read_text(encoding="utf-8")

    if not ready:
        errors.append("world never became ready (LG_WORLD_READY)")
    if exit_code != 0:
        errors.append(f"server exit code={exit_code} (expected 0)")
    if not maps_text:
        errors.append("proc maps not captured")

    if scenario == "live_01_cold_start_all_enabled":
        errors.extend(verify_jolt_enabled(text, require_all_modules=True))
        errors.extend(verify_service_probe_loaded(text))
        errors.extend(verify_host_shutdown_lifecycle(
            text, require_jolt_stderr=True,
        ))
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
        errors.extend(verify_host_shutdown_lifecycle(
            text, require_jolt_stderr=True,
        ))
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
    protected_snapshot: Path,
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
        dist = prepare_dist(scenario_key, source_dist, work_root, evidence)
        state_root = work_root / "state" / scenario_key
        safe_reset_dir(state_root, evidence, "evidence", f"state {scenario_key}")
        scenario_root = state_root / "klei-root"
        home = state_root / "home"
        tmp = state_root / "tmp"
        for path in (scenario_root, home, tmp):
            safe_mkdir(path, evidence, "evidence", f"state {scenario_key} dir")
        safe_clear_unsafedata(game_dir)
        clean_stale_server_logs(game_dir)
        persist_root = scenario_root / "persist"
        safe_mkdir(persist_root, evidence, "evidence", "persist root")
        cluster = "Live09" + case.replace("_", "").capitalize()
        shard_log = write_offline_cluster(
            persist_root, cluster, "Master", free_udp_port(10998, 20)
        )
        cluster_ini = shard_log.parent.parent / "cluster.ini"
        safe_write_text(
            cluster_ini, evidence, "evidence",
            cluster_ini.read_text(encoding="utf-8").replace(
                "pause_when_empty = true", "pause_when_empty = false"),
            "cluster.ini",
        )
        overrides = (
            "return {\n"
            f'  ["{MOD_FOLDER}"] = {{ enabled = true, configuration_options = {{ '
            f"EnablePhysicsJolt = {'true' if overrides_jolt else 'false'}, "
            "EnableClientPing = true, EnableForkSave = true } },\n"
            '  ["jolt_probe"] = { enabled = true }\n'
            "}\n"
        )
        safe_write_text(shard_log.parent / "modoverrides.lua", evidence, "evidence",
                        overrides, "shard modoverrides")
        safe_write_text(shard_log.parent.parent / "modoverrides.lua", evidence, "evidence",
                        overrides, "cluster modoverrides")
        ugc_root = state_root / "ugc"
        safe_mkdir(ugc_root / "content" / "322330", evidence, "evidence", "private ugc content")
        scan_tree_no_links(persist_root, "fresh persist config")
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
        maps_path = evidence / "logs" / f"{scenario_key}_proc_maps.txt"
        if os.path.lexists(maps_path):
            safe_unlink(maps_path, evidence, "evidence", "stale maps file")
        errors: list[str] = []
        ready = False
        exit_code = -1
        maps_text = ""
        info = {"dist": dist, "argv": argv, "env": env}
        with ExitStack() as stack:
            stack.enter_context(stage_private_mod(game_dir, dist, MOD_FOLDER))
            stack.enter_context(stage_private_mod(game_dir, PROBE_JOLT, "jolt_probe"))
            gate_launch(info, scenario=scenario_key, game_dir=game_dir,
                        evidence=evidence, protected_snapshot=protected_snapshot)
            server = launch_server(argv=argv, cwd=game_dir / "bin64", env=env)
            try:
                ready = server.wait_for("LG_WORLD_READY", 240.0)
                if ready:
                    time.sleep(2.0)
                    try:
                        maps_text = Path(f"/proc/{server.pid}/maps").read_text(encoding="utf-8")
                        safe_write_text(maps_path, evidence, "evidence", maps_text,
                                        "proc maps")
                    except OSError as exc:
                        errors.append(f"maps capture failed: {exc}")
                    if server.wait_for("TOKEN JOLT_DONE", 60.0):
                        pass
                    else:
                        errors.append("Jolt probe never reached JOLT_DONE")
            finally:
                exit_code = server.stop(timeout=30.0)
                server.logs.poll_files()
                safe_write_text(evidence / "logs" / f"{scenario_key}.log", evidence,
                                "evidence", server.logs.joined() + "\n", "server log")
                if shard_log.is_file():
                    safe_copy_file(shard_log,
                                   evidence / "logs" / f"{scenario_key}.server_log.txt",
                                   evidence, "evidence", "shard log")
            text = server.logs.joined()
            if not maps_text and maps_path.is_file():
                maps_text = maps_path.read_text(encoding="utf-8")
        if not ready:
            errors.append("world never became ready (LG_WORLD_READY)")
        if exit_code != 0:
            errors.append(f"server exit code={exit_code} (expected 0)")
        if not maps_text:
            errors.append("proc maps not captured")
        errors.extend(jolt_helper.check_common(text, case))
        expect_jolt_libs = case == "enabled"
        errors.extend(verify_host_shutdown_lifecycle(
            text, require_jolt_stderr=expect_jolt_libs,
        ))
        errors.extend(verify_vm_replacement(text))
        errors.extend(verify_normal_mod_globals(text))
        errors.extend(verify_private_unsafedata(game_dir, dist))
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
    protected_snapshot: Path,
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
        log_level=log_level,
    )
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    if os.path.lexists(maps_path):
        safe_unlink(maps_path, evidence, "evidence", "stale maps file")
    api_errors: list[str] = []
    engine_errors: list[str] = []
    maps_text = ""
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(stage_private_mod(game_dir, PROBE_SIMPAUSE_NEGATIVE,
                                               "plugin_lg_probe"))
        gate_launch(info, scenario=scenario, game_dir=game_dir, evidence=evidence,
                    protected_snapshot=protected_snapshot)
        server = launch_server(argv=info["argv"], cwd=game_dir / "bin64",
                               env=info["env"])
        ready = False
        exit_code = -1
        try:
            ready = server.wait_for("LG_WORLD_READY", 240.0)
            if ready and server.wait_for("TOKEN LG_NEGATIVE_PAUSE", 30.0):
                time.sleep(1.0)
                try:
                    maps_text = Path(f"/proc/{server.pid}/maps").read_text(encoding="utf-8")
                    safe_write_text(maps_path, evidence, "evidence", maps_text,
                                    "proc maps")
                except OSError as exc:
                    engine_errors.append(f"maps capture failed: {exc}")
                api_errors = verify_tick_pause_cycle(
                    server, hold_seconds=sim_hold, tick_window=tick_window, timeout=10.0,
                )
        finally:
            # Resume so the real server can shut down cleanly after the failed check.
            if server.alive():
                server.send_lua(
                    'do local sim=rawget(_G,"TheSim"); '
                    'if sim and type(sim.IsDebugPaused)=="function" '
                    'and type(sim.ToggleDebugPause)=="function" and sim:IsDebugPaused() then '
                    'pcall(function() sim:ToggleDebugPause() end) end end'
                )
                time.sleep(0.5)
            exit_code = server.stop(timeout=30.0)
            server.logs.poll_files()
            safe_write_text(evidence / "logs" / f"{scenario}.log", evidence,
                            "evidence", server.logs.joined() + "\n", "server log")
            if info["shard_log"].is_file():
                safe_copy_file(info["shard_log"],
                               evidence / "logs" / f"{scenario}.server_log.txt",
                               evidence, "evidence", "shard log")
        text = server.logs.joined()
        if not maps_text and maps_path.is_file():
            maps_text = maps_path.read_text(encoding="utf-8")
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


def run_pause_diagnostic(
    *,
    game_dir: Path,
    source_dist: Path,
    work_root: Path,
    evidence: Path,
    protected_snapshot: Path,
    log_level: str,
    sim_hold: float,
    tick_window: float,
) -> bool:
    """Independent diagnostic for real dedicated-server pause API semantics."""
    scenario = "live_10_pause_diagnostic"
    print(f"[pause-diag] ===== {scenario} =====", flush=True)
    info = scenario_plan(
        scenario, index=12, probe_folders=("plugin_lg_probe",), game_dir=game_dir,
        source_dist=source_dist, work_root=work_root, evidence=evidence,
        log_level=log_level,
    )
    maps_path = evidence / "logs" / f"{scenario}_proc_maps.txt"
    diag_path = evidence / "logs" / f"{scenario}.json"
    for path in (maps_path, diag_path):
        if os.path.lexists(path):
            safe_unlink(path, evidence, "evidence", "stale diagnostic file")
    errors: list[str] = []
    report: dict = {"scenario": scenario, "samples": {}, "events": []}
    maps_text = ""
    exit_code = -1
    with ExitStack() as stack:
        stack.enter_context(stage_private_mod(game_dir, info["dist"], MOD_FOLDER))
        stack.enter_context(stage_private_mod(game_dir, PROBE_SIMPAUSE, "plugin_lg_probe"))
        gate_launch(info, scenario=scenario, game_dir=game_dir, evidence=evidence,
                    protected_snapshot=protected_snapshot)
        server = launch_server(argv=info["argv"], cwd=game_dir / "bin64",
                               env=info["env"])
        try:
            ready = server.wait_for("LG_WORLD_READY", 240.0)
            report["world_ready"] = ready
            if ready:
                time.sleep(2.0)
                try:
                    maps_text = Path(f"/proc/{server.pid}/maps").read_text(encoding="utf-8")
                    safe_write_text(maps_path, evidence, "evidence", maps_text,
                                    "proc maps")
                except OSError as exc:
                    errors.append(f"maps capture failed: {exc}")
                report["pause_diag_before"] = collect_pause_diagnostics(server, 10.0)
                pre_a = query_state(server, "diagpre", 10.0)
                time.sleep(tick_window)
                pre_b = query_state(server, "diagpre", 10.0)
                report["samples"]["pre_a"] = pre_a
                report["samples"]["pre_b"] = pre_b
                if pre_a is None or pre_b is None:
                    errors.append("diagnostic pre-pause Tick query timed out")
                elif not pre_a["api_ok"] or not pre_b["api_ok"] or pre_a["paused"]:
                    errors.append(f"diagnostic pre-pause state invalid: {pre_a} / {pre_b}")
                elif pre_b["tick"] <= pre_a["tick"]:
                    errors.append(
                        f"diagnostic Tick did not advance before pause: "
                        f"{pre_a['tick']} -> {pre_b['tick']}"
                    )
                net_ok, net_err = set_net_server_paused(server, True, 10.0)
                report["events"].append({
                    "kind": "TheNet:SetServerPaused(true)",
                    "ok": net_ok, "err": net_err,
                })
                time.sleep(1.0)
                report["pause_diag_after_net_pause"] = collect_pause_diagnostics(server, 10.0)
                net_a = query_state(server, "diagnet", 10.0)
                time.sleep(1.0)
                net_b = query_state(server, "diagnet", 10.0)
                report["samples"]["after_net_pause_a"] = net_a
                report["samples"]["after_net_pause_b"] = net_b
                if net_a and net_b and net_b["tick"] > net_a["tick"]:
                    report["events"].append({"kind": "TheNet pause did not freeze Tick"})
                else:
                    report["events"].append({"kind": "TheNet pause froze Tick"})
                net_off_ok, net_off_err = set_net_server_paused(server, False, 10.0)
                report["events"].append({
                    "kind": "TheNet:SetServerPaused(false)",
                    "ok": net_off_ok, "err": net_off_err,
                })
                time.sleep(0.5)
                debug_errors = verify_tick_pause_cycle(
                    server, hold_seconds=sim_hold, tick_window=tick_window,
                    timeout=10.0,
                )
                report["debug_pause_errors"] = list(debug_errors)
                errors.extend(debug_errors)
            else:
                errors.append("diagnostic world never became ready")
        finally:
            resume_pause_safely(server)
            exit_code = server.stop(timeout=30.0)
            server.logs.poll_files()
            text = server.logs.joined()
            report["server_exit_code"] = exit_code
            safe_write_text(evidence / "logs" / f"{scenario}.log", evidence,
                            "evidence", text + "\n", "server log")
            if info["shard_log"].is_file():
                safe_copy_file(info["shard_log"],
                               evidence / "logs" / f"{scenario}.server_log.txt",
                               evidence, "evidence", "shard log")
            if not maps_text and maps_path.is_file():
                maps_text = maps_path.read_text(encoding="utf-8")
    if exit_code != 0:
        errors.append(f"diagnostic server exit code={exit_code} (expected 0)")
    if not maps_text:
        errors.append("diagnostic proc maps not captured")
    report["errors"] = errors
    report["passed"] = not errors
    safe_write_text(diag_path, evidence, "evidence",
                    json.dumps(report, indent=2, sort_keys=True) + "\n",
                    "pause diagnostic report")
    print(f"[pause-diag] report={diag_path} passed={not errors}", flush=True)
    for event in report["events"]:
        print(f"[pause-diag] {event}", flush=True)
    if errors:
        for error in errors:
            print(f"[pause-diag] FAIL: {error}")
        return False
    print("[pause-diag] PASS: tick advance + debug pause stability + resume verified")
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scenarios", nargs="*", default=[])
    ap.add_argument("--negative-api-tick", action="store_true",
                    help="real negative control: a pre-paused server must fail the API Tick check "
                         "(process exits nonzero)")
    ap.add_argument("--pause-diagnostic", action="store_true",
                    help="independent dedicated-server pause API diagnostic (no pass claim)")
    ap.add_argument("--game-dir", type=Path, required=True,
                    help="private external-link-free game copy")
    ap.add_argument("--dist-unpacked", type=Path, required=True,
                    help="initialized evidence dist_root (private copy)")
    ap.add_argument("--evidence-root", type=Path, required=True,
                    help="explicitly initialized private evidence root")
    ap.add_argument("--protected-snapshot", type=Path, required=True,
                    help="frozen schema-2 full protected-host snapshot")
    ap.add_argument("--log-level", default="info",
                    help="Injector log_level for the dedicated server; "
                         "'unset' omits log_level (default/no-log-level A/B)")
    ap.add_argument("--hold-seconds", type=float, default=30.0)
    ap.add_argument("--tick-window", type=float, default=3.0)
    args = ap.parse_args(argv)
    log_levels = {"trace", "debug", "info", "warn", "warning", "error", "critical"}
    if args.log_level == "unset":
        args.log_level = None
    elif args.log_level not in log_levels:
        ap.error(f"invalid --log-level {args.log_level!r}; use unset or {sorted(log_levels)}")
    game_dir, source_dist, evidence, protected_snapshot = resolve_cli_paths(args)
    work_root = evidence / "work"
    safe_mkdir(work_root, evidence, "evidence", "work root")
    if args.negative_api_tick:
        ok = run_negative_api_tick(
            game_dir=game_dir, source_dist=source_dist, work_root=work_root,
            evidence=evidence, protected_snapshot=protected_snapshot,
            log_level=args.log_level, sim_hold=args.hold_seconds,
            tick_window=args.tick_window,
        )
        print(f"[runner] negative-api-tick control: {'unexpected PASS' if ok else 'FAIL as expected (exit 1)'}")
        return 0 if ok else 1
    if args.pause_diagnostic:
        ok = run_pause_diagnostic(
            game_dir=game_dir, source_dist=source_dist, work_root=work_root,
            evidence=evidence, protected_snapshot=protected_snapshot,
            log_level=args.log_level, sim_hold=args.hold_seconds,
            tick_window=args.tick_window,
        )
        print(f"[runner] pause-diagnostic: {'PASS' if ok else 'FAIL'}")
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
                    evidence=evidence, protected_snapshot=protected_snapshot,
                    log_level=args.log_level,
                )
            else:
                ok = run_scenario(
                    scenario, game_dir=game_dir, source_dist=source_dist,
                    work_root=work_root, evidence=evidence,
                    protected_snapshot=protected_snapshot,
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
