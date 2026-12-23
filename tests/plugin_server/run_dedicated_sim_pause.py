#!/usr/bin/env python3
"""L-G: verify plugin loading and a stable simulation pause on a dedicated server."""

from __future__ import annotations

import argparse
import os
import sys
import time
from contextlib import ExitStack
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import enable_mod_in_shard  # noqa: E402
from harness.executor import dedicated_executor, run_dedicated_case  # noqa: E402
from harness.launch import DedicatedProc  # noqa: E402
from harness.resources import temporary_path  # noqa: E402

PROBE_FOLDER = "plugin_lg_probe"
TOKEN_PREFIX = "[lg_probe] TOKEN "

T_INJECT = float(os.environ.get("LG_T_INJECT", "60"))
T_WORLD = float(os.environ.get("LG_T_WORLD", "300"))
T_HOLD = float(os.environ.get("LG_T_HOLD", "30"))
T_SHUTDOWN = float(os.environ.get("LG_T_SHUTDOWN", "60"))

FATAL_PATTERNS = ("access violation", "exception_access_violation", "fatal error", "pure virtual")
SIGNATURE_RUN = "[plugin_core_vm] running signature + ReplaceLuaModule"
NATIVE_PLUGINS = (
    "[DynamicPluginLoader] loaded:",
    "[plugin_dummy]",
    "[plugin_network_rpc]",
    "[plugin_save_fork]",
    "[plugin_sim_lagcomp]",
)
INJECT_LOG_MARKERS = (
    ("LG_INJECT_OK", ("[core.vm]", "signature + ReplaceLuaModule OK")),
    ("LG_PLUGINS_OK", ("[DynamicPluginLoader] loaded:", "plugin_core_vm")),
    ("LG_PLUGINS_OK", ("[native-sdk] loaded module:", "core.vm")),
)


def stage_core_vm_absent(game_dir: Path, cleanup: ExitStack) -> None:
    """Hide a flat Windows module if present, restoring it after the launch."""
    candidates = []
    if plugin_dir := os.environ.get("DS_LUAJIT_PLUGIN_DIR"):
        candidates.append(Path(plugin_dir) / "plugin_core_vm.dll")
    candidates.append(game_dir / "bin64" / "plugins" / "plugin_core_vm.dll")
    for candidate in candidates:
        if candidate.is_file():
            cleanup.enter_context(temporary_path(candidate))
            print(f"[lg] temporarily hid {candidate}")
            break


def log_tokens(log: str) -> set[str]:
    tokens = set()
    for line in log.splitlines():
        _, prefix, payload = line.partition(TOKEN_PREFIX)
        if prefix and (fields := payload.split(None, 1)):
            tokens.add(fields[0])
        for token, needles in INJECT_LOG_MARKERS:
            if token not in tokens and all(needle in line for needle in needles):
                tokens.add(token)
    return tokens


def live_log(server: DedicatedProc) -> str | None:
    server.logs.poll_files()
    log = server.logs.joined()
    if any(pattern in log.lower() for pattern in FATAL_PATTERNS):
        print("[lg] fatal pattern in server output", file=sys.stderr)
    elif f"{TOKEN_PREFIX}LG_SIM_PAUSE_FAILED " in log:
        print("[lg] sim pause failed", file=sys.stderr)
    elif not server.alive():
        print(f"[lg] server exited early ({server.exit_code()})", file=sys.stderr)
    else:
        return log
    return None


def wait_markers(server: DedicatedProc, names: tuple[str, ...], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    pending = set(names)
    while True:
        log = live_log(server)
        if log is None:
            return False
        for token in sorted(pending & log_tokens(log)):
            print(f"[lg] marker ok: {token}")
            pending.remove(token)
        if not pending:
            return True
        if time.monotonic() >= deadline:
            print(f"[lg] timeout waiting markers: {sorted(pending)}", file=sys.stderr)
            return False
        time.sleep(0.25)


def evaluate_scenario(scenario: str, log: str) -> bool:
    tokens = log_tokens(log)
    inject_ok = "LG_INJECT_OK" in tokens
    plugins_ok = any(marker in log for marker in NATIVE_PLUGINS)
    if "LG_INJECT_SCRUBBED" in tokens:
        print("[lg] injector tables scrubbed (expected for a stock mod)")

    if scenario == "present":
        if "[core.vm] module mapped:" not in log and "[native-sdk] loaded module: core.vm" not in log:
            print("[lg] WARN: missing '[core.vm] module mapped' evidence")
        if not inject_ok or "LG_PLUGINS_OK" not in tokens:
            print("[lg] present: expected LG_INJECT_OK and LG_PLUGINS_OK", file=sys.stderr)
            return False
        return True

    if scenario == "absent":
        evidence = (
            "[core.vm] FORCE_NO_CORE_VM=1",
            "[core.vm] module not found (optional):",
            "[core.vm] signature/replace path skipped",
        )
    else:
        evidence = ("[core.vm] Lua VM path disabled",)
    if not any(marker in log for marker in evidence):
        print(f"[lg] WARN: missing explicit {scenario} evidence")
    if inject_ok:
        print(f"[lg] NOTE: LG_INJECT_OK appeared in scenario={scenario}")
    if SIGNATURE_RUN in log:
        print(f"[lg] {scenario}: signature path should not run", file=sys.stderr)
    if not plugins_ok:
        print(f"[lg] {scenario}: native plugin load evidence missing", file=sys.stderr)
    return SIGNATURE_RUN not in log and plugins_ok


def check_server(server: DedicatedProc, scenario: str) -> bool:
    if not wait_markers(server, ("LG_MOD_LOADED",), T_INJECT):
        return False
    if not wait_markers(server, ("LG_WORLD_READY", "LG_SIM_PAUSED"), T_WORLD):
        return False

    print(f"[lg] holding stable pause for {T_HOLD}s...")
    deadline = time.monotonic() + T_HOLD
    while True:
        log = live_log(server)
        if log is None:
            print("[lg] lost stability during hold", file=sys.stderr)
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return evaluate_scenario(scenario, log)
        time.sleep(min(0.5, remaining))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", default=os.environ.get("LG_CLUSTER", "LGPluginTest"))
    parser.add_argument("--game-dir", type=Path)
    parser.add_argument(
        "--scenario",
        default=os.environ.get("LG_SCENARIO", "present"),
        choices=("present", "absent", "vm_disabled"),
    )
    args = parser.parse_args(argv)

    with dedicated_executor(args.cluster, game_dir=args.game_dir) as executor, ExitStack() as cleanup:
        stable_marker = Path(os.environ.get("LG_MARKER_DIR", str(SELF / "_markers"))) / "LG_STABLE"
        stable_marker.unlink(missing_ok=True)
        executor.install_mod(SELF / "probe_mod", PROBE_FOLDER)

        force_mods = PROBE_FOLDER
        extra_env = {}
        if args.scenario == "absent":
            stage_core_vm_absent(executor.game_dir, cleanup)
            extra_env["DS_LUAJIT_FORCE_NO_CORE_VM"] = "1"
        elif args.scenario == "vm_disabled":
            extra_env["DS_LUAJIT_FORCE_DISABLE_VM"] = "1"

        if args.scenario != "present":
            enable_mod_in_shard(executor.shard_log, PROBE_FOLDER)
            force_mods = ""

        with executor.server(
            force_mods=force_mods, extra_env=extra_env, shutdown_timeout=T_SHUTDOWN,
        ) as server:
            if not check_server(server, args.scenario):
                return 1
            stable_marker.parent.mkdir(parents=True, exist_ok=True)
            stable_marker.write_text("1", encoding="utf-8")
            print("[lg] LG_STABLE written")

    print(f"[lg] PASS core profile scenario={args.scenario}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run_dedicated_case(main, sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(1)
