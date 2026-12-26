#!/usr/bin/env python3
"""L-G: verify plugin loading and direct API Tick/pause/resume on a dedicated server."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from contextlib import ExitStack
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(SELF) not in sys.path:
    sys.path.insert(0, str(SELF))

from harness.cluster import enable_mod_in_shard  # noqa: E402
from harness.executor import dedicated_executor, run_dedicated_case  # noqa: E402
from harness.inject_env import _real_injector  # noqa: E402
from harness.launch import DedicatedProc  # noqa: E402
from harness.resources import temporary_path  # noqa: E402
from isolation import manifest_sha256  # noqa: E402
from sim_pause_checks import verify_tick_pause_cycle  # noqa: E402

PROBE_FOLDER = "plugin_lg_probe"
TOOLCHAIN = "workshop-3444078585"
TOKEN_PREFIX = "[lg_probe] TOKEN "

T_INJECT = float(os.environ.get("LG_T_INJECT", "60"))
T_WORLD = float(os.environ.get("LG_T_WORLD", "300"))
T_HOLD = float(os.environ.get("LG_T_HOLD", "30"))
T_TICK_WINDOW = float(os.environ.get("LG_T_TICK_WINDOW", "3"))
T_SHUTDOWN = float(os.environ.get("LG_T_SHUTDOWN", "60"))

FATAL_PATTERNS = ("access violation", "exception_access_violation", "fatal error", "pure virtual")
SIGNATURE_RUN = "[plugin_core_vm] running signature + ReplaceLuaModule"
NATIVE_PLUGIN_LOADED = "[native-sdk] loaded module: "
INJECT_LOG_MARKERS = (
    ("LG_INJECT_OK", ("[core.vm]", "signature + ReplaceLuaModule OK")),
    ("LG_PLUGINS_OK", ("[native-sdk] loaded module:", "core.vm")),
)


def stage_toolchain(game_dir: Path, cleanup: ExitStack) -> dict[str, str]:
    # The exact VM type marker comes from the toolchain's modmain.lua.
    injector = _real_injector(game_dir)
    if not injector:
        raise FileNotFoundError("present requires a complete Injector mod package")
    source = injector.resolve().parent
    for name in ("modmain.lua", "modworldgenmain.lua", "modinfo.lua"):
        if not (source / name).is_file():
            raise FileNotFoundError(source / name)
    if not (source / "plugins").is_dir():
        raise FileNotFoundError(source / "plugins")
    expected = manifest_sha256(source)
    dest = game_dir / "mods" / TOOLCHAIN
    cleanup.enter_context(temporary_path(dest))
    shutil.copytree(source, dest)
    if manifest_sha256(dest) != expected:
        raise RuntimeError("staged toolchain differs from the source package")
    env = {
        "DS_LUAJIT_INJECTOR_DIR": str(dest),
        "DS_LUAJIT_INJECTOR": str(dest / injector.name),
        "DS_LUAJIT_PLUGIN_DIR": str(dest / "plugins"),
    }
    if sys.platform.startswith("linux"):
        stub = dest / "bin64/linux/lib64/libInjector.so"
        if not stub.is_file():
            raise FileNotFoundError(stub)
        env["LD_PRELOAD"] = str(stub)
        env["LD_LIBRARY_PATH"] = os.pathsep.join(map(str, (dest / "deps", dest)))
    return env


def stage_core_vm_absent(game_dir: Path, cleanup: ExitStack) -> None:
    """Hide plugin_core_vm's native module, restoring it after the launch."""
    candidates: list[Path] = []
    if plugin_dir := os.environ.get("DS_LUAJIT_PLUGIN_DIR"):
        root = Path(plugin_dir)
        candidates.extend([
            root / "plugin_core_vm" / "plugin_core_vm.so",
            root / "plugin_core_vm" / "plugin_core_vm.dll",
        ])
    candidates.extend([
        game_dir / "bin64" / "plugins" / "plugin_core_vm" / "plugin_core_vm.so",
        game_dir / "bin64" / "plugins" / "plugin_core_vm.dll",
    ])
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
    if "LG_API_READY" not in tokens:
        print("[lg] probe did not emit direct API readiness marker", file=sys.stderr)
        return False
    api_line = next(
        (line for line in log.splitlines() if f"{TOKEN_PREFIX}LG_API_READY" in line), "")
    api_body = api_line.partition(f"{TOKEN_PREFIX}LG_API_READY")[2].strip()
    api_fields = dict(
        part.split("=", 1) for part in api_body.split() if "=" in part
    )
    if api_fields.get("api_ok") != "true" or api_fields.get("paused") != "false":
        print(f"[lg] probe API readiness invalid: {api_fields}", file=sys.stderr)
        return False
    tick_text = api_fields.get("tick", "")
    try:
        float(tick_text)
    except ValueError:
        print(f"[lg] probe API tick is not numeric: {api_fields}", file=sys.stderr)
        return False
    inject_ok = "LG_INJECT_OK" in tokens
    plugins_ok = (
        f"{NATIVE_PLUGIN_LOADED}debug.dummy" in log
        and f"{NATIVE_PLUGIN_LOADED}save.fork" in log
    )
    if "LG_INJECT_SCRUBBED" not in tokens:
        print("[lg] normal mod did not report scrubbed injector globals", file=sys.stderr)
        return False
    if "LG_INJECT_LEAK" in tokens:
        print("[lg] injector globals leaked into a normal mod", file=sys.stderr)
        return False

    if scenario == "present":
        if "[core.vm] signature + ReplaceLuaModule OK vm=luajit" not in log:
            print("[lg] present: missing core.vm LuaJIT replacement marker", file=sys.stderr)
            return False
        if "[luajit]\tcurrent vm type: \tjit\ttarget vm type: \tjit" not in log:
            print("[lg] present: missing tab-separated VM type line", file=sys.stderr)
            return False
        if not inject_ok or "LG_PLUGINS_OK" not in tokens:
            print("[lg] present: expected LG_INJECT_OK and LG_PLUGINS_OK", file=sys.stderr)
            return False
        if not plugins_ok:
            print("[lg] present: native plugin load evidence missing", file=sys.stderr)
            return False
        return True

    if scenario == "absent":
        evidence = (
            "[core.vm] FORCE_NO_CORE_VM=1",
            "[core.vm] module not found (optional):",
            "[core.vm] signature/replace path skipped",
        )
        if not any(marker in log for marker in evidence):
            print("[lg] absent: missing FORCE_NO_CORE_VM evidence", file=sys.stderr)
            return False
    else:
        # vm_disabled intentionally skips signature/replace without a replacement log.
        if "[core.vm] force-running signature + ReplaceLuaModule" in log:
            print("[lg] vm_disabled: signature path unexpectedly started", file=sys.stderr)
            return False
    if inject_ok:
        print(f"[lg] NOTE: LG_INJECT_OK appeared in scenario={scenario}")
    if SIGNATURE_RUN in log:
        print(f"[lg] {scenario}: signature path should not run", file=sys.stderr)
        return False
    if not plugins_ok:
        print(f"[lg] {scenario}: native plugin load evidence missing", file=sys.stderr)
        return False
    return True


def check_server(server: DedicatedProc, scenario: str) -> bool:
    if not wait_markers(server, ("LG_MOD_LOADED",), T_INJECT):
        return False
    if not wait_markers(server, ("LG_WORLD_READY",), T_WORLD):
        return False
    if not wait_markers(server, ("LG_API_READY",), 30):
        return False

    print(f"[lg] verifying Tick/pause/resume via server API (hold={T_HOLD}s, window={T_TICK_WINDOW}s)")
    errors = verify_tick_pause_cycle(
        server,
        hold_seconds=T_HOLD,
        tick_window=T_TICK_WINDOW,
        timeout=10.0,
        log=lambda message: print(message),
    )
    if errors:
        for error in errors:
            print(f"[lg] {scenario}: FAIL: {error}", file=sys.stderr)
        return False

    log = live_log(server)
    if log is None:
        return False
    return evaluate_scenario(scenario, log)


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
        cluster_ini = executor.shard_log.parent.parent / "cluster.ini"
        cluster_ini.write_text(
            cluster_ini.read_text(encoding="utf-8").replace(
                "pause_when_empty = true", "pause_when_empty = false"),
            encoding="utf-8",
        )
        executor.install_mod(SELF / "probe_mod", PROBE_FOLDER)

        force_mods = PROBE_FOLDER
        extra_env = {}
        if args.scenario == "present":
            extra_env = stage_toolchain(executor.game_dir, cleanup)
            force_mods = f"{PROBE_FOLDER};{TOOLCHAIN}"
        elif args.scenario == "absent":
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
            if args.scenario == "present":
                lines = server.logs.joined().splitlines()
                for marker, key in (
                    ("[ds-bootstrap] loaded Injector: ", "DS_LUAJIT_INJECTOR"),
                    ("[ds-plugin] info: plugin root: ", "DS_LUAJIT_PLUGIN_DIR"),
                ):
                    paths = {Path(line.partition(marker)[2].strip()) for line in lines if marker in line}
                    if paths != {Path(extra_env[key])}:
                        print(f"[lg] unexpected {key} load paths: {paths}", file=sys.stderr)
                        return 1
        log = server.logs.joined()
        if server.exit_code() != 0 or any(pattern in log.lower() for pattern in FATAL_PATTERNS):
            print(f"[lg] abnormal shutdown: exit={server.exit_code()}", file=sys.stderr)
            return 1
        if "]: Shutting down" not in log:
            print("[lg] missing engine shutdown marker", file=sys.stderr)
            return 1
        if sys.platform.startswith("linux") and "[native-sdk] host shutdown complete: session closed" not in log:
            print("[lg] missing native SDK shutdown marker", file=sys.stderr)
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
