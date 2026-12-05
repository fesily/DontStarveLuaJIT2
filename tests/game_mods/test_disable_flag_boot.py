#!/usr/bin/env python3
"""Game test: the Lua mod loads while the native injector is disabled.

The flag `-DontStarveInjectorDisable` makes `Inject()` return before the
signature/VM work, so the installer hand-off is unavailable. The mod itself is
still enabled by the engine (`modoverrides.lua`), which is exactly the mismatched
install users hit: Lua side present, native side off.

Without the installer hand-off, the mod only reports the install-failure notice.
The worldgen entry applies the same gate.

Assertions
  1. ``[luajit] native GameInjector missing``  - the notice is the only thing that ran;
  2. no ``MOD ERROR`` or installer runtime activity;
  3. ``Sim paused``                           - the shard still comes up (an inert mod
     does not block startup);
  4. no fault: the process stays alive, no access violation / fail-fast, exit 0 after
     a graceful shutdown.

Exit codes: 0 PASS, 1 FAIL, 2 SKIP (mapped by :func:`harness.skip.map_exit`).
"""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import enable_mod_in_shard  # noqa: E402
from harness.executor import dedicated_executor, run_dedicated_case  # noqa: E402
from harness.logs import tail  # noqa: E402

MOD_SRC = TESTS_DIR.parent / "Mod"
FOLDER_NAME = "ds_harness_no_native"
CLUSTER = "DsHarnessDisableFlag"
# Bare token: InjectorConfig::EnvOrCmdOptFlag::operator bool matches the substring
# `-<key>` on the command line, so no value is needed.
DISABLE_FLAG = "-DontStarveInjectorDisable"

NOTICE = "[luajit] native GameInjector missing"
LOADED_ANYWAY = (
    "MOD ERROR",
    "modimport: ../mods/ds_harness_no_native/",
    "puc dump source cleared",
)
WORLD_READY_EVIDENCE = ("Sim paused",)
ENGINE_CRASH_EVIDENCE = (
    "Access violation",
    "EXCEPTION_ACCESS_VIOLATION",
    "Fatal Error",
    "pure virtual",
)

T_NOTICE = float(os.environ.get("DS_T_DISABLE_NOTICE", "120"))
T_WORLD = float(os.environ.get("DS_T_DISABLE_WORLD", "300"))

# Statuses that mean the process faulted rather than shut down.
FAULT_STATUSES = {0xC0000409, 0xC0000005, 0xC0000006}
for _sig in ("SIGSEGV", "SIGBUS"):
    if hasattr(signal, _sig):
        FAULT_STATUSES.add(-getattr(signal, _sig))


def _fmt_status(status: int | None) -> str:
    return "running" if status is None else f"{status} (0x{status & 0xFFFFFFFF:08X})"


def main() -> int:
    with dedicated_executor(CLUSTER) as executor:
        print(f"[harness] mod_src={MOD_SRC}")
        overrides = enable_mod_in_shard(executor.shard_log, FOLDER_NAME)
        print(f"[harness] modoverrides={overrides}")
        executor.install_mod(MOD_SRC, FOLDER_NAME)
        with executor.server(extra_args=[DISABLE_FLAG]) as proc:
            ok_notice = proc.logs.wait_any([NOTICE], T_NOTICE) is not None
            ok_world = ok_notice and proc.logs.wait_any(WORLD_READY_EVIDENCE, T_WORLD) is not None
            alive = proc.alive()
            status = proc.exit_code()
        exit_code = proc.exit_code()

    loaded = [pattern for pattern in LOADED_ANYWAY if proc.logs.contains(pattern)]
    crashes = [pattern for pattern in ENGINE_CRASH_EVIDENCE if proc.logs.contains(pattern)]
    faulted = status in FAULT_STATUSES or exit_code in FAULT_STATUSES
    clean_exit = exit_code == 0

    if ok_notice and ok_world and alive and not loaded and not crashes and not faulted and clean_exit:
        print(
            "[harness] PASS: with "
            f"{DISABLE_FLAG} the mod kept only the install-failure notice "
            f"({NOTICE!r}), loaded nothing else, and the server idled (exit 0)"
        )
        print(f"[harness] exit status {_fmt_status(status)} -> {exit_code}")
        return 0

    print(
        f"[harness] FAIL: notice={ok_notice} world_ready={ok_world} alive={alive} "
        f"loaded_anyway={loaded or 'none'} crashes={crashes or 'none'} "
        f"status={_fmt_status(status)} exit={exit_code} faulted={faulted}"
    )
    if loaded:
        print("[harness] the mod loaded modules it must skip when the native side is absent")
    print("[harness] --- log tail ---")
    print(tail(proc.logs.joined()))
    return 1


if __name__ == "__main__":
    sys.exit(run_dedicated_case(main))
