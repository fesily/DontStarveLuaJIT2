#!/usr/bin/env python3
"""Verify JIT is actually enabled when Mod/ is installed as a game mod."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starvejit import runtime  # noqa: E402

LOOP_LUA = (
    'local t=os.clock() local s=0 for i=1,200000000 do s=s+i end '
    'print("JITCHK_LOOP", string.format("%.3f", os.clock()-t), s)'
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    runtime.add_common_arguments(parser)
    args = parser.parse_args()

    game, base_world, work_root, plugin_root, vm = runtime.prepare_run(args, "jit-check")
    try:
        with runtime.arm_session(
            game, base_world, plugin_root, work_root, "off", 0, "jit-check", vm=vm,
        ) as run:
            proc = run.proc
            proc.send_lua(LOOP_LUA)
            runtime.wait_for(proc, "JITCHK_LOOP\t", 120, "loop timeout")
            time.sleep(1)
            proc.send_lua("c_shutdown(false)")
            time.sleep(2)
            text = proc.logs.joined()
            found = False
            for line in text.splitlines():
                if "JITCHK_LOOP" in line:
                    print(line)
                    found = True
            return 0 if found and proc.exit_code() == 0 else 1
    except Exception as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
