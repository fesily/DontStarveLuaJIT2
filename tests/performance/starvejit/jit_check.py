#!/usr/bin/env python3
"""Verify the EnabledJIT configuration switch and runtime JIT state."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starvejit import runtime  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enabled-jit", choices=("0", "1"), default="1",
                        help="EnabledJIT mod configuration option to inject and verify")
    runtime.add_common_arguments(parser)
    args = parser.parse_args()

    game, base_world, work_root, plugin_root, vm = runtime.prepare_run(args, "jit-check")
    try:
        with runtime.arm_session(
            game, base_world, plugin_root, work_root, "off", 0, "jit-check",
            vm=vm, enabled_jit=args.enabled_jit == "1",
        ) as run:
            proc = run.proc
            print("JIT verification:", json.dumps(run.verification, sort_keys=True),
                  flush=True)
            time.sleep(1)
            proc.send_lua("c_shutdown(false)")
            time.sleep(2)
            return 0 if proc.exit_code() == 0 else 1
    except Exception as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
