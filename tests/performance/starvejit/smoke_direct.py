#!/usr/bin/env python3
"""Boot DST with the repo Mod installed and smoke-test the direct/ccall bridge."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starvejit import runtime  # noqa: E402

SMOKE_LUA = r'''
local p = SpawnPrefab("pigman")
local n = 0
for i=1,200000 do
  if p.entity:IsValid() then n = n + 1 end
  if p.entity:HasTag("pig") then n = n + 1 end
  local x,y,z = p.Transform:GetWorldPosition()
  n = n + math.floor(x+y+z)
end
print("SMOKE_DONE", n)
'''.replace("\n", " ").strip()


def arm_for(ccall: str, direct: str) -> str:
    for arm, pair in runtime.ARM_ENV.items():
        if pair == (ccall, direct):
            return arm
    raise ValueError(f"unsupported ccall/direct pair: {ccall}/{direct}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ccall", default="1", choices=("0", "1"))
    parser.add_argument("--direct", default="1", choices=("0", "1"))
    runtime.add_common_arguments(parser)
    args = parser.parse_args()

    game, base_world, work_root, plugin_root, vm = runtime.prepare_run(args, "smoke")
    arm = arm_for(args.ccall, args.direct)
    try:
        with runtime.arm_session(
            game, base_world, plugin_root, work_root, arm, 0, "smoke", vm=vm,
        ) as run:
            proc = run.proc
            proc.send_lua(
                'print("SMOKE_ENV",_VERSION,type(rawget(_G,"jit")),type(rawget(_G,"ffi")))'
            )
            proc.send_lua(SMOKE_LUA)
            runtime.wait_for(proc, "SMOKE_DONE\t", 120, "smoke timeout")
            time.sleep(1)
            proc.send_lua("c_shutdown(false)")
            time.sleep(2)
            regs = run.verification.get("direct_bridge_registered", [])
            print("direct_bridge_registered:", regs, flush=True)
            exit_code = proc.exit_code()
            text = proc.logs.joined()
            for line in text.splitlines():
                if "SMOKE_" in line or "ERROR" in line or "error" in line.lower():
                    print(line[:240])
            return 0 if exit_code == 0 and "SMOKE_DONE\t" in text else 1
    except Exception as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
