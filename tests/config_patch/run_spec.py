"""Run the config patch Lua spec outside CTest."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness.lua_executor import run_local_spec


if __name__ == "__main__":
    sys.exit(run_local_spec(Path(__file__).with_name("config_patch_screen_spec.lua")))
