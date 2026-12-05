from __future__ import annotations

import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS))

from harness.lua_executor import run_local_spec


if __name__ == "__main__":
    script = Path(sys.argv[1]) if len(sys.argv) > 1 else TESTS / "lua_surface/luajit_surface_spec.lua"
    sys.exit(run_local_spec(script))
