import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness.game_dir import repo_root
from harness.lua_executor import run_local_spec


if __name__ == "__main__":
    bake = repo_root() / "tools/bake_plugin_options.lua"
    sys.exit(run_local_spec(bake, script_args=("--check",)))
