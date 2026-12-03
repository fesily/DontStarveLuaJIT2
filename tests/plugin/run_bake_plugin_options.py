import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness.lua_executor import run_local_spec


if __name__ == "__main__":
    script = Path(__file__).with_name("bake_plugin_options_spec.lua")
    sys.exit(run_local_spec(script, env={"BAKE_PLUGIN_OPTIONS_AS_MODULE": "1"}))
