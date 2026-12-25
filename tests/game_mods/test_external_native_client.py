"""Exercise external native discovery in a real DST client before VM startup."""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import sys
from tempfile import mkdtemp
import time

TESTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import remove_persist_tree
from harness.game_dir import find_client_exe, resolve_game_dir
from harness.inject_env import stage_inject_shell
from harness.mods import injected_mod, set_native_module_id
from harness.network import ensure_steam_appid, start_client
from harness.skip import map_exit, skip_code


def main(injector, core_vm, vm, fixture):
    game = resolve_game_dir(client=True)
    if game is None or find_client_exe(game) is None:
        return skip_code("DST client binary not found")
    with ExitStack() as cleanup:
        work = Path(mkdtemp(prefix="ds_native_client_"))
        cleanup.callback(remove_persist_tree, work)
        plugin_root = work / "plugins"
        core_vm = Path(core_vm).resolve()
        fixture = Path(fixture).resolve()
        shutil.copytree(core_vm.parent, plugin_root / core_vm.parent.name)
        shutil.copytree(core_vm.parents[2] / "deps", work / "deps")
        shutil.copytree(core_vm.parents[2] / "sdk", work / "sdk")
        for name in ("ds_native_client", "ds_native_client_off"):
            mod = work / name
            mod.mkdir()
            shutil.copy2(fixture, mod)
            set_native_module_id(mod / fixture.name, "probe." + name)
            (mod / "modinfo.lua").write_text(f'''
name = "{name}"
description = "Native startup probe"
author = "Test"
version = "1"
api_version = 10
dst_compatible = true
client_only_mod = false
configuration_options = {{
    {{name = "EnableProbe", default = false, options = {{
        {{description = "On", data = true}}, {{description = "Off", data = false}}
    }}}},
    {{name = "ProbeValue", default = 0, options = {{
        {{description = "Zero", data = 0}}, {{description = "Answer", data = 42}}
    }}}}
}}
''', encoding="ascii")
            (mod / "plugin.json").write_text(json.dumps({
                "id": "probe." + name,
                "native": {"entry": fixture.stem, "enabled_by": "EnableProbe",
                           "provides": [{"id": "probe.native.mix", "expose_to_lua": True}]},
            }), encoding="ascii")
            cleanup.enter_context(injected_mod(game, mod, name))

        # Isolate the startup account and its local config from the user's profile.
        persist = work / "persist"
        save = persist / "DoNotStarveTogether" / "424242" / "client_save"
        config = save / "mod_config_data"
        config.mkdir(parents=True)
        (save / "modindex_dev").write_text(
            "KLEI     1return {ds_native_client={enabled=true},"
            "ds_native_client_off={enabled=false}}\n", encoding="ascii")
        for name in ("ds_native_client", "ds_native_client_off"):
            (config / f"modconfiguration_{name}_dev_CLIENT").write_text(
                'KLEI     1return {{name="EnableProbe", saved=true},'
                '{name="ProbeValue", saved=42}}\n', encoding="ascii")
            (config / f"modconfiguration_{name}_dev").write_text(
                'KLEI     1return {{name="EnableProbe", saved=false}}\n', encoding="ascii")

        if not stage_inject_shell(game, restore=cleanup):
            return 1
        ensure_steam_appid(game, cleanup)
        client = start_client(game, "", {
            "DS_LUAJIT_INJECTOR": str(Path(injector).resolve()),
            "DS_LUAJIT_PLUGIN_DIR": str(plugin_root),
            "DS_LUAJIT_TEST_STEAM_ACCOUNT_ID": "424242",
            "lua_vm_type": "jit" if vm == "luajit" else "game",
        }, persist_root=persist)
        cleanup.callback(client.stop, timeout=0)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and client.alive() and not client.fatal:
            joined = "\n".join(client.lines)
            replaced = joined.find("ReplaceLuaModule OK vm=" + vm)
            if replaced >= 0:
                started = joined.find("[probe] external native started")
                return int(not (0 <= started < replaced and
                                "ds_native_client_off: registered:" not in joined))
            time.sleep(0.25)
        joined = "\n".join(client.lines)
        if ("Steam must be running to play this game (SteamAPI_Init() failed)" in joined
                and "[probe] external native started" not in joined):
            return skip_code("Steam client is not running; DST exited before native startup")
        print(joined[-12000:])
        return 1


if __name__ == "__main__":
    sys.exit(map_exit(main(*sys.argv[1:])))
