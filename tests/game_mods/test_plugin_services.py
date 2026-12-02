"""Boot DST and verify that Lua services cross engine-owned mod environments."""
import contextlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

TESTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import write_offline_cluster
from harness.game_dir import find_server_exe, resolve_game_dir
from harness.inject_env import stage_inject_shell
from harness.launch import DedicatedProc
from harness.mods import injected_mod
from harness.skip import map_exit, skip_code


def main(injector, core_vm, vm, fixture):
    game_dir = resolve_game_dir()
    if game_dir is None or find_server_exe(game_dir) is None:
        return skip_code("DST dedicated binary not found")
    if not stage_inject_shell(game_dir):
        return 1

    installer = "ds_harness_luajit_puc"
    cases = [
        ("a", {"requires": ["probe.value", "probe.native.mix"]}, f"""
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
GLOBAL.assert(ctx.has_luajit == {str(vm == 'luajit').lower()})
GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameInjector") == nil)
GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameLuaInjector") == nil)
GLOBAL.assert(ctx.services:get("probe.value")() == "ds_harness_service_z")
local mix = ctx.services:get("probe.native.mix")
GLOBAL.assert(mix("A", -64, 2.5, 10.25, true) == 12.75)
GLOBAL.assert(mix("A", -64, 2.5, 10.25, false) == -1)
print("[probe] plugin service available")
"""),
        ("z", {"provides": ["probe.value"]}, """
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
ctx.services:publish("probe.value", function() return owner_ready end)
"""),
        ("broken", {"provides": ["probe.broken"]}, """
local ctx = ...
ctx.services:publish("probe.broken", function() return true end)
GLOBAL.error("provider startup failed")
"""),
        ("dependent", {"requires": ["probe.broken"]}, """
print("[probe] failed provider leaked")
"""),
        ("cycle_a", {"requires": ["probe.cycle_b"], "provides": ["probe.cycle_a"]},
         'print("[probe] cyclic entry ran")'),
        ("cycle_b", {"requires": ["probe.cycle_a"], "provides": ["probe.cycle_b"]},
         'print("[probe] cyclic entry ran")'),
        ("duplicate_a", {"provides": ["probe.duplicate"]},
         'print("[probe] duplicate entry ran")'),
        ("duplicate_b", {"provides": ["probe.duplicate"]},
         'print("[probe] duplicate entry ran")'),
    ]
    with tempfile.TemporaryDirectory(prefix="dst_plugin_services_") as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        core_vm = Path(core_vm).resolve()
        fixture = Path(fixture).resolve()
        plugin_root = work / "plugins"
        shutil.copytree(core_vm.parent, plugin_root / core_vm.parent.name)
        shutil.copytree(core_vm.parents[2] / "deps", work / "deps")
        native = plugin_root / fixture.stem
        native.mkdir()
        shutil.copy2(fixture, native)
        (native / "modinfo.lua").write_text('name = "Lua bridge fixture"\n', encoding="ascii")
        (native / "plugin.json").write_text(json.dumps({
            "id": "probe.native",
            "native": {"entry": fixture.stem, "provides": [
                {"id": "probe.native.mix", "expose_to_lua": True},
            ]},
        }), encoding="ascii")
        stack.enter_context(injected_mod(game_dir, TESTS_DIR.parent / "Mod", installer))
        mods = [installer]
        for name, manifest, source in cases:
            folder = "ds_harness_service_" + name
            path = work / folder
            path.mkdir()
            (path / "modinfo.lua").write_text(
                f'name = "{folder}"\ndescription = "Service test"\nauthor = "Test"\n'
                'version = "1"\napi_version = 10\ndst_compatible = true\npriority = 3e53\n',
                encoding="ascii",
            )
            mod_entry = ('GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameInjector") == nil)\n'
                         'GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameLuaInjector") == nil)\n'
                         "owner_ready = modname\n")
            for filename in ("modmain.lua", "modworldgenmain.lua"):
                (path / filename).write_text(mod_entry, encoding="ascii")
            (path / "entry.lua").write_text(source, encoding="ascii")
            (path / "plugin.json").write_text(json.dumps({
                "id": "probe." + name, "lua": {"entry": "entry.lua", **manifest},
            }), encoding="ascii")
            stack.enter_context(injected_mod(game_dir, path, folder))
            mods.append(folder)

        persist = work / "persist"
        cluster = "DsHarnessPluginServices"
        log = write_offline_cluster(persist, cluster)
        overrides = "return {" + ",".join(f'["{mod}"]={{enabled=true}}' for mod in mods) + "}\n"
        log.parents[1].joinpath("modoverrides.lua").write_text(overrides, encoding="ascii")
        log.parents[2].joinpath("modoverrides.lua").write_text(overrides, encoding="ascii")
        proc = DedicatedProc()
        try:
            proc.start(game_dir, persist, cluster, "Master", force_mods=";".join(mods), extra_env={
                "DS_LUAJIT_INJECTOR": str(Path(injector).resolve()),
                "DS_LUAJIT_PLUGIN_DIR": str(plugin_root),
            })
            ok = all(proc.logs.wait_any([message], 30) is not None for message in (
                "ReplaceLuaModule OK vm=" + vm,
                "[probe] plugin service available",
                "probe.dependent skipped: missing service: probe.broken",
                "probe.cycle_a: service dependency cycle",
                "probe.duplicate_a: probe.duplicate provided by",
            ))
        finally:
            proc.stop()

        forbidden = ("[probe] failed provider leaked", "[probe] cyclic entry ran",
                     "[probe] duplicate entry ran")
        return 0 if ok and not any(proc.logs.contains(marker) for marker in forbidden) else 1


if __name__ == "__main__":
    sys.exit(map_exit(main(*sys.argv[1:])))
