"""Boot DST and verify that Lua services cross engine-owned mod environments."""
import json
from pathlib import Path
import shutil
import sys
from uuid import uuid4

TESTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS_DIR))

from harness.executor import dedicated_executor, run_dedicated_case
from harness.mods import set_native_module_id


def main(injector, core_vm, vm, fixture):
    installer = "workshop-3444078585"
    probe_name = f"ds_storage_{uuid4().hex}.json"
    cases = [
        ("a", {"requires": ["probe.value", "probe.native.mix", "io2"]}, f"""
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
GLOBAL.assert(ctx.has_luajit == {str(vm == 'luajit').lower()})
GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameInjector") == nil)
GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameLuaInjector") == nil)
GLOBAL.assert(type(ctx.injector) == "table" and type(ctx.game_lua_injector) == "table")
GLOBAL.assert(io == GLOBAL.io and GLOBAL.rawget(GLOBAL, "io2") == nil)
GLOBAL.assert(GLOBAL.rawget(GLOBAL.os, "getenv") == nil)
GLOBAL.assert(type(os.getenv) == "function")
GLOBAL.assert(os.getenv("DS_LUAJIT_INJECTOR") ~= nil)
local host_io = GLOBAL.assert(ctx.services:get("io2"))()
GLOBAL.assert(host_io ~= io and type(host_io.open) == "function")
local helper_file = GLOBAL.assert(host_io.open(MODROOT .. "helper.lua", "r"))
GLOBAL.assert(helper_file:read("*a"):find("ds_surface_main", 1, true))
GLOBAL.assert(helper_file:close())
if not GLOBAL.rawget(GLOBAL, "WORLDGEN_MAIN") then
    local file = assert(io.open("unsafedata/{probe_name}", "w"))
    assert(file:write("save"))
    assert(file:close())
end
local owner_name, injector, framework, shared_io = ctx.services:get("probe.value")()
GLOBAL.assert(owner_name == "ds_hs_z")
GLOBAL.assert(injector == ctx.injector and framework == ctx.game_lua_injector)
GLOBAL.assert(shared_io == host_io)
ds_surface_main = 1
GLOBAL.ds_surface_explicit = 2
local helper_env, update, declare = ctx.import("helper.lua")
GLOBAL.assert(helper_env == GLOBAL.getfenv(1))
GLOBAL.assert(GLOBAL.rawget(env, "ds_surface_main") == nil)
update()
GLOBAL.assert(GLOBAL.ds_surface_main == 3 and GLOBAL.ds_surface_explicit == 2)
local ok, err = GLOBAL.pcall(declare)
GLOBAL.assert(not ok and string.find(err, "ds_surface_callback", 1, true))
local mix = ctx.services:get("probe.native.mix")
GLOBAL.assert(mix("A", -64, 2.5, 10.25, true) == 12.75)
GLOBAL.assert(mix("A", -64, 2.5, 10.25, false) == -1)
print("[probe] plugin service available " ..
    (GLOBAL.rawget(GLOBAL, "WORLDGEN_MAIN") and "worldgen" or "main"))
"""),
        ("z", {"provides": ["probe.value"]}, """
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
ctx.services:publish("probe.value", function()
    return owner_ready, ctx.injector, ctx.game_lua_injector, ctx.services:get("io2")()
end)
"""),
        ("jit", {"requires": ["vm.luajit"]}, """
local ctx = ...
GLOBAL.assert(ctx.has_luajit and jit == require("jit"))
GLOBAL.assert(type(require("jit.vmdef").bcnames) == "string")
GLOBAL.assert(GLOBAL.rawget(GLOBAL, "jit") == nil)
print("[probe] private LuaJIT modules available")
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
    with dedicated_executor("DsHarnessPluginServices") as executor:
        work = executor.work_dir
        core_vm = Path(core_vm).resolve()
        fixture = Path(fixture).resolve()
        plugin_root = work / "plugins"
        shutil.copytree(core_vm.parent, plugin_root / core_vm.parent.name)
        shutil.copytree(core_vm.parents[2] / "deps", work / "deps")
        shutil.copytree(core_vm.parents[2] / "sdk", work / "sdk")
        executor.install_mod(TESTS_DIR.parent / "Mod", installer)
        mods = [installer]
        for name in ("native", "native_gate", "native_off"):
            folder = "ds_hs_" + name
            native = work / folder
            native.mkdir()
            shutil.copy2(fixture, native)
            set_native_module_id(native / fixture.name, "probe." + name)
            (native / "modinfo.lua").write_text(f'''
name = "{folder}"
description = "Native service test"
author = "Test"
version = "1"
api_version = 10
dst_compatible = true
configuration_options = {{
    {{name = "EnableProbe", label = "Enable", default = false, options = {{
        {{description = "On", data = true}}, {{description = "Off", data = false}}
    }}}},
    {{name = "ProbeValue", label = "Value", default = 0, options = {{
        {{description = "Zero", data = 0}}, {{description = "Answer", data = 42}}
    }}}}
}}
''', encoding="ascii")
            (native / "plugin.json").write_text(json.dumps({
                "id": "probe." + name,
                "native": {"entry": fixture.stem, "enabled_by": "EnableProbe", "provides": [
                    {"id": "probe.native.mix", "expose_to_lua": True},
                ]},
                "lua": {"entry": "entry.lua", **(
                    {"requires": ["probe.native.mix"]} if name == "native" else {}
                )},
            }), encoding="ascii")
            for filename in ("modmain.lua", "modworldgenmain.lua"):
                (native / filename).write_text("owner_ready = modname\n", encoding="ascii")
            source = '''
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
GLOBAL.assert(ctx.config.ProbeValue == 42 and ctx.config.EnableProbe == true)
GLOBAL.assert(ctx.services:get("probe.native.mix")("A", -64, 2.5, 10.25, true) == 12.75)
print("[probe] external native owner Lua ran")
''' if name == "native" else f'''
local ctx = ...
GLOBAL.assert(ctx.mod_env == env and owner_ready == modname)
print("[probe] {name} Lua ran")
'''
            (native / "entry.lua").write_text(source, encoding="ascii")
            executor.install_mod(native, folder)
            if name != "native_off":
                mods.append(folder)
        for name, manifest, source in cases:
            folder = "ds_hs_" + name
            path = work / folder
            path.mkdir()
            (path / "modinfo.lua").write_text(
                f'name = "{folder}"\ndescription = "Service test"\nauthor = "Test"\n'
                'version = "1"\napi_version = 10\ndst_compatible = true\npriority = 3e53\n',
                encoding="ascii",
            )
            mod_entry = ('GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameInjector") == nil)\n'
                         'GLOBAL.assert(GLOBAL.rawget(GLOBAL, "GameLuaInjector") == nil)\n'
                         'GLOBAL.assert(GLOBAL.rawget(GLOBAL, "io2") == nil)\n'
                         'GLOBAL.assert(GLOBAL.package.loaded.io2 == nil)\n'
                         'GLOBAL.assert(GLOBAL.rawget(env, "__ds_installer") == nil)\n'
                         "owner_ready = modname\n")
            for filename in ("modmain.lua", "modworldgenmain.lua"):
                (path / filename).write_text(mod_entry, encoding="ascii")
            (path / "entry.lua").write_text(source, encoding="ascii")
            if name == "a":
                (path / "helper.lua").write_text("""
GLOBAL.assert(ds_surface_main == 1 and ds_surface_explicit == 2)
return GLOBAL.getfenv(1),
    function() ds_surface_main = 3 end,
    function() ds_surface_callback = 4 end
""", encoding="ascii")
            (path / "plugin.json").write_text(json.dumps({
                "id": "probe." + name, "lua": {"entry": "entry.lua", **manifest},
            }), encoding="ascii")
            executor.install_mod(path, folder)
            mods.append(folder)

        log = executor.shard_log
        entries = []
        for mod in mods:
            options = (",configuration_options={EnableProbe=true,ProbeValue=42}"
                       if mod == "ds_hs_native" else "")
            if mod == installer:
                lua_vm_type = "jit" if vm == "luajit" else "game"
                options = f',configuration_options={{LuaVmType="{lua_vm_type}"}}'
            entries.append(f'["{mod}"]={{enabled=true{options}}}')
        entries.append('["ds_hs_native_off"]={enabled=false,'
                       'configuration_options={EnableProbe=true,ProbeValue=42}}')
        overrides = "return {" + ",".join(entries) + "}\n"
        log.parent.joinpath("modoverrides.lua").write_text(overrides, encoding="ascii")
        inject_env = {
            "DS_LUAJIT_INJECTOR": str(Path(injector).resolve()),
            "DS_LUAJIT_PLUGIN_DIR": str(plugin_root),
            "lua_vm_type": lua_vm_type,
        }
        install_probe = executor.game_dir / "data" / "unsafedata" / probe_name
        save_probe = log.parent / "save" / "unsafedata" / probe_name
        try:
            with executor.server(force_mods=";".join(mods), extra_env=inject_env) as proc:
                ok = all(proc.logs.wait_any([message], 30) is not None for message in (
                    "ReplaceLuaModule OK vm=" + vm,
                    "[probe] external native started",
                    "[probe] external native owner Lua ran",
                    "[probe] native_gate Lua ran",
                    "[probe] plugin service available main",
                    "[probe] plugin service available worldgen",
                    "[probe] private LuaJIT modules available" if vm == "luajit" else
                    "probe.jit skipped: missing service: vm.luajit",
                    "probe.dependent skipped: missing service: probe.broken",
                    "probe.cycle_a: service dependency cycle",
                    "probe.duplicate_a: probe.duplicate provided by",
                ))
                joined = proc.logs.joined()
                ok = ok and joined.find("[probe] external native started") < joined.find(
                    "ReplaceLuaModule OK vm=" + vm)
            if install_probe.exists() or not save_probe.is_file() or save_probe.read_bytes() != b"save":
                print(f"[probe] wrong Lua IO path, expected {save_probe}")
                ok = False
        finally:
            install_probe.unlink(missing_ok=True)

        forbidden = ("[probe] failed provider leaked", "[probe] cyclic entry ran",
                     "[probe] duplicate entry ran", "[probe] native_off Lua ran",
                     "ds_hs_native_off: registered:")
        if vm != "luajit":
            forbidden += ("[probe] private LuaJIT modules available",)
        if ok and not any(proc.logs.contains(marker) for marker in forbidden):
            return 0
        print(proc.logs.joined()[-24000:])
        return 1


if __name__ == "__main__":
    sys.exit(run_dedicated_case(main, *sys.argv[1:]))
