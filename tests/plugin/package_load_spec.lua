-- tests/plugin/package_load_spec.lua
-- Pure-Lua package_load tests: DST-like modinfo sandbox + modimport rebind.
-- Runner: tests/plugin/run_package_load.py

local function repo_root()
    local from_env = os.getenv("REPO_ROOT")
    if from_env and from_env ~= "" then
        return from_env:gsub("\\", "/")
    end
    local src = debug.getinfo(1, "S").source
    if src:sub(1, 1) == "@" then
        src = src:sub(2)
    end
    src = src:gsub("\\", "/")
    local dir = src:match("^(.*)/[^/]+$") or "."
    local root = dir:match("^(.*)/tests/plugin$") or (dir .. "/../..")
    return root
end

local ROOT = repo_root()
package.path = ROOT .. "/Mod/?.lua;" .. ROOT .. "/Mod/?/init.lua;" .. package.path

local PL = require("plugins.package_load")

local load_string = loadstring or load

local function assert_true(cond, msg)
    if not cond then error(msg or "assert_true failed", 2) end
end

local function ensure_dir(dir)
    dir = dir:gsub("\\", "/")
    if package.config:sub(1, 1) == "\\" then
        os.execute('mkdir "' .. dir:gsub("/", "\\") .. '" 2>nul')
    else
        os.execute('mkdir -p "' .. dir .. '" 2>/dev/null')
    end
end

local function write_fixture(dir, name, body)
    dir = dir:gsub("\\", "/")
    ensure_dir(dir)
    local f = assert(io.open(dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end

local function tmp_dir(name)
    local tmp = os.getenv("TMP") or os.getenv("TEMP") or "/tmp"
    local dir = (tmp .. "/" .. name):gsub("\\", "/")
    ensure_dir(dir)
    return dir
end

local function test_missing_api_version_fails()
    -- A built-in package is a plugin package: the shared identity is what it must
    -- declare. The DST engine fields are only required where DST itself reads the
    -- manifest (an external pack), see external_requires_engine_fields below.
    local dir = tmp_dir("ds_pkg_miss_api")
    write_fixture(dir, "modinfo.lua", [[
plugin_id = "x.test"
version = "1.0.0"
]])
    write_fixture(dir, "modmain.lua", "print('hi')\n")
    local plugin = PL.load_package_from_root(dir, "plugin_x", { config_modname = "luajit2" })
    assert_true(plugin.id == "x.test", "built-in id")
    assert_true(plugin.version == "1.0.0", "built-in version")

    -- Missing version is the one thing every package may not omit.
    local no_version = tmp_dir("ds_pkg_miss_version")
    write_fixture(no_version, "modinfo.lua", 'plugin_id = "x.noversion"\n')
    write_fixture(no_version, "modmain.lua", "--\n")
    local ok, err = pcall(function()
        return PL.load_package_from_root(no_version, "plugin_x", { config_modname = "luajit2" })
    end)
    assert_true(not ok, "expected fail without version")
    assert_true(tostring(err):find("version", 1, true), tostring(err))
    print("PASS: missing_api_version_fails")
end

local function external_requires_engine_fields()
    -- An external pack's root modinfo is also the manifest DST reads, so the engine
    -- fields are validated there — and only there.
    local dir = tmp_dir("ds_pkg_ext_engine")
    write_fixture(dir, "modinfo.lua", [[
name = "X"
description = "d"
author = "a"
version = "1.0.0"
-- api_version missing
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
luajit_plugin_pack = true
plugin_id = "ext.test"
]])
    write_fixture(dir, "plugin_main.lua", "--\n")
    local ok, err = pcall(function()
        return PL.load_package_from_root(dir, "plugin_ext", {
            config_modname = "workshop-owner",
            external = true,
            expected_plugin_id = "ext.test",
            entry_file = "plugin_main.lua",
        })
    end)
    assert_true(not ok, "expected fail without api_version")
    assert_true(tostring(err):find("api_version", 1, true), tostring(err))
    print("PASS: external_requires_engine_fields")
end

local function test_host_marker_true()
    local dir = tmp_dir("ds_pkg_marker")
    write_fixture(dir, "modinfo.lua", [[
name = "Marker"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
plugin_id = "test.marker"
-- capture marker into a private field for the test via when unused:
_G_TEST_MARKER = ds_luajit_package_host
]])
    write_fixture(dir, "modmain.lua", "-- empty\n")
    local plugin = PL.load_package_from_root(dir, "plugin_test_marker", { config_modname = "luajit2" })
    assert_true(plugin.id == "test.marker", "id")
    assert_true(PL.last_modinfo_env and PL.last_modinfo_env.ds_luajit_package_host == true, "marker")
    print("PASS: host_marker_true")
end

local function test_engine_safe_without_marker()
    -- load file with only engine injects; must not error if top-level is data-only
    local chunk = assert(load_string([[
name = "E"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = true
server_only_mod = false
all_clients_require_mod = false
plugin_id = "e.safe"
when = function(ctx) return TheNet:IsDedicated() end
]]))
    local env = {
        folder_name = "e",
        locale = "en",
        ChooseTranslationTable = function(t) return t[1] end,
    }
    setfenv(chunk, env)
    chunk()
    assert_true(env.plugin_id == "e.safe", "plugin_id assigned")
    print("PASS: engine_safe_without_marker")
end

local function test_modimport_rebind_on_load()
    local dir = tmp_dir("ds_pkg_rebind")
    ensure_dir(dir .. "/scripts")
    write_fixture(dir, "modinfo.lua", [[
name = "R"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
plugin_id = "test.rebind"
configuration_options = {
  { name = "EnableForkSave", label = "F", options = { { description = "On", data = true } }, default = true, host_gate = true },
}
priority = 60
phases = "AfterModMain"
]])
    write_fixture(dir, "modmain.lua", [[
modimport("scripts/biz")
]])
    write_fixture(dir .. "/scripts", "biz.lua", [[
_G.BIZ_LOADED = true
]])
    local paths = {}
    _G.BIZ_LOADED = nil
    local plugin = PL.load_package_from_root(dir, "plugin_test_rebind", {
        config_modname = "luajit2",
        kleiloadlua = function(path)
            paths[#paths + 1] = path
            return loadfile(path)
        end,
    })
    plugin.load({})
    assert_true(_G.BIZ_LOADED == true, "biz loaded")
    assert_true(paths[#paths] == dir .. "/scripts/biz.lua",
        "modimport path: " .. tostring(paths[#paths]))
    print("PASS: modimport_rebind_on_load")
end
local function test_when_sees_thenet_from_g()
    local dir = tmp_dir("ds_pkg_when_thenet")
    write_fixture(dir, "modinfo.lua", [[
name = "WhenNet"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
plugin_id = "test.when_thenet"
when = function(ctx)
    if not ctx or not ctx.has_luajit then
        return false
    end
    if ctx.is_client ~= nil then
        return not ctx.is_client
    end
    return TheNet:IsDedicated()
end
]])
    write_fixture(dir, "modmain.lua", "-- empty\n")

    local prev = rawget(_G, "TheNet")
    _G.TheNet = {
        IsDedicated = function()
            return false
        end,
    }
    local ok, err = pcall(function()
        local plugin = PL.load_package_from_root(dir, "plugin_test_when_thenet", { config_modname = "luajit2" })
        assert_true(type(plugin.when) == "function", "when present")
        -- Incomplete gate_ctx (no is_client) must fall through to TheNet, not error.
        local result = plugin.when({ has_luajit = true })
        assert_true(result == false, "when returns TheNet:IsDedicated() result")
        -- Host marker still raw on sandbox env.
        assert_true(PL.last_modinfo_env.ds_luajit_package_host == true, "host marker")
        assert_true(rawget(PL.last_modinfo_env, "ds_luajit_package_host") == true, "marker raw")
    end)
    _G.TheNet = prev
    if not ok then
        error(err, 2)
    end
    print("PASS: when_sees_thenet_from_g")
end

-- An external (another mod's) package gets only the explicit host grant and whatever parent
-- it is given here; production wires the pack's own surface face as the parent, while these
-- cases pin the loader's precedence rules with a plain parent env.
local function test_external_package_isolation()
    local dir = tmp_dir("ds_pkg_external")
    -- External packs need only the marker + plugin ids: the old DS/RoG/role
    -- compatibility fields are not required from a third-party root manifest.
    write_fixture(dir, "modinfo.lua", [[
name = "Pack"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
luajit_plugin_pack = true
plugin_id = "pack.external"
]])
    -- Marker printed per source: the host grant wins; a parent/ctx leak cannot.
    write_fixture(dir, "plugin_main.lua", [[
local function probe(name, value)
    print(name, tostring(value ~= nil), value ~= nil and tostring(value.marker) or "nil")
end
probe("injector", GameInjector)
probe("gamelua", GameLuaInjector)
print("luajit", tostring(luajit ~= nil))
print("jitcopy", tostring(GLOBAL.jit ~= nil))
]])
    local function run(api, ctx)
        local printed = {}
        api.print = function(...)
            printed[#printed + 1] = table.concat({ ... }, "	")
        end
        local plugin = PL.load_package_from_root(dir, "plugin_external", api)
        plugin.load(ctx)
        return table.concat(printed, "\n")
    end
    local base = {
        MODROOT = dir .. "/",
        kleiloadlua = function(p) return loadfile(p) end,
        external = true,
        expected_plugin_id = "pack.external",
        entry_file = "plugin_main.lua",
        config_modname = "workshop-owner",
    }

    -- External + host grant: capability reaches the package through parent_env, the injector
    -- tables come from the explicit api grant only (parent env and ctx leaks are ignored).
    local compat_env = {
        GLOBAL = { jit = { fake = true } },
        luajit = { jit = { fake = true } },
        GameInjector = { leaked = true },
        GameLuaInjector = { leaked = true },
    }
    setmetatable(compat_env, { __index = _G })
    local external_api = {}
    for k, v in pairs(base) do external_api[k] = v end
    external_api.parent_env = compat_env
    external_api.injector = { marker = "host" }
    external_api.game_lua_injector = { marker = "framework" }
    local out = run(external_api, {
        injector = { leaked = true },
        game_lua_injector = { leaked = true },
        mod_env = compat_env, controller = {},
    })
    assert_true(out:find("injector\ttrue\thost", 1, true) ~= nil,
        "external package did not get the host injector: " .. out)
    assert_true(out:find("gamelua\ttrue\tframework", 1, true) ~= nil,
        "external package did not get the host GameLuaInjector: " .. out)
    assert_true(out:find("luajit\ttrue", 1, true) ~= nil, "external package lost its capability: " .. out)
    assert_true(out:find("jitcopy\ttrue", 1, true) ~= nil, "external package lost GLOBAL.jit: " .. out)

    -- External without a host grant: a parent env or the gate ctx must not supply one, and
    -- an undeclared owner env still carries no capability.
    local plain_env = {
        GLOBAL = {},
        GameInjector = { leaked = true },
        GameLuaInjector = { leaked = true },
    }
    setmetatable(plain_env, { __index = _G })
    local plain_api = {}
    for k, v in pairs(base) do plain_api[k] = v end
    plain_api.parent_env = plain_env
    out = run(plain_api, {
        injector = { leaked = true },
        game_lua_injector = { leaked = true },
        mod_env = plain_env,
    })
    assert_true(out:find("injector\tfalse\tnil", 1, true) ~= nil,
        "plain external package saw a leaked injector: " .. out)
    assert_true(out:find("gamelua\tfalse\tnil", 1, true) ~= nil,
        "plain external package saw a leaked GameLuaInjector: " .. out)
    assert_true(out:find("luajit\tfalse", 1, true) ~= nil, "plain external package gained luajit")

    -- Internal package: the host context still supplies both injector tables. Built-in
    -- manifests keep the strict engine-field validation and modmain.lua entry.
    local internal_dir = tmp_dir("ds_pkg_external_internal")
    write_fixture(internal_dir, "modinfo.lua", [[
name = "Internal"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
plugin_id = "pack.internal"
]])
    write_fixture(internal_dir, "modmain.lua", [[
local function probe(name, value)
    print(name, tostring(value ~= nil), value ~= nil and tostring(value.marker) or "nil")
end
probe("injector", GameInjector)
probe("gamelua", GameLuaInjector)
print("simhook", tostring(type(AddSimPostInit) == "function"))
print("playerhook", tostring(type(AddPlayerPostInit) == "function"))
]])
    local internal_api = {
        MODROOT = internal_dir .. "/",
        kleiloadlua = function(p) return loadfile(p) end,
        config_modname = "workshop-owner",
        parent_env = setmetatable({ GLOBAL = {} }, { __index = _G }),
        AddSimPostInit = function(fn) return fn end,
        AddPlayerPostInit = function(fn) return fn end,
    }
    local printed = {}
    internal_api.print = function(...) printed[#printed + 1] = table.concat({ ... }, "\t") end
    local internal_plugin = PL.load_package_from_root(internal_dir, "plugin_internal", internal_api)
    internal_plugin.load({
        injector = { marker = "internal" },
        game_lua_injector = { marker = "internal-framework" },
    })
    out = table.concat(printed, "\n")
    assert_true(out:find("injector\ttrue\tinternal", 1, true) ~= nil,
        "internal package lost its injector: " .. out)
    assert_true(out:find("gamelua\ttrue\tinternal-framework", 1, true) ~= nil,
        "internal package lost its GameLuaInjector: " .. out)
    assert_true(out:find("simhook\ttrue", 1, true) ~= nil,
        "internal package lost AddSimPostInit: " .. out)
    assert_true(out:find("playerhook\ttrue", 1, true) ~= nil,
        "internal package lost AddPlayerPostInit: " .. out)
    print("PASS: external_package_isolation")
end

-- The manifest's can_load gate must reach the host descriptor (host checks it before when).
local function test_can_load_forwarded()
    local dir = tmp_dir("ds_pkg_can_load")
    write_fixture(dir, "modinfo.lua", [[
name = "Gate"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
luajit_plugin_pack = true
plugin_id = "pack.gate"
can_load = function(ctx) return false end
when = function(ctx) return true end
]])
    write_fixture(dir, "plugin_main.lua", "-- empty")
    local api = {
        MODROOT = dir .. "/",
        kleiloadlua = function(p) return loadfile(p) end,
        external = true,
        expected_plugin_id = "pack.gate",
        entry_file = "plugin_main.lua",
        config_modname = "workshop-owner",
    }
    local plugin = PL.load_package_from_root(dir, "plugin_gate", api)
    assert_true(type(plugin.can_load) == "function", "can_load was not forwarded")
    assert_true(plugin.can_load({}) == false, "can_load result not preserved")
    assert_true(plugin.when({}) == true, "when result not preserved")
    print("PASS: can_load_forwarded")
end

test_missing_api_version_fails()
external_requires_engine_fields()
test_host_marker_true()
test_external_package_isolation()
test_can_load_forwarded()
test_engine_safe_without_marker()
test_modimport_rebind_on_load()
test_when_sees_thenet_from_g()

local function test_derive_option_rule()
    local d = PL.derive_option_rule
    assert_true(type(d) == "function", "derive exported")

    local always = d(nil)
    assert_true(always.always == true, "nil → always")

    local all = d({
        { section_start = true, name = "SECTION_1", label = "S", options = { { description = "", data = "" } }, default = "" },
        { name = "EnableForkSave", host_gate = true, label = "x", options = { { description = "On", data = true } }, default = true },
    })
    assert_true(all.all_of and all.all_of[1] == "EnableForkSave", "host_gate true → all_of")
    assert_true(all.any_of == nil, "no any_of")

    local any = d({
        { name = "EnableProfiler", host_gate = "any_of" },
        { name = "EnableTracy", host_gate = "any_of" },
    })
    assert_true(any.any_of and #any.any_of == 2, "any_of group")
    assert_true(any.all_of == nil, "no all_of")

    local both = d({
        { name = "Need", host_gate = "all_of" },
        { name = "OptA", host_gate = "any_of" },
        { name = "SkipMe" }, -- display only
    })
    assert_true(both.all_of[1] == "Need" and both.any_of[1] == "OptA", "mixed groups")

    local ok, err = pcall(function()
        d({ { name = "X", host_gate = "nope" } })
    end)
    assert_true(not ok and tostring(err):find("host_gate", 1, true), "unknown host_gate")
    print("PASS: derive_option_rule")
end

test_derive_option_rule()

local ENGINE = [[
name = "T"
description = "d"
author = "a"
version = "1.0.0"
api_version = 10
dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true
client_only_mod = false
server_only_mod = false
all_clients_require_mod = false
plugin_id = "t.x"
]]

local function test_reject_obsolete_options()
    local dir = tmp_dir("ds_pkg_obsolete_options")
    write_fixture(dir, "modinfo.lua", ENGINE .. "\noptions = { all_of = { \"EnableForkSave\" } }\n")
    write_fixture(dir, "modmain.lua", "--\n")
    local ok, err = pcall(function()
        return PL.load_package_from_root(dir, "plugin_x", { config_modname = "luajit2" })
    end)
    assert_true(not ok, "expected reject options")
    assert_true(tostring(err):find("options", 1, true), tostring(err))
    print("PASS: reject_obsolete_options")
end

local function test_require_config_modname()
    local dir = tmp_dir("ds_pkg_need_modname")
    write_fixture(dir, "modinfo.lua", ENGINE .. "\n")
    write_fixture(dir, "modmain.lua", "--\n")
    local ok, err = pcall(function()
        return PL.load_package_from_root(dir, "plugin_x")
    end)
    assert_true(not ok, "expected missing config_modname")
    assert_true(tostring(err):find("config_modname", 1, true), tostring(err))
    print("PASS: require_config_modname")
end

local function test_derive_from_configuration_options()
    local dir = tmp_dir("ds_pkg_cfg_opts")
    write_fixture(dir, "modinfo.lua", ENGINE .. [[
configuration_options = {
  { name = "EnableForkSave", label = "F", options = { { description = "On", data = true } }, default = true, host_gate = true },
}
]])
    write_fixture(dir, "modmain.lua", "--\n")
    local plugin = PL.load_package_from_root(dir, "plugin_x", { config_modname = "luajit2" })
    assert_true(plugin.config_modname == "luajit2", "config_modname")
    assert_true(plugin.options and plugin.options.all_of and plugin.options.all_of[1] == "EnableForkSave", "derived all_of")
    print("PASS: derive_from_configuration_options")
end


local function test_internal_parent_view()
    -- Our own packages run in the authorised view: the package env's parent is the view, so
    -- granted fields are raw there, `_G` is the view (not the engine table), and engine names
    -- still fall through to the real GLOBAL behind it.
    local dir = tmp_dir("ds_pkg_view")
    write_fixture(dir, "modinfo.lua", ENGINE .. [[
plugin_id = "pack.view"
]])
    write_fixture(dir, "modmain.lua", [[
print("jit", tostring(jit ~= nil and jit.marker == true and _G.jit == jit))
print("injector", tostring(GameInjector ~= nil and GameInjector.marker == 9))
print("engine", tostring(TheWorld ~= nil and TheWorld.marker == 5))
print("globalself", tostring(_G.jit == jit and _G.TheWorld == TheWorld))
]])
    local engine = setmetatable({ TheWorld = { marker = 5 } }, { __index = _G })
    local view = { jit = { marker = true }, GameInjector = { marker = 9 } }
    setmetatable(view, { __index = engine })
    view._G = view
    local printed = {}
    local api = {
        MODROOT = dir .. "/",
        kleiloadlua = function(p) return loadfile(p) end,
        config_modname = "luajit2",
        parent_env = view,
        print = function(...) printed[#printed + 1] = table.concat({ ... }, "\t") end,
    }
    local plugin = PL.load_package_from_root(dir, "plugin_view", api)
    plugin.load({ injector = view.GameInjector })
    local out = table.concat(printed, "\n")
    assert_true(out:find("jit\ttrue", 1, true) ~= nil, "package env lost the granted jit: " .. out)
    assert_true(out:find("injector\ttrue", 1, true) ~= nil, "package env lost the injector: " .. out)
    assert_true(out:find("engine\ttrue", 1, true) ~= nil, "engine globals stopped resolving: " .. out)
    assert_true(out:find("globalself\ttrue", 1, true) ~= nil, "_G is not the view: " .. out)
    print("PASS: internal_parent_view")
end

test_internal_parent_view()
test_reject_obsolete_options()
test_require_config_modname()
test_derive_from_configuration_options()
print("ALL PASS package_load_spec")
