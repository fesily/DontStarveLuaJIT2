-- External pack discovery: the C admission owns roots/identity; this spec pins the
-- Lua contract only (pack_root/pack_readfile tuple, entry file, owner env fallback).
-- Runner: tests/plugin/run_discover_external.py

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
    return dir:match("^(.*)/tests/plugin$") or (dir .. "/../..")
end

local ROOT = repo_root()
package.path = ROOT .. "/Mod/?.lua;" .. ROOT .. "/Mod/?/init.lua;" .. package.path

local discover = require("plugins.discover_external")

local function assert_true(cond, msg)
    if not cond then
        error(msg or "assert_true failed", 2)
    end
end

local this_mod = "DontStarveLuaJit2"

local function base_api(overrides)
    local api = {
        this_modname = this_mod,
        modnames = {},
        package_load = {},
        engine_global = { require = function() end },
    }
    for k, v in pairs(overrides or {}) do
        api[k] = v
    end
    return api
end

local function test_skips_when_not_admitted()
    local calls = 0
    local api = base_api({
        modnames = { "other_mod" },
        pack_root = function() return nil, "not_admitted" end,
        pack_readfile = function() error("must not read") end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "not-admitted mod produced a plugin")
    calls = calls + 1
    print("PASS: skips_when_not_admitted")
end

local function test_skips_native_only()
    local api = base_api({
        modnames = { "native_only" },
        pack_root = function(name)
            return "/mods/" .. name .. "/", "vendor.native", "vendor_native", false
        end,
        pack_readfile = function() error("must not read") end,
        package_load = {
            load_package_from_root = function() error("native-only must not load Lua face") end,
        },
    })
    local out = discover.run(api)
    assert_true(#out == 0, "native-only mod loaded a Lua face")
    print("PASS: skips_native_only")
end

local function test_loads_lua_face_with_expected_identity()
    local captured
    local owner_env = { owner = true, GameInjector = { leaked = true } }
    local host_injector = { marker = "host" }
    local host_framework = { marker = "framework" }
    local api = base_api({
        modnames = { "pack_mod" },
        injector = host_injector,
        game_lua_injector = host_framework,
        pack_root = function(name)
            assert_true(name == "pack_mod", "wrong modname")
            return "/mods/pack_mod/", "vendor.feature", "vendor_feature", true
        end,
        pack_readfile = function(name, rel)
            return "source of " .. name .. ":" .. rel
        end,
        external_env_for = function(name)
            assert_true(name == "pack_mod", "owner env queried for wrong mod")
            return owner_env
        end,
        package_load = {
            load_package_from_root = function(root, stem, pack_api)
                captured = { root = root, stem = stem, api = pack_api }
                return { id = "vendor.feature" }
            end,
        },
    })
    local out = discover.run(api)
    assert_true(#out == 1, "Lua face not registered")
    assert_true(captured.root == "/mods/pack_mod/" and captured.stem == "vendor_feature",
        "root/stem not forwarded")
    assert_true(captured.api.external == true, "external flag missing")
    assert_true(captured.api.entry_file == "plugin_main.lua", "entry_file must be plugin_main.lua")
    assert_true(captured.api.expected_plugin_id == "vendor.feature", "expected id missing")
    assert_true(captured.api.config_modname == "pack_mod", "config_modname must be the mod folder")
    assert_true(captured.api.parent_env == owner_env, "owner env not used")
    assert_true(captured.api.injector == host_injector, "host injector not forwarded")
    assert_true(captured.api.injector ~= owner_env.GameInjector,
        "owner env injector fabricated the grant")
    assert_true(captured.api.game_lua_injector == host_framework,
        "host GameLuaInjector not forwarded")
    assert_true(captured.api.readfile("plugin_main.lua") == "source of pack_mod:plugin_main.lua",
        "readfile not delegated to pack_readfile")
    print("PASS: loads_lua_face_with_expected_identity")
end

local function test_no_grant_is_forwarded_as_nil()
    -- The host grant is the only source: an owner env carrying leaked injector fields must not
    -- become the pack grant when the host forwards nothing.
    local captured
    local owner_env = {
        owner = true,
        GameInjector = { leaked = true },
        GameLuaInjector = { leaked = true },
    }
    local api = base_api({
        modnames = { "pack_mod" },
        pack_root = function()
            return "/mods/pack_mod/", "vendor.feature", "vendor_feature", true
        end,
        pack_readfile = function() return "x" end,
        external_env_for = function() return owner_env end,
        package_load = {
            load_package_from_root = function(root, stem, pack_api)
                captured = pack_api
                return { id = "vendor.feature" }
            end,
        },
    })
    discover.run(api)
    assert_true(captured.injector == nil, "owner env fabricated the injector grant")
    assert_true(captured.game_lua_injector == nil,
        "owner env fabricated the GameLuaInjector grant")
    print("PASS: no_grant_is_forwarded_as_nil")
end

local function test_owner_env_fallback_is_engine_global()
    local captured
    local engine = { require = function() end, marker = 7 }
    local api = base_api({
        modnames = { "pack_mod" },
        pack_root = function()
            return "/mods/pack_mod/", "vendor.feature", "vendor_feature", true
        end,
        pack_readfile = function() return "x" end,
        engine_global = engine,
        external_env_for = function() return nil end,
        package_load = {
            load_package_from_root = function(root, stem, pack_api)
                captured = pack_api
                return { id = "vendor.feature" }
            end,
        },
    })
    discover.run(api)
    assert_true(captured.parent_env.GLOBAL == engine, "fallback parent env is not the engine GLOBAL")
    print("PASS: owner_env_fallback_is_engine_global")
end

local function test_skips_this_mod()
    local api = base_api({
        modnames = { this_mod },
        pack_root = function() error("this mod must never be queried") end,
        pack_readfile = function() error("must not read") end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "this mod registered itself")
    print("PASS: skips_this_mod")
end

local function test_bad_identity_skips()
    local api = base_api({
        modnames = { "pack_mod" },
        pack_root = function() return "/mods/pack_mod/", "", "vendor_feature", true end,
        pack_readfile = function() error("must not read") end,
        package_load = { load_package_from_root = function() error("must not load") end },
    })
    local out = discover.run(api)
    assert_true(#out == 0, "empty plugin_id was accepted")
    print("PASS: bad_identity_skips")
end

local function test_missing_pack_io()
    local api = base_api({ modnames = { "pack_mod" } })
    local out = discover.run(api)
    assert_true(#out == 0, "missing pack io still produced plugins")
    print("PASS: missing_pack_io")
end

test_skips_when_not_admitted()
test_skips_native_only()
test_loads_lua_face_with_expected_identity()
test_no_grant_is_forwarded_as_nil()
test_owner_env_fallback_is_engine_global()
test_skips_this_mod()
test_bad_identity_skips()
test_missing_pack_io()
print("ALL PASS discover_external_spec")
