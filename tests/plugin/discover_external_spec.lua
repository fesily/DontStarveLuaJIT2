-- External pack discovery: the C admission owns roots/identity; discovery only hands
-- back candidates. The Lua face loads later, from the InitializeModMain env hook, when
-- the owner env is known.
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
    }
    for k, v in pairs(overrides or {}) do
        api[k] = v
    end
    return api
end

local function test_skips_when_not_admitted()
    local api = base_api({
        modnames = { "other_mod" },
        pack_root = function() return nil, "not_admitted" end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "not-admitted mod produced a candidate")
    print("PASS: skips_when_not_admitted")
end

local function test_skips_native_only()
    local api = base_api({
        modnames = { "native_only" },
        pack_root = function(name)
            return "/mods/" .. name .. "/", "vendor.native", "vendor_native", false
        end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "native-only mod produced a Lua candidate")
    print("PASS: skips_native_only")
end

local function test_returns_candidate_tuple()
    local api = base_api({
        modnames = { "pack_mod" },
        pack_root = function(name)
            assert_true(name == "pack_mod", "wrong modname")
            return "/mods/pack_mod/", "vendor.feature", "vendor_feature", true
        end,
    })
    local out = discover.run(api)
    assert_true(#out == 1, "admitted Lua face not returned")
    local c = out[1]
    assert_true(c.modname == "pack_mod", "modname not forwarded")
    assert_true(c.root == "/mods/pack_mod/", "root not forwarded")
    assert_true(c.plugin_id == "vendor.feature", "plugin_id not forwarded")
    assert_true(c.stem == "vendor_feature", "stem not forwarded")
    print("PASS: returns_candidate_tuple")
end

local function test_skips_this_mod()
    local api = base_api({
        modnames = { this_mod },
        pack_root = function() error("this mod must never be queried") end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "this mod registered itself")
    print("PASS: skips_this_mod")
end

local function test_bad_identity_skips()
    local api = base_api({
        modnames = { "pack_mod" },
        pack_root = function() return "/mods/pack_mod/", "", "vendor_feature", true end,
    })
    local out = discover.run(api)
    assert_true(#out == 0, "empty plugin_id was accepted")
    local api2 = base_api({
        modnames = { "pack_mod" },
        pack_root = function() return "/mods/pack_mod/", "vendor.feature", "", true end,
    })
    local out2 = discover.run(api2)
    assert_true(#out2 == 0, "empty stem was accepted")
    print("PASS: bad_identity_skips")
end

local function test_missing_pack_root()
    local api = base_api({ modnames = { "pack_mod" } })
    local out = discover.run(api)
    assert_true(#out == 0, "missing pack_root still produced candidates")
    print("PASS: missing_pack_root")
end

test_skips_when_not_admitted()
test_skips_native_only()
test_returns_candidate_tuple()
test_skips_this_mod()
test_bad_identity_skips()
test_missing_pack_root()
print("ALL PASS discover_external_spec")
