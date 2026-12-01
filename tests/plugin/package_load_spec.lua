-- tests/plugin/package_load_spec.lua
-- The one Lua entry runner: run_lua_face(descriptor, parent_env, api).
-- Runner: tests/plugin/run_package_load.py
--
-- The C++ host owns the plan; this spec drives the runner directly, exactly the way
-- core.vm does (descriptor + parent env + a read api).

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

local function assert_eq(actual, expected, msg)
    if actual ~= expected then
        error(string.format("%s: expected %s, got %s", msg or "assert_eq",
            tostring(expected), tostring(actual)), 2)
    end
end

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

local function write_file(dir, name, body)
    dir = dir:gsub("\\", "/")
    ensure_dir(dir)
    local path = dir .. "/" .. name
    local slash = path:match("^(.*)/[^/]+$")
    if slash then ensure_dir(slash) end
    local f = assert(io.open(path, "w"))
    f:write(body)
    f:close()
    return path
end

local function tmp_dir(name)
    local tmp = os.getenv("TMP") or os.getenv("TEMP") or "/tmp"
    local dir = (tmp .. "/" .. name):gsub("\\", "/")
    ensure_dir(dir)
    return dir
end

-- A read api over a directory: exactly the shape core.vm passes (root-relative
-- paths, source only, nil+reason when absent).
local function disk_api(root, extras)
    local api = extras or {}
    api.read = function(rel)
        local path = root .. "/" .. rel
        local f = io.open(path, "rb")
        if not f then
            return nil, "not_found"
        end
        local body = f:read("*a")
        f:close()
        return body
    end
    return api
end

local function descriptor(root, overrides)
    local d = {
        id = "vendor.spec",
        plugin_id = "vendor.spec",
        stem = "plugin_spec",
        modname = "",
        root = root .. "/",
        entry_file = "plugin_main.lua",
        phase = "AfterModBridge",
        external = false,
        is_client = true,
        is_windows = false,
        has_luajit = true,
        config = {},
    }
    for k, v in pairs(overrides or {}) do
        d[k] = v
    end
    return d
end

local function test_entry_runs_in_parent_env()
    local dir = tmp_dir("ds_pkg_runner_env")
    write_file(dir, "plugin_main.lua", [[
        local ctx = ...
        package_ran = (package_ran or 0) + 1
        entry_saw_ctx = type(ctx) == "table"
        entry_modroot = MODROOT
    ]])
    local parent = { package_ran = 0, AddGamePostInit = function(fn) fn() end }
    local verdict, err = PL.run_lua_face(descriptor(dir, { modname = "own_mod" }),
        parent, disk_api(dir))
    assert_eq(verdict, "ran", "verdict " .. tostring(err))
    -- Writes land in the parent env (engine mods expect that).
    assert_eq(parent.package_ran, 1, "parent write")
    assert_true(parent.entry_saw_ctx, "ctx argument")
    assert_eq(parent.entry_modroot, dir .. "/", "MODROOT")
end

local function test_config_reaches_getmodconfigdata()
    local dir = tmp_dir("ds_pkg_runner_config")
    write_file(dir, "plugin_main.lua", [[
        local ctx = ...
        seen_gate = GetModConfigData("Gate")
        seen_off = GetModConfigData("Off")
        seen_missing = GetModConfigData("Nope")
    ]])
    local parent = {}
    local d = descriptor(dir, { config = { Gate = true, Off = false } })
    assert_eq(PL.run_lua_face(d, parent, disk_api(dir)), "ran")
    assert_eq(parent.seen_gate, true, "bool config")
    assert_eq(parent.seen_off, false, "false is a value")
    assert_eq(parent.seen_missing, nil, "missing stays nil")
end

-- The projected view only carries schema keys; a UI-only row a face reads (EnabledJIT is
-- a jit.runtime row that used to be outside the schema) must fall through to the parent
-- env's own GetModConfigData instead of reading nil and silently disabling the feature.
local function test_missing_config_key_falls_back_to_the_parent_reader()
    local dir = tmp_dir("ds_pkg_runner_config_fallback")
    write_file(dir, "plugin_main.lua", [[
        local ctx = ...
        seen_ui_only = GetModConfigData("UiOnly")
        seen_projected = GetModConfigData("Gate")
        seen_absent = GetModConfigData("Nope")
    ]])
    local parent = {
        GetModConfigData = function(key)
            if key == "UiOnly" then
                return true
            end
            return nil
        end,
    }
    local d = descriptor(dir, { config = { Gate = false } })
    assert_eq(PL.run_lua_face(d, parent, disk_api(dir)), "ran")
    assert_eq(parent.seen_ui_only, true, "the parent reader answered a UI-only key")
    assert_eq(parent.seen_projected, false, "the projected value still wins")
    assert_eq(parent.seen_absent, nil, "a key nobody knows stays nil")
end

local function test_nested_modimport_stays_inside_the_package()
    local dir = tmp_dir("ds_pkg_runner_import")
    write_file(dir, "plugin_main.lua", [[
        modimport("scripts/helper")
        helper_ran = true
    ]])
    write_file(dir, "scripts/helper.lua", "helper_seen_modroot = MODROOT\n")
    local parent = {}
    assert_eq(PL.run_lua_face(descriptor(dir), parent, disk_api(dir)), "ran")
    assert_true(parent.helper_ran, "import ran")
    assert_eq(parent.helper_seen_modroot, dir .. "/", "import env")
end

local function test_binary_chunk_is_refused()
    local dir = tmp_dir("ds_pkg_runner_binary")
    write_file(dir, "plugin_main.lua", "\27LuaQ\0binary")
    local verdict, err = PL.run_lua_face(descriptor(dir), {}, disk_api(dir))
    assert_eq(verdict, nil, "no verdict")
    assert_true(tostring(err):find("binary chunk", 1, true) ~= nil, "binary refused: " .. tostring(err))
end

local function test_can_load_then_when_and_skip()
    local dir = tmp_dir("ds_pkg_runner_predicates")
    local manifest = [[
        plugin_id = "vendor.spec"
        version = "1.0.0"
        order = {}
        can_load = function(ctx)
            table.insert(order, "can_load")
            return ctx.is_client
        end
        when = function(ctx)
            table.insert(order, "when")
            return ctx.has_luajit
        end
    ]]
    write_file(dir, "plugin_main.lua", "entry_ran = true\n")
    local parent = {}
    local d = descriptor(dir, { has_predicates = true, source = manifest })
    assert_eq(PL.run_lua_face(d, parent, disk_api(dir)), "ran")
    -- can_load is evaluated first, and both saw the state facts.
    assert_eq(parent.entry_ran, true, "entry ran")

    -- can_load false: the entry never runs, and it is a skip, not a failure.
    local skipped = tmp_dir("ds_pkg_runner_skip")
    write_file(skipped, "plugin_main.lua", "skipped_ran = true\n")
    local p2 = {}
    assert_eq(PL.run_lua_face(descriptor(skipped, {
        has_predicates = true, source = manifest, is_client = false,
    }), p2, disk_api(skipped)), "skipped")
    assert_eq(p2.skipped_ran, nil, "entry must not run")

    -- has_luajit false: `when` says no.
    assert_eq(PL.run_lua_face(descriptor(skipped, {
        has_predicates = true, source = manifest, has_luajit = false,
    }), {}, disk_api(skipped)), "skipped")
end

local function test_predicate_error_is_isolated()
    local dir = tmp_dir("ds_pkg_runner_throw")
    write_file(dir, "plugin_main.lua", "never_ran = true\n")
    local d = descriptor(dir, {
        has_predicates = true,
        source = [[
            plugin_id = "vendor.spec"
            when = function() error("boom from when") end
        ]],
    })
    local parent = {}
    local verdict, err = PL.run_lua_face(d, parent, disk_api(dir))
    assert_eq(verdict, nil, "no verdict")
    assert_true(tostring(err):find("when:", 1, true) ~= nil, "error names when(): " .. tostring(err))
    assert_eq(parent.never_ran, nil, "entry must not run")
end

-- A predicate reads engine state itself (the runner no longer projects a mastersim
-- fact): the manifest may consult TheWorld, and the runner only decides ran/skipped.
local function test_predicate_reads_engine_state_itself()
    local dir = tmp_dir("ds_pkg_runner_mastersim")
    write_file(dir, "plugin_main.lua", "ran = true\n")
    local manifest = [[
        plugin_id = "vendor.spec"
        when = function(ctx)
            return TheWorld ~= nil and TheWorld.ismastersim == true
        end
    ]]
    TheWorld = { ismastersim = true }
    local saw_master = PL.run_lua_face(descriptor(dir, {
        has_predicates = true, source = manifest,
    }), {}, disk_api(dir))
    TheWorld = { ismastersim = false }
    local saw_client = PL.run_lua_face(descriptor(dir, {
        has_predicates = true, source = manifest,
    }), {}, disk_api(dir))
    TheWorld = nil
    assert_eq(saw_master, "ran")
    assert_eq(saw_client, "skipped")
end

local function test_external_pack_gets_only_the_explicit_grant()
    local dir = tmp_dir("ds_pkg_runner_external")
    write_file(dir, "plugin_main.lua", [[
        saw_parent_injector = (GameInjector ~= nil)
        saw_parent_lang = lerped
    ]])
    -- The owner env carries the injector tables; an external pack must not borrow them.
    local parent = { GameInjector = { leaked = true }, GameLuaInjector = {}, lerped = "yes" }
    local granted = { granted = true }
    local d = descriptor(dir, { external = true, modname = "owner_mod" })
    assert_eq(PL.run_lua_face(d, parent, disk_api(dir, { injector = granted })), "ran")
    assert_eq(parent.saw_parent_injector, true, "explicit grant visible")
    assert_eq(parent.saw_parent_lang, "yes", "other engine names still fall through")
end

local function test_owner_hooks_reach_the_entry()
    local dir = tmp_dir("ds_pkg_runner_hooks")
    write_file(dir, "plugin_main.lua", [[
        AddGamePostInit(function() post_init_ran = true end)
    ]])
    local deferred = {}
    local parent = { AddGamePostInit = function(fn) deferred[#deferred + 1] = fn end }
    assert_eq(PL.run_lua_face(descriptor(dir), parent, disk_api(dir)), "ran")
    assert_eq(#deferred, 1, "owner hook forwarded")
    deferred[1]()
    assert_true(parent.post_init_ran, "hook ran later")
end

local function test_missing_entry_file_is_a_failure()
    local dir = tmp_dir("ds_pkg_runner_missing")
    ensure_dir(dir)
    local verdict, err = PL.run_lua_face(descriptor(dir), {}, disk_api(dir))
    assert_eq(verdict, nil, "no verdict")
    assert_true(tostring(err):find("read plugin_main.lua", 1, true) ~= nil, tostring(err))
end

local tests = {
    test_entry_runs_in_parent_env,
    test_config_reaches_getmodconfigdata,
    test_missing_config_key_falls_back_to_the_parent_reader,
    test_nested_modimport_stays_inside_the_package,
    test_binary_chunk_is_refused,
    test_can_load_then_when_and_skip,
    test_predicate_error_is_isolated,
    test_predicate_reads_engine_state_itself,
    test_external_pack_gets_only_the_explicit_grant,
    test_owner_hooks_reach_the_entry,
    test_missing_entry_file_is_a_failure,
}

local failures = 0
for _, fn in ipairs(tests) do
    local ok, err = pcall(fn)
    if ok then
        print("ok   " .. tostring(fn))
    else
        failures = failures + 1
        print("FAIL " .. tostring(fn) .. ": " .. tostring(err))
    end
end
if failures > 0 then
    error(string.format("%d package_load test(s) failed", failures))
end
print(string.format("%d package_load test(s) passed", #tests))
