-- Standalone regression for the ModManager.LoadMods wrapper in GameLuaInjectFramework.lua:
-- the injector's own mod must run modmain / modworldgenmain first even when other mods have
-- higher (or infinite) priority, other mods keep their relative order, and the temporary
-- table.sort hook is always restored (including LoadMods failure and modmain error paths).

local source = debug.getinfo(1, "S").source or ""
local repo_root = source:gsub("^@", ""):gsub("\\", "/"):match("^(.*)/tests/plugin/[^/]+$") or "."
local framework_path = repo_root .. "/src/DontStarveInjector/plugins/plugin_core_vm/injector/GameLuaInjectFramework.lua"

local installer_name = "workshop-3444078585"
local failures = 0
local function check(cond, msg)
    if not cond then
        failures = failures + 1
        io.stderr:write("[FAIL] " .. tostring(msg) .. "\n")
    end
end

local noop_log = { info = function() end, warn = function() end, error = function() end }
local dispatch_calls = 0
local last_dispatch = nil

local load_chunk = assert(loadfile(framework_path))
local framework = assert(load_chunk(
    noop_log,                     -- spdlog
    function() return nil end,    -- native_getenv
    nil,                          -- dispatch_after_lua_bridge
    {},                           -- native_injector
    function(owners, installer_owner)
        dispatch_calls = dispatch_calls + 1
        last_dispatch = { owners = owners, installer_owner = installer_owner }
    end,                          -- dispatch_plugins
    nil,                          -- surface
    nil,                          -- private_io
    installer_name
))
assert(type(framework) == "table", "framework chunk must return its table")

-- Install the framework's "mods" afterload against a simulated DST ModWrangler.
local stock_sort = table.sort
local fixtures = {}
local fail_during_load = false
local current_envs = {}

local function simulated_initialize_main(self, name, env, mainfile)
    local tag = mainfile .. ":" .. name
    self.load_log[#self.load_log + 1] = tag
    local inst = rawget(env, "__ds_installer")
    if inst then
        rawset(env, "__ds_installer", nil)
        inst.ready()
    end
    if fail_during_load then
        error("simulated modmain failure in " .. tostring(name))
    end
end

local function simulated_load_mods(self, worldgen)
    self.mods = {}
    self.enabledmods = {}
    self.load_log = {}
    current_envs = {}
    for _, entry in ipairs(fixtures) do
        local env = _G.CreateEnvironment(entry.modname, worldgen == true, false)
        env.modinfo = { name = entry.name, priority = entry.priority }
        self.mods[#self.mods + 1] = env
        current_envs[entry.modname] = env
    end
    table.sort(self.mods, function(a, b)
        if a.modinfo.priority == b.modinfo.priority then
            return a.modinfo.name < b.modinfo.name
        end
        return a.modinfo.priority > b.modinfo.priority
    end)
    for _, mod in ipairs(self.mods) do
        self.enabledmods[#self.enabledmods + 1] = mod.modname
        self:InitializeModMain(mod.modname, mod, worldgen and "modworldgenmain.lua" or "modmain.lua")
    end
end

_G.CreateEnvironment = function(name)
    return { modname = name, modinfo = {} }
end
_G.KnownModIndex = { IsModCompatibleWithMode = function() return true end }
_G.ModManager = {
    LoadMods = simulated_load_mods,
    InitializeModMain = simulated_initialize_main,
    failedmods = {},
}
framework.run_inject("mods", _G.ModManager)
local manager = _G.ModManager
check(manager.LoadMods ~= simulated_load_mods, "framework wrapped ModManager.LoadMods")

local inf = 2 ^ 1024
check(inf == math.huge, "2^1024 overflows to inf")

fixtures = {
    { modname = "workshop-111", name = "AAA Early Library", priority = inf },
    { modname = installer_name, name = "ZZZ LuaJIT", priority = inf },
    { modname = "workshop-222", name = "BBB Rival", priority = inf },
    { modname = "workshop-333", name = "CCC Ordinary", priority = 50 },
}

for _, worldgen in ipairs({ false, true }) do
    local expected_tail = { "workshop-111", "workshop-222", "workshop-333" }
    local mainfile = worldgen and "modworldgenmain.lua" or "modmain.lua"
    manager:LoadMods(worldgen)
    check(rawequal(table.sort, stock_sort), "table.sort restored after LoadMods(worldgen=" .. tostring(worldgen) .. ")")
    check(#manager.load_log == 4, "all four mods initialized")
    check(manager.load_log[1] == mainfile .. ":" .. installer_name,
        "installer runs first despite equal inf priority (" .. mainfile .. "): got " .. tostring(manager.load_log[1]))
    for i = 1, 3 do
        check(manager.load_log[i + 1] == mainfile .. ":" .. expected_tail[i],
            "relative order of other mods preserved at " .. (i + 1) .. ": got " .. tostring(manager.load_log[i + 1]))
        check(manager.enabledmods[i] == (i == 1 and installer_name or expected_tail[i - 1]),
            "enabledmods follows installer-first order at " .. i)
    end
    check(manager.enabledmods[4] == expected_tail[3], "enabledmods last entry matches")
    for name, env in pairs(current_envs) do
        check(rawget(env, "__ds_installer") == nil, "__ds_installer cleared on " .. name)
    end
    check(last_dispatch ~= nil and last_dispatch.installer_owner == current_envs[installer_name],
        "dispatch_plugins receives installer owner (" .. tostring(worldgen) .. ")")
    local count = 0
    for _ in pairs(last_dispatch and last_dispatch.owners or {}) do count = count + 1 end
    check(count == 4, "dispatch_plugins receives all 4 loaded owners")
end

-- Lower installer priority than everything else: still first.
fixtures = {
    { modname = "workshop-111", name = "AAA", priority = inf },
    { modname = "workshop-222", name = "BBB", priority = 1000 },
    { modname = installer_name, name = "ZZZ", priority = -1000 },
}
manager:LoadMods(false)
check(manager.load_log[1] == "modmain.lua:" .. installer_name,
    "installer first even with lowest priority: got " .. tostring(manager.load_log[1]))
check(manager.load_log[2] == "modmain.lua:workshop-111" and manager.load_log[3] == "modmain.lua:workshop-222",
    "other mods keep priority order when installer has lowest priority")

-- Error inside a modmain after sort: table.sort and installer state still restored, error propagates.
fail_during_load = true
manager.failedmods = {}
local ok, err = pcall(manager.LoadMods, manager, false)
fail_during_load = false
check(not ok and tostring(err):find("simulated modmain failure", 1, true) ~= nil,
    "modmain error propagates out of LoadMods wrapper")
check(rawequal(table.sort, stock_sort), "table.sort restored after LoadMods raises")
for name, env in pairs(current_envs) do
    check(rawget(env, "__ds_installer") == nil, "__ds_installer cleared after error on " .. name)
end

-- Installer absent from self.mods: LoadMods still works and leaves table.sort intact.
fixtures = {
    { modname = "workshop-111", name = "AAA", priority = inf },
    { modname = "workshop-222", name = "BBB", priority = 10 },
}
manager:LoadMods(false)
check(rawequal(table.sort, stock_sort), "table.sort intact when installer not loaded")
check(manager.load_log[1] == "modmain.lua:workshop-111" and manager.load_log[2] == "modmain.lua:workshop-222",
    "non-installer-only batch keeps its own order")

check(dispatch_calls > 0, "dispatch_plugins ran on successful batches")

if failures > 0 then
    io.stderr:write("[loadmods_order_spec] FAILED: " .. failures .. " assertion(s)\n")
    os.exit(1)
end
print("[loadmods_order_spec] all checks passed")
