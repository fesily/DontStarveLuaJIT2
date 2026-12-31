--[[
    1. Inject lua text into file afterload
    2. Replace lua text
]]
local spdlog, native_getenv, dispatch_after_lua_bridge, native_injector, dispatch_plugins,
    surface, private_io, installer_name = ...
local jit = surface and surface.jit

if jit and jit.off then
    jit.off()
end

local _M = {
    injectors = {},
    relocations = {}
}

function _M.inject_module_text(target_filename, afterload)
    if not _M.injectors[target_filename] then
        _M.injectors[target_filename] = {}
    end
    table.insert(_M.injectors[target_filename], { afterload = afterload })
end

function _M.relocation_file(target_filename, new_filename)
    _M.relocations[target_filename] = new_filename
end

_M.inject_module_text("mods", function()
    local manager = rawget(_G, "ModManager")
    local create_environment = rawget(_G, "CreateEnvironment")
    if type(manager) ~= "table" or type(manager.LoadMods) ~= "function"
        or type(create_environment) ~= "function" then
        return
    end
    local batch
    _G.CreateEnvironment = function(name, worldgen, frontend)
        local owner = create_environment(name, worldgen, frontend)
        if batch and not frontend and name == installer_name then
            local current = batch
            rawset(owner, "__ds_installer", {
                injector = native_injector,
                jit = jit,
                ready = function()
                    current.installer = owner
                end,
            })
            current.owners[#current.owners + 1] = owner
        end
        return owner
    end
    local load_mods = manager.LoadMods
    manager.LoadMods = function(self, ...)
        local previous = batch
        local current = { owners = {} }
        batch = current
        local stock_sort = table.sort
        table.sort = function(t, comp)
            stock_sort(t, comp)
            if t == self.mods and installer_name ~= nil then
                for i, mod in ipairs(t) do
                    if mod.modname == installer_name then
                        table.remove(t, i)
                        table.insert(t, 1, mod)
                        break
                    end
                end
            end
        end
        local loaded, problem = pcall(load_mods, self, ...)
        table.sort = stock_sort
        batch = previous
        for _, owner in ipairs(current.owners) do
            rawset(owner, "__ds_installer", nil)
        end
        if not loaded then
            error(problem, 0)
        end
        local failed = {}
        for _, mod in ipairs(self.failedmods) do
            failed[mod.name] = true
        end
        local owners = {}
        for _, owner in ipairs(self.mods) do
            if not failed[owner.modname] and KnownModIndex:IsModCompatibleWithMode(owner.modname) then
                owners[owner.modname] = owner
            end
        end
        local installer_owner = current.installer
        if installer_owner and owners[installer_owner.modname] ~= installer_owner then
            installer_owner = nil
        end
        local ok, report = pcall(dispatch_plugins, owners, installer_owner)
        if not ok then
            spdlog.error("[plugin] mod batch dispatch failed: " .. tostring(report))
        end
    end
end)

local function do_inject(injector_list, m)
    if not injector_list then
        return
    end
    for _, entry in ipairs(injector_list) do
        local afterload = entry.afterload
        if afterload then
            -- PUC 5.1's xpcall(f, err) calls f with no arguments (extra arguments are a 5.2
            -- extension); LuaJIT accepts them. Pass the module through a closure so the same
            -- afterload sees it on both VMs while the one-shot/xpcall error handling stays.
            if type(afterload) == "function" then
                xpcall(function() return afterload(m) end, debug.traceback)
            elseif type(afterload) == "string" then
                local f, err = loadstring(afterload)
                if f then
                    xpcall(function() return f(m) end, debug.traceback)
                else
                    print("[luajit] Error in afterload function: " .. err)
                end
            end
        end
        entry.afterload = nil
    end
end

-- Runs the one-shot afterload callbacks registered for `filename` with the loaded module.
-- Called from the C entry hook of the global `require`/`kleiloadlua`
-- (game/InjectorFileHijack*.cpp); relocation and afterload policy stay in these tables.
function _M.run_inject(filename, m)
    do_inject(_M.injectors[filename], m)
end

local EnableForceLoadMod = false
local ModName
local platform_info = {
    os = jit and jit.os or "Unknown",
    arch = jit and jit.arch or "Unknown",
}
function _M.forceEnableLuaMod(en, modname)
    EnableForceLoadMod = en
    ModName = modname
    local pattern = "modindex"
    if EnableForceLoadMod then
        _M.inject_module_text(pattern, function()
            if not KnownModIndex then return end
            local old_ModIndex_UpdateModInfo = KnownModIndex.UpdateModInfo
            function KnownModIndex:UpdateModInfo()
                old_ModIndex_UpdateModInfo(self)
                local modinfo = self.savedata.known_mods[modname]
                if not modinfo then
                    print("[luajit] Mod not found: " .. modname)
                elseif not self.badload and type(modinfo.modinfo) == "table"
                    and not modinfo.disabled_bad and not modinfo.disabled_incompatible_with_mode and not modinfo.modinfo.failed then
                    modinfo.enabled = true
                    print("[luajit] Force enable mod: " .. modname)
                end
            end
            local old_GetModsToLoad = KnownModIndex.GetModsToLoad
            function KnownModIndex:GetModsToLoad(...)
                local modinfo = self.savedata.known_mods[modname]
                if not self.badload and modinfo and type(modinfo.modinfo) == "table" and not modinfo.disabled_bad and not modinfo.disabled_incompatible_with_mode and not modinfo.modinfo.failed then
                    modinfo.enabled = true
                    modinfo.temp_disabled = false
                end
                return old_GetModsToLoad(self, ...)
            end
            local old_env = getfenv(KnownModIndex.InitializeModInfo)
            local old_RunInEnvironment = old_env.RunInEnvironment or _G.RunInEnvironment
            local new_env = setmetatable({
                RunInEnvironment = function(fn, fnenv)
                    fnenv.platform_info = platform_info
                    return old_RunInEnvironment(fn, fnenv)
                end
            }, { __index = old_env })
            setfenv(KnownModIndex.InitializeModInfo, new_env)
        end)
    else
        _M.injectors[pattern] = nil
    end
end

--[[
1. game started
2. game map generated
3. game initialized
]]
local event_idx = 1
function _M.register_event(event_name, callback)
    if not _M[event_name] then
        _M[event_name] = {}
    end
    local new_idx = event_idx
    event_idx = event_idx + 1
    table.insert(_M[event_name], { cb = callback, idx = new_idx })
    return _M[event_name]
end

function _M.unregister_event(event_name, idx)
    if not _M[event_name] then
        return
    end
    for i, v in ipairs(_M[event_name]) do
        if v.idx == idx then
            _M[event_name] = nil
            break
        end
    end
end

function _M.push_event(event_name, ...)
    if not _M[event_name] then
        return
    end
    local unregister_list
    for i, v in ipairs(_M[event_name]) do
        if v then
            local res = xpcall(v.cb, debug.traceback, ...)
            if res == "unregister" then
                unregister_list = unregister_list or {}
                unregister_list[#unregister_list + 1] = v.idx
            end
        end
    end
    if unregister_list then
        for _, idx in ipairs(unregister_list) do
            _M.unregister_event(event_name, idx)
        end
    end
end

local myenv
local function load_host_file(filename, chunkname)
    local load = _VERSION == "Lua 5.1" and loadstring or load
    local f = assert(private_io.open(filename))
    ---@type string
    local str = f:read "*a"
    f:close()
    if filename:find("launch.lua", 1, true) then
        str = str:gsub('%.source:sub%(2%)', '%.source:sub(1)')
        
        spdlog.info(str)
    end
    local fn, err = load(str, chunkname or filename)
    if fn then
        setfenv(fn, myenv)
    end
    return fn, err
end

local function run_host_file(filename, chunkname)
    local fn, err = load_host_file(filename, chunkname or filename)
    if not fn then
        error(err)
    end
    return fn()
end

local os = os
if type(os.getenv) == "nil" then
    -- The engine and luajit_surface delete os.getenv from the shared table; host scripts keep
    -- it through this proxy. Assigning through __newindex would write the closure back onto the
    -- shared table and undo the strip for the game and for mods, so the field is seeded here.
    os = setmetatable({ getenv = native_getenv }, { __index = os, __newindex = os })
end

myenv = setmetatable({ RunHostLuaFile = run_host_file, spdlog = spdlog, os=os, jit=jit,
    GameLuaInjector = _M, GameInjector = native_injector },
    { __index = _G, __newindex = _G })

-- Record when the VM bridge becomes available.
if type(dispatch_after_lua_bridge) == "function" then
    _M.register_event("after_lua_bridge", function()
        return dispatch_after_lua_bridge(myenv)
    end)
end

local function register_event_code(event_name, script)
    if not script or type(script) ~= "string" or script == "" then
        return
    end
    spdlog.info("register_event[script] " .. event_name)
    _M.register_event(event_name, function()
        local f, err = loadstring(script)
        if f then
            spdlog.info("execute_event[script] " .. event_name)
            -- Every deferred script runs in myenv: the real GLOBAL.GameInjector/GameLuaInjector
            -- are gone by the time events fire, so the environment is the only source of them.
            setfenv(f, myenv)
            local res = xpcall(f, function(error)
                spdlog.error("[luajit] in " ..
                event_name .. " script Error :" .. tostring(error) .. "\n" .. debug.traceback())
            end)
            if res then return res end
        else
            spdlog.error("[luajit] Error in " .. event_name .. " script: " .. err)
        end
        return "unregister"
    end)
end

function _M.register_event_before_main(script)
    register_event_code("before_main", script)
end

function _M.register_event_game_initialized(script)
    register_event_code("game_initialized", script)
end

function _M.register_event_game_initialized_injector_file(file, source, args)
    _M.register_event("game_initialized", function()
        local fn, err = loadstring(source, "@" .. file)
        if fn then
            local inject_args = args or {}
            -- GAME_INJECTOR_FILE scripts share myenv's GameInjector/GameLuaInjector; writes
            -- still land in GLOBAL exactly like the pre-root behaviour.
            setfenv(fn, setmetatable({ arg = inject_args }, { __index = myenv, __newindex = _G }))
            return xpcall(fn, debug.traceback)
        else
            print("[luajit] Error in injector file: " .. tostring(err))
        end
    end)
end

function _M.tostring()
    return "GameLuaInjector", "EnableForceLoadMod", EnableForceLoadMod, "ModName", ModName
end

function _M.check_enable_debugger()
    if not TheSim:ShouldInitDebugger() then
        return false
    end
    local debugger = debug.getregistry()["lua-debug"]
    local launchmode = debugger;
    package.preload.debuggee = function()
        Debuggee = { ready = false };
        Debuggee.start = function()
            if Debuggee.ready then return "ok", Debuggee.host, debugger end;
            local host;
            if launchmode then
                spdlog.info("[Lua Debugger] Launch mode detected.");
                host = debugger;
            else
                local path = os.getenv("LUA_DEBUG_CORE_ROOT")
                if not path then
                    error("LUA_DEBUG_CORE_ROOT environment variable not set")
                end
                local filename = path .. "/script/debugger.lua"
                debugger = run_host_file(filename, filename)

                local port = 12306;
                if not TheNet:IsDedicated() then
                    port = 12306;
                else
                    port = 12307;
                    if TheShard:IsMaster() then
                        port = 12307;
                    elseif TheShard:IsSecondary() then
                        port = 12308;
                    end
                end
                host = { address = "127.0.0.1:" .. port };
                debugger:start(host);
                spdlog.info("[Lua Debugger] Debugger host address: " .. host.address);
            end
            debugger:event("autoUpdate", false);
            Debuggee.host = host.address;
            Debuggee.ready = true;
            return "ok", Debuggee.host, debugger
        end
        Debuggee.poll = function()
            debugger:event "update";
        end
        return Debuggee
    end
    return true
end

return _M
