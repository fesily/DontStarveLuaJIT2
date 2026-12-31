-- plugins/plugin_debug_profiler/modmain.lua
-- EnableProfiler / EnableTracy + GC policy (FullGC / FrameGC).
-- Absorbs former gc.policy: always reset fullgc/framegc when load runs, then apply flags.

local function get_config(key)
    if type(GetModConfigData) == "function" then
        return GetModConfigData(key)
    end
    return nil
end

local ctx = ...
local injector = setmetatable({}, {
    __index = function(_, key)
        return ctx.services:get(key)
    end,
})

local engine = GLOBAL

local function EnableProfiler(mode)
    local zone = require("jit.zone")
    local sim = getmetatable(TheSim).__index
    local old_profiler_push = sim.ProfilerPush
    local old_profiler_pop = sim.ProfilerPop
    local profiler = require("jit.p")
    local enabled_profiler = false
    sim.ProfilerPush = function(self, name, ...)
        if enabled_profiler then
            zone(name)
        end
        old_profiler_push(self, name, ...)
    end
    sim.ProfilerPop = function(...)
        if enabled_profiler then
            zone()
        end
        old_profiler_pop(...)
    end
    rawset(engine, "ProfilerJit", {
        start = function(m)
            enabled_profiler = true
            profiler.start(m or mode, "unsafedata/profiler.txt")
        end,
        stop = function()
            enabled_profiler = false
            profiler.stop()
        end,
    })
end

local function EnableTracy()
    injector.DS_LUAJIT_replace_profiler_api()
    injector.DS_LUAJIT_enable_tracy(1)
end

local function ApplyGcPolicy()
    -- Match former gc.policy / modmain: always clear, then re-enable when not GenGC.
    injector.DS_LUAJIT_disable_fullgc(false)
    injector.DS_LUAJIT_enable_framegc(false)

    if get_config("EnabledGenGC") then
        return
    end

    if get_config("DisableForceFullGC") then
        injector.DS_LUAJIT_replace_profiler_api()
        injector.DS_LUAJIT_disable_fullgc(true)
    end

    if get_config("EnableFrameGC") then
        injector.DS_LUAJIT_replace_profiler_api()
        injector.DS_LUAJIT_enable_framegc(true)

        local old_OnSimPaused = rawget(engine, "OnSimPaused")
        local old_OnSimUnpaused = rawget(engine, "OnSimUnpaused")
        if old_OnSimPaused and old_OnSimUnpaused then
            rawset(engine, "OnSimPaused", function(...)
                injector.DS_LUAJIT_enable_framegc(false)
                old_OnSimPaused(...)
            end)

            rawset(engine, "OnSimUnpaused", function(...)
                injector.DS_LUAJIT_enable_framegc(true)
                old_OnSimUnpaused(...)
            end)
        end
    end
end

if rawget(engine, "WORLDGEN_MAIN") ~= nil then
    return
end

-- 1) GC reset + DisableForceFullGC / EnableFrameGC (former gc.policy)
ApplyGcPolicy()

-- 2) EnableProfiler mode / EnableTracy
local mode = get_config("EnableProfiler")
if mode ~= nil and tostring(mode) ~= "off" and tostring(mode) ~= "" then
    EnableProfiler(mode)
end

if tostring(get_config("EnableTracy") or "") == "on" then
    EnableTracy()
end
