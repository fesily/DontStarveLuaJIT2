-- Inlined only into the diagnostic soak chunk. Boundaries occur *inside*
-- RunScheduler; charge each partial interval to the current innermost zone.
local frame_start, frame_stop, work_report
do
    local clock = assert(rawget(_G, "walltime"))
    local zones, undo = {}, {}
    local current, last, start, errors
    local work
    -- SOAK_WORK_PROBE
    local function make_zone(label)
        local zone = {label=label, total=0, calls=0}
        zones[#zones+1] = zone
        return zone
    end
    local update = make_zone("UpdateRest")
    local function charge(t)
        if work and last then work.charge(current) end
        if last and current then
            current.total = current.total + (t - last)
        end
        if last then last = t end
    end
    local function wrap(owner, name, label, after)
        local fn = assert(owner[name], name)
        local original = rawget(owner, name)
        local zone = make_zone(label or name)
        -- All selected update functions are procedures.
        local function timed(...)
            local previous = current
            if last and previous ~= (after == "end" and update or nil) then errors = errors + 1 end
            charge(clock())
            current = zone
            if last then zone.calls = zone.calls + 1 end
            if work and last then work.enter(zone.label, ...) end
            fn(...)
            if work and last then work.leave(zone.label) end
            charge(clock())
            current = nil
            if after == "begin" then
                current = update
                if last then update.calls = update.calls + 1 end
            end
        end
        rawset(owner, name, timed)
        undo[#undo+1] = function()
            if owner[name] == timed then rawset(owner, name, original) end
        end
    end
    -- The engine retains the outer function references. Bracket the
    -- component loop via adjacent calls in the live update.lua instead.
    wrap(_G, "RunScheduler", "Scheduler", "begin")
    wrap(SGManager, "Update", "SG", "end")
    wrap(BrainManager, "Update", "Brain")
    wrap(_G, "RunStaticScheduler")
    wrap(_G, "DrainRPCQueue")
    wrap(TheFrontEnd, "Update", "FrontEnd")
    wrap(EmitterManager, "PostUpdate", "Emitter")
    wrap(_G, "UpdateLooper_PostUpdate")
    frame_start = function()
        for _, z in ipairs(zones) do z.calls, z.total = 0, 0 end
        errors = 0
        if work then work.start() end
        start = clock()
        last = start
    end
    frame_stop = function(i)
        local t = clock()
        charge(t)
        last = nil
        if work then work_report = work.stop end
        for _, z in ipairs(zones) do
            print("JFRAME", i, z.label, z.calls, string.format("%.9f", z.total))
        end
        print("JFRAME", i, "elapsed", errors, string.format("%.9f", t - start))
        if i == SOAK_PHASES then
            for _, restore in ipairs(undo) do restore() end
        end
    end
end
