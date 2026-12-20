do
    local cpu = assert(rawget(_G, "DJ_THREAD_CLOCK"))
    assert(cpu() >= 0)
    local sim = assert(getmetatable(TheSim).__index)
    local find, create = assert(sim.FindEntities), assert(CreateEntity)
    local rows, previous, thread, initial, sampled, n, births, samples
    local undo = {}
    local function row(group, key)
        local r = rows[group][key]
        if not r then
            r = {count=0, total=0}
            rows[group][key] = r
        end
        return r
    end
    local function add(r, value)
        r.count = r.count + 1
        r.total = r.total + value
    end
    local function query(...)
        local t = clock()
        local result = find(...)
        if last then
            local elapsed = clock() - t
            local key = current and current.label or "other"
            add(row("query", key), #result)
            add(row("query_time", key), elapsed)
        end
        return result
    end
    local function spawn(...)
        if last then births = births + 1 end
        return create(...)
    end
    sim.FindEntities, CreateEntity = query, spawn
    -- Wrap only the classes present on a sampled tick. Do not mutate the
    -- entity maps being iterated by the game or retain individual instances.
    local function watch(obj, kind, name)
        local class = getmetatable(obj)
        if not class or undo[class] then return end
        local fn = rawget(class, "OnUpdate")
        if type(fn) ~= "function" then return end
        local function timed(self, ...)
            local r = row(kind, name or self.inst.prefab or "unknown")
            local t = clock()
            fn(self, ...)
            add(r, clock() - t)
        end
        undo[class] = function()
            if class.OnUpdate == timed then class.OnUpdate = fn end
        end
        class.OnUpdate = timed
    end
    local function restore()
        for class, reset in pairs(undo) do reset(); undo[class] = nil end
    end
    -- Restore before dispatch so callbacks can cancel or reschedule themselves.
    local function watch_task(task, key)
        local fn = task.fn
        local function timed(...)
            task.fn = fn
            local t = clock()
            fn(...)
            add(row("executed", key), clock() - t)
        end
        undo[task] = function()
            if task.fn == timed then task.fn = fn end
        end
        task.fn = timed
    end
    work = {}
    function work.start()
        rows = {cpu={}, query={}, query_time={}, component={}, brain={}, due={}, periodic={}, executed={}}
        n, births, samples, sampled = 0, 0, 0, false
        initial = NumEnts
        previous, thread = cpu()
        assert(previous and previous >= 0 and thread > 0, "thread clock unavailable")
    end
    function work.charge(zone)
        local now, id = cpu()
        if id ~= thread or now < previous then errors = errors + 1 end
        add(row("cpu", zone and zone.label or "other"), now - previous)
        previous = now
    end
    function work.enter(label, tick)
        if label == "Scheduler" then
            n = n + 1
            sampled = n % 31 == 1
            if not sampled then return end
            samples = samples + 1
            local due = scheduler.attime[tick]
            if due then
                for task, active in pairs(due) do
                    if active and task.fn and task.limit ~= 0 then
                        local info = debug.getinfo(task.fn, "S")
                        local key = info.short_src:gsub("%s", "_") .. ":" .. info.linedefined
                        add(row("due", key), 1)
                        watch_task(task, key)
                        if not task.limit or task.limit > 1 then add(row("periodic", key), 1) end
                    end
                end
            end
        elseif sampled and label == "SG" then
            restore()
        elseif sampled and label == "Brain" then
            for brain in pairs(BrainManager.instances) do watch(brain, "brain") end
        end
    end
    function work.leave(label)
        if not sampled then return end
        if label == "Scheduler" then
            restore()
            for _, ent in pairs(UpdatingEnts) do
                if ent.updatecomponents then
                    for cmp, name in pairs(ent.updatecomponents) do watch(cmp, "component", name) end
                end
            end
        elseif label == "Brain" then
            restore()
            sampled = false
        end
    end
    function work.stop(i)
        print("JWORK_META", i, thread, samples, initial, NumEnts, births)
        for group, entries in pairs(rows) do
            for name, r in pairs(entries) do
                print("JWORK", i, group, name, r.count, string.format("%.9f", r.total))
            end
        end
        if i == SOAK_PHASES then
            if sim.FindEntities == query then sim.FindEntities = find end
            if CreateEntity == spawn then CreateEntity = create end
        end
    end
end
