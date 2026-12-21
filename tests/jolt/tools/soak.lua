local phases, span, warmup = SOAK_PHASES, SOAK_SPAN, SOAK_WARMUP_TICKS
local world = assert(TheWorld)
local player = assert(ThePlayer)
local start_tick, begin, finish
local initial = {}
for i, e in ipairs(assert(rawget(_G, "_ds_perf_s1504"))) do
    initial[i] = {entity=e, prefab=assert(e.prefab)}
end
assert(#initial == 1504)
local function verify_world()
    assert(TheWorld == world, "world changed during soak")
    assert(ThePlayer == player, "player changed during soak")
    if SOAK_PROTECT then
        local health = player.components.health
        assert(health:IsInvincible() and not health:IsDead(), "lost player protection")
    end
end
local function check(i)
    SOAK_SCENE_CHECK
    local counts, names = {}, {}
    for _, item in ipairs(initial) do
        local name = item.prefab
        if not counts[name] then
            counts[name] = {0, 0}
            names[#names + 1] = name
        end
        local n = counts[name]
        n[1] = n[1] + 1
        if not item.entity:IsValid() then n[2] = n[2] + 1 end
    end
    table.sort(names)
    for _, name in ipairs(names) do
        local n = counts[name]
        print("SOAK_PREFAB", i, name, n[1], n[2])
    end
end
finish = function(i)
    verify_world()
    SOAK_FRAME_STOP
    DST_BULLET_MEASURE(false)
    local tick = TheSim:GetTick()
    SOAK_MEASURE_STOP
    SOAK_WORK_REPORT
    SOAK_LIFE_REPORT
    check(i)
    print("SOAK_END", i, tick, tick - start_tick)
    if i < phases then
        begin(i + 1)
    else
        print("SOAK_COMPLETE", tick - start_tick)
    end
end
begin = function(i)
    verify_world()
    local tick = TheSim:GetTick()
    start_tick = start_tick or tick
    print("SOAK_BEGIN", i, tick, tick - start_tick)
    DST_BULLET_MEASURE(true)
    SOAK_MEASURE_START
    SOAK_FRAME_START
    -- Keep the last observed tick if the world traps mid-window.
    for delta = 300, span - 1, 300 do
        world:DoTaskInTime(delta * FRAMES, function()
            print("SOAK_PROGRESS", i, TheSim:GetTick(), TheSim:GetTick() - start_tick)
        end)
    end
    world:DoTaskInTime(span * FRAMES, function() finish(i) end)
end
verify_world()
check(-1)
local spawned = TheSim:GetTick()
world:DoTaskInTime(warmup * FRAMES, function()
    local j = rawget(_G, "jit")
    print("SOAK_WARMUP", TheSim:GetTick() - spawned, _VERSION,
          type(rawget(_G, "walltime")), type(j),
          type(j) == "table" and tostring(j.version) or "-",
          type(j) == "table" and type(j.status) == "function" and tostring((j.status())) or "-")
    check(0)
    SOAK_LIFE_START
    begin(1)
end)
