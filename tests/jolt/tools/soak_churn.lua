local world = assert(TheWorld)
local by_prefab = {}
for _, e in ipairs(assert(rawget(_G, "_ds_perf_s1504"))) do
    if not e:IsValid() then
        local name = e.prefab or "unknown"
        by_prefab[name] = (by_prefab[name] or 0) + 1
    end
end
for name, n in pairs(by_prefab) do print("SOAK_MISSING_PREFAB", name, n) end

local cycles, batch = 30, 32
local count, created, removed, callbacks = 0, 0, 0, 0
local function ball(x, z)
    local e = CreateEntity()
    e.entity:AddTransform()
    e.entity:SetCanSleep(false)
    MakeInventoryPhysics(e, 1, .25)
    e.Physics:SetCollisionMask(COLLISION.ITEMS)
    e.Physics:Teleport(x, 10, z)
    created = created + 1
    return e
end
local function cycle()
    assert(TheWorld == world)
    count = count + 1
    local objects, hits = {}, 0
    for i = 1, batch / 2 do
        local a, b = ball(0, i * 2), ball(.46, i * 2)
        objects[#objects + 1] = a
        objects[#objects + 1] = b
        a.Physics:SetCollisionCallback(function(_, other)
            assert(other == b)
            hits = hits + 1
        end)
    end
    world:DoTaskInTime(12 * FRAMES, function()
        assert(hits >= batch / 2)
        callbacks = callbacks + hits
        for _, e in ipairs(objects) do
            assert(e:IsValid())
            e:Remove()
        end
        world:DoTaskInTime(3 * FRAMES, function()
            for _, e in ipairs(objects) do
                assert(not e:IsValid())
                removed = removed + 1
            end
            print("SOAK_CHURN", count, created, removed, callbacks)
            if count < cycles then cycle() else print("SOAK_CHURN_DONE", created, removed, callbacks) end
        end)
    end)
end
cycle()
