-- Re-arm the fixture with the registry function's identity before the first step.
if not rawget(_G, "J_CONTROL_SPARSE") then
    DST_BULLET_MEASURE(true, assert(rawget(_G, "OnPhysicsCollision")))
end
local function ball(x)
    local e = CreateEntity()
    e.entity:AddTransform()
    e.entity:SetCanSleep(false)
    MakeInventoryPhysics(e, 1, .25)
    e.Physics:SetCollisionMask(COLLISION.ITEMS)
    e.Physics:Teleport(x, 10, 0)
    return e
end
local a, b = ball(0), ball(.46)
if rawget(_G, "J_MUTATE") then
    local x, y = ball(8), ball(8.65)
    local resized, before, after = false, 0, 0
    x.Physics:SetCollisionCallback(function(_, other)
        assert(other == y)
        if not resized then
            before = before + 1
            return
        end
        after = after + 1
        x:Remove()
    end)
    TheWorld:DoTaskInTime(5 * FRAMES, function()
        x.Physics:SetMass(2)
        x.Physics:SetSphere(.5)
        x.Physics:Teleport(8, 10, 0)
        y.Physics:Teleport(8.65, 10, 0)
        x.Physics:SetVel(0, 0, 0)
        y.Physics:SetVel(0, 0, 0)
        resized = true
    end)
    TheWorld:DoTaskInTime(12 * FRAMES, function()
        print("JMUTATE", before, after, x:IsValid() and 1 or 0)
        y:Remove()
    end)
end
local c, d
local armed, registrations, received = false, 0, 0
if rawget(_G, "J_AUDIT_LATE") then
    c, d = ball(4), ball(4.46)
end
local function late(_, other)
    assert(other == d)
    received = received + 1
end
local counts, phase = {}, 0
local function hit(peer, key)
    return function(_, other)
        assert(other == peer)
        counts[phase][key] = counts[phase][key] + 1
        if c and not armed then
            c.Physics:SetCollisionCallback(late)
            armed = true
            registrations = registrations + 1
        end
    end
end
local first, second, replacement = hit(b, 1), hit(a, 2), hit(b, 3)
local phases = {{}, {first}, {nil, second}, {first, second}, {}, {first}, {replacement}, {}}
local function pulse(i)
    local nextphase = math.floor(i / 10) + 1
    if nextphase ~= phase then
        phase = nextphase
        counts[phase] = {0, 0, 0}
        a.Physics:SetCollisionCallback(phases[phase][1])
        b.Physics:SetCollisionCallback(phases[phase][2])
    end
    a.Physics:Teleport(0, 10, 0)
    b.Physics:Teleport(.46, 10, 0)
    a.Physics:SetVel(0, 0, 0)
    b.Physics:SetVel(0, 0, 0)
    if c then
        c.Physics:SetCollisionCallback(nil)
        armed = false
        c.Physics:Teleport(4, 10, 0)
        d.Physics:Teleport(4.46, 10, 0)
        c.Physics:SetVel(0, 0, 0)
        d.Physics:SetVel(0, 0, 0)
    end
    if i + 1 < #phases * 10 then
        TheWorld:DoTaskInTime(2 * FRAMES, function() pulse(i + 1) end)
    else
        TheWorld:DoTaskInTime(3 * FRAMES, function()
            for j, c in ipairs(counts) do print("JPAIR", j, c[1], c[2], c[3]) end
            if c then
                print("JLATE", registrations, received)
                c:Remove()
                d:Remove()
            end
            a:Remove()
            b:Remove()
        end)
    end
end
pulse(0)
