-- Non-networked dynamic sphere entity used by the Jolt E2E probe.
local COLLISION = rawget(_G, "COLLISION")
if COLLISION == nil and rawget(_G, "GLOBAL") ~= nil then
    COLLISION = GLOBAL.COLLISION
end

local function fn()
    local inst = CreateEntity()

    inst.entity:AddTransform()
    inst.entity:AddPhysics()
    inst.entity:SetCanSleep(false)
    inst.persists = false

    inst.Physics:SetCollisionGroup(COLLISION.ITEMS)
    inst.Physics:SetCollisionMask(COLLISION.GROUND, COLLISION.ITEMS)
    inst.Physics:SetMass(1)
    inst.Physics:SetFriction(0)
    inst.Physics:SetRestitution(0)
    inst.Physics:SetDamping(0)
    inst.Physics:SetSphere(0.5)

    inst:AddTag("jolt_probe_ball")
    inst:AddTag("NOCLICK")
    inst:AddTag("FX")
    return inst
end

return Prefab("jolt_probe_ball", fn)
