-- Jolt E2E probe: spawn a dynamic sphere entity that falls onto a static
-- catcher entity, logging its simulated position and collision callbacks.
PrefabFiles = { "jolt_probe_ball" }

local GLOBAL = GLOBAL
local print = GLOBAL.print
local pcall = GLOBAL.pcall
local tostring = GLOBAL.tostring
local string = GLOBAL.string
local rawget = GLOBAL.rawget
local COLLISION = GLOBAL.COLLISION

local function token(name, body)
    print("[jolt_probe] TOKEN " .. name .. " " .. (body or "1"))
end

local function spawn_ball()
    local SpawnPrefab = GLOBAL.SpawnPrefab
    local inst = SpawnPrefab("jolt_probe_ball")
    if inst == nil or inst.Physics == nil then
        token("JOLT_SPAWN_FAIL", "nil")
        return
    end
    inst.Physics:SetCollisionCallback(function(me, other, ax, ay, az, bx, by, bz, nx, ny, nz, life)
        token("JOLT_CONTACT", string.format("other=%s normal=%.2f,%.2f,%.2f",
            other ~= nil and tostring(other.prefab) or "nil", nx or 0, ny or 0, nz or 0))
    end)
    inst.Physics:Teleport(0, 8, 0)
    inst.Physics:SetVel(0, 0, 0)

    -- Static catcher entity: gives the fall a body with a live Physics user
    -- pointer so DST's contact callback (which ignores world/ground contacts)
    -- actually reaches the Lua collision callback.
    local catcher = SpawnPrefab("jolt_probe_ball")
    if catcher ~= nil and catcher.Physics ~= nil then
        catcher.Physics:SetMass(0)
        catcher.Physics:SetCollisionMask(COLLISION.ITEMS)
        catcher.Physics:Teleport(0, 4, 0)
    end
    token("JOLT_SPAWNED", tostring(inst.GUID or "0"))

    local start = GLOBAL.GetTime()
    inst:DoPeriodicTask(0.5, function(me)
        local _, y, _ = me.Transform:GetWorldPosition()
        local _, vy, _ = me.Physics:GetVelocity()
        token("JOLT_POS", string.format("y=%.4f vy=%.4f t=%.2f", y, vy, GLOBAL.GetTime() - start))
        local ok, res = pcall(function() return me.Physics:CheckGridOffset(0, -1) end)
        token("JOLT_GRID", tostring(ok) .. ":" .. tostring(res))
        if GLOBAL.GetTime() - start > 20 then
            me:Remove()
            if catcher ~= nil and catcher:IsValid() then
                catcher:Remove()
            end
            token("JOLT_DONE", "removed")
        end
    end)
end

AddGamePostInit(function()
    token("LG_MOD_LOADED", "jolt_probe")
    if rawget(GLOBAL, "GameInjector") == nil and rawget(GLOBAL, "GameLuaInjector") == nil then
        token("LG_INJECT_SCRUBBED", "jolt_probe: GameInjector/GameLuaInjector nil")
    else
        token("LG_INJECT_LEAK", "jolt_probe: GameInjector/GameLuaInjector visible")
    end
end)

AddSimPostInit(function()
    token("LG_WORLD_READY", "jolt_probe")
    local ok, err = pcall(spawn_ball)
    if not ok then
        token("JOLT_SETUP_ERR", tostring(err))
    end
end)
