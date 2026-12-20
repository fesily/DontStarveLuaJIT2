"""Run a disposable small-body scene using the Android stock fixture."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "android"))
import stress_ab

SPAWN = """
local wx,wy,wz = TheWorld.components.playerspawner:GetAnySpawnPoint()
local items = {}
rawset(_G, "_ds_perf_s1060", items)
for i = 1, 8 do
    local e = CreateEntity()
    e.entity:AddTransform()
    e.entity:AddPhysics()
    e.entity:SetCanSleep(false)
    local p = e.Physics
    p:SetMass(1)
    p:SetCollisionGroup(1024)
    p:ClearCollisionMask()
    p:CollidesWith(32)
    p:SetCapsule(.2, .2)
    p:SetDamping(0)
    p:SetFriction(i >= 7 and .25 or 0)
    p:SetRestitution(i >= 6 and 0 or .5)
    p:Teleport(wx, 0, wz + i)
    items[i] = e
end
print("DS_PERF_SPAWNED", #items)
"""

LAUNCH = """
local heights = {.5, 2, 6, 1, 1, 2, 0, 1}
local speeds = {0, 0, 0, 4, 6, 0, 6, 6}
local vertical = {0, 0, 0, 6, 12, 0, 0, 6}
for i, e in ipairs(rawget(_G, "_ds_perf_s1060")) do
    local x, y, z = e.Transform:GetWorldPosition()
    e.Physics:Teleport(x, heights[i], z)
    e.Physics:SetVel(speeds[i], vertical[i], 0)
end
"""

BOATS = """
local function watchboat(e)
    local function record(event)
        local x, _, z = e.Transform:GetWorldPosition()
        local helper = e.boat_item_collision
        print("JBOAT", TheSim:GetTick(), event, e.prefab, e.GUID,
              helper and helper.GUID or -1, x, z)
    end
    local sleep, wake = e.OnPhysicsSleep, e.OnPhysicsWake
    e.OnPhysicsSleep = function(inst)
        sleep(inst)
        record("sleep")
    end
    e.OnPhysicsWake = function(inst)
        wake(inst)
        record("wake")
    end
    record("initial")
    if e.prefab == "boat" then
        e:DoTaskInTime(60 * FRAMES, function(inst)
            record("start")
            inst:StartBoatPhysics()
        end)
        e:DoTaskInTime(90 * FRAMES, function(inst)
            record("stop")
            inst:StopBoatPhysics()
        end)
    end
end
for _, e in pairs(Ents) do
    if e.components.boatphysics and e.StartBoatPhysics and e.StopBoatPhysics then
        watchboat(e)
    end
end
"""

CARGO = """
local function launch(inst)
    local x, y, z = inst.Transform:GetWorldPosition()
    if sail then inst.components.boatphysics:DoApplyForce(-1, 0, 2) end
    local helper = inst.boat_item_collision
    local item = CreateEntity()
    item.entity:AddTransform()
    item.entity:SetCanSleep(false)
    MakeInventoryPhysics(item, 1, .5)
    item.Physics:Teleport(x, y, z)
    item.Physics:SetCollisionCallback(function(_, other, ax, ay, az, bx, by, bz, nx, ny, nz)
        if other ~= nil and other == helper then
            print("JCARGO_HIT", TheSim:GetTick(), other.GUID, nx, ny, nz)
        end
    end)
    item.Physics:SetVel(10, 0, 0)
    local function sample()
        local px, py, pz = item.Transform:GetWorldPosition()
        local sx, sy, sz = inst.Transform:GetWorldPosition()
        if sail then print("JSAIL", TheSim:GetTick(), sx-x, sz-z) end
        print("JCARGO", TheSim:GetTick(), px-sx, py-sy, pz-sz)
    end
    for i = 1, 21 do item:DoTaskInTime(i * FRAMES, sample) end
    item:DoTaskInTime(22 * FRAMES, item.Remove)
end
for _, e in pairs(Ents) do
    if e.prefab == "boat" then e:DoTaskInTime(65 * FRAMES, launch) end
end
"""

SHORE = """
local function shoot(i, side, z, mask)
    local e = CreateEntity()
    e.entity:AddTransform()
    e.entity:SetCanSleep(false)
    MakeInventoryPhysics(e, 1, .5)
    e.Physics:SetCollisionMask(mask)
    e.Physics:Teleport(29 + side * 3, 0, z)
    e.Physics:SetCollisionCallback(function(_, other, ax, ay, az, bx, by, bz, nx, ny, nz)
        if math.abs(nx) > .5 then print("JSHORE_HIT", i, ax, nx, ny, nz) end
    end)
    e.Physics:SetVel(-side * 8, 0, 0)
    local function sample()
        print("JSHORE", i, TheSim:GetTick(), e.Transform:GetWorldPosition())
    end
    for tick = 1, 24 do e:DoTaskInTime(tick * FRAMES, sample) end
    e:DoTaskInTime(25 * FRAMES, e.Remove)
end
shoot(1, -1, 0, 160)
shoot(2, 1, 3, 160)
shoot(3, -1, 6, 32)
"""

CHURN = """
local batch = {}
local function cycle(n)
    for _, e in ipairs(batch) do e:Remove() end
    batch = {}
    if n > 80 then print("JCHURN_DONE", 80 * 112) return end
    for i = 1, 112 do
        local e = CreateEntity()
        e.entity:AddTransform()
        e.entity:SetCanSleep(false)
        MakeInventoryPhysics(e, 1, .2)
        e.Physics:SetCollisionMask(32)
        e.Physics:Teleport(-24 + i % 14, .01, -30 + math.floor(i / 14))
        batch[i] = e
    end
    TheWorld:DoTaskInTime(FRAMES, function() cycle(n + 1) end)
end
cycle(1)
"""

OBSERVE = """
local start = TheSim:GetTick()
local function observe()
    local tick = TheSim:GetTick() - start
    for i, e in ipairs(rawget(_G, "_ds_perf_s1060")) do
        print("JGAME_POS", tick, i, e.Transform:GetWorldPosition())
    end
    if tick < 119 then TheWorld:DoTaskInTime(FRAMES, observe) end
end
TheWorld:DoTaskInTime(FRAMES, observe)
"""

if __name__ == "__main__":
    scenes = stress_ab.stress_scenes
    if "--churn" in sys.argv:
        sys.argv.remove("--churn")
        LAUNCH += CHURN
    if "--shore" in sys.argv:
        sys.argv.remove("--shore")
        LAUNCH += SHORE
    if "--boats" in sys.argv:
        sys.argv.remove("--boats")
        if "--cargo" in sys.argv:
            sys.argv.remove("--cargo")
            sail = "--sail" in sys.argv
            if sail:
                sys.argv.remove("--sail")
            SPAWN = "local sail = " + str(sail).lower() + "\n" + CARGO + SPAWN
        SPAWN = BOATS + SPAWN
    scenes.SCENES["8"] = dict(scenes.SCENES["1060"], spawn=SPAWN, expected=8)
    # Reuse only the alive/missing check format; keep the run labelled separately.
    parse = stress_ab.parse_check
    stress_ab.parse_check = lambda text, scene, marker: parse(text, "1060", marker)
    observe = "--observe" in sys.argv
    if observe:
        sys.argv.remove("--observe")
    scenes.MEASURE_START = LAUNCH + (OBSERVE if observe else "") + scenes.MEASURE_START
    sys.argv.extend(["--scene", "8", "--arms", "stock", "--warmup-ticks", "5", "--ticks", "120"])
    sys.exit(stress_ab.main())
