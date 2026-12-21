-- Pick the same dry patch in the replayed world. Both stress scenes fit
-- within 25 units; include a margin so the first steps stay on land.
local function dry(x, z)
    for dx = -28, 28, 2 do
        for dz = -28, 28, 2 do
            if not TheWorld.Map:IsPassableAtPoint(x + dx, 0, z + dz) then
                return false
            end
        end
    end
    return true
end

local x, z = ...
if x == "player" then
    local px, _, pz = ThePlayer.Transform:GetWorldPosition()
    if dry(px, pz) then return px, 0, pz end
    -- The replay spawn can straddle water. Keep the whole ring on land.
    assert(dry(0, 0), "fallback stress area not passable")
    ThePlayer.Physics:Teleport(0, 0, 0)
    return 0, 0, 0
end
if x then
    assert(dry(x, z), "fixed stress area not passable")
    return x, 0, z
end
for radius = 0, 640, 16 do
    for offset = -radius, radius, 16 do
        for sign = -1, 1, 2 do
            local edge = sign * radius
            if dry(edge, offset) then return edge, 0, offset end
            if dry(offset, edge) then return offset, 0, edge end
        end
    end
end
error("no passable stress area")
