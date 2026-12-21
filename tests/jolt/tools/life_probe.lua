local life_snapshot
do
    local center = assert(rawget(_G, "_ds_soak_center"))
    local center_x, center_z = center[1], center[2]
    local cls = require("components/complexprojectile")
    local launch, hit, cancel = cls.Launch, cls.Hit, cls.Cancel
    local born = setmetatable({}, {__mode="k"})
    local previous, rows = {}, {}
    local function row(key)
        key = key or "<none>"
        local r = rows[key]
        if not r then
            r = {n=0, near=0, kept=0, launches=0, hits=0, cancels=0, active=0,
                 updating=0, old=0, asleep=0, invalid=0, low=0, mid=0, high=0,
                 falling=0, still=0, maxage=0, timed=0, ticks=0, animations=0}
            rows[key] = r
        end
        return r
    end
    function cls:Launch(...)
        local r = row(self.inst.prefab)
        r.launches = r.launches + 1
        born[self] = TheSim:GetTick()
        return launch(self, ...)
    end
    function cls:Hit(...)
        local r = row(self.inst.prefab)
        r.hits = r.hits + 1
        if born[self] then
            r.timed = r.timed + 1
            r.ticks = r.ticks + TheSim:GetTick() - born[self]
        end
        return hit(self, ...)
    end
    function cls:Cancel(...)
        local r = row(self.inst.prefab)
        r.cancels = r.cancels + 1
        born[self] = nil
        return cancel(self, ...)
    end
    local function finite(x)
        return x == x and math.abs(x) < math.huge
    end
    life_snapshot = function(i)
        local now, current = TheSim:GetTick(), {}
        for id, e in pairs(Ents) do
            local r = row(e.prefab)
            r.n = r.n + 1
            if previous[id] then r.kept = r.kept + 1 end
            current[id] = true
            local x, y, z
            if e.Transform then
                x, y, z = e.Transform:GetWorldPosition()
                local dx, dz = x - center_x, z - center_z
                if dx*dx + dz*dz <= 400 then r.near = r.near + 1 end
            end
            local c = e.components and e.components.complexprojectile
            -- These unnamed children already contribute to the <none> census.
            if c and e.animent and Ents[e.animent.GUID] == e.animent and not e.animent.prefab then
                r.animations = r.animations + 1
            end
            if c and e.updatecomponents and e.updatecomponents[c] then
                r.updating = r.updating + 1
            end
            if c and e:HasTag("activeprojectile") then
                r.active = r.active + 1
                local age = born[c] and now - born[c] or 0
                r.maxage = math.max(age, r.maxage)
                if age >= 150 then
                    r.old = r.old + 1
                    if e:IsAsleep() then r.asleep = r.asleep + 1 end
                    local _, vy = e.Physics:GetVelocity()
                    if not (finite(x) and finite(y) and finite(z) and finite(vy) and finite(c.velocity.y)) then
                        r.invalid = r.invalid + 1
                    elseif y <= 0.05 then r.low = r.low + 1
                    elseif y <= 0.5 then r.mid = r.mid + 1
                    else r.high = r.high + 1 end
                    if c.velocity.y < 0 then r.falling = r.falling + 1 end
                    if math.abs(vy) < 0.01 then r.still = r.still + 1 end
                end
            end
        end
        previous = current
        if i > 0 then
            print("JLIFE_TOTAL", i, NumEnts)
            for key, r in pairs(rows) do
                print("JLIFE", i, key, r.start or 0, r.n, r.near, r.kept, r.launches,
                      r.hits, r.cancels, r.start_active or 0, r.active, r.updating,
                      r.old, r.asleep, r.invalid, r.low, r.mid, r.high, r.falling,
                      r.still, r.maxage, r.timed, r.ticks, r.animations)
            end
        end
        local last = rows
        rows = {}
        for key, v in pairs(last) do
            if v.n > 0 then
                local r = row(key)
                r.start, r.start_active = v.n, v.active
            end
        end
    end
end
