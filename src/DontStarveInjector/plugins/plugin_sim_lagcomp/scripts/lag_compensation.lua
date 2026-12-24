-- lag_compensation.lua
-- Monkey-patches TheSim:FindEntities to extrapolate remote player positions
-- by half-RTT before the spatial query, then restores them afterward.
-- Only active on the master sim (server context).

local ctx = ...
local GLOBAL = GLOBAL
local rawget = GLOBAL.rawget
local function g(name)
    return rawget(GLOBAL, name)
end
local services = ctx.services
local get_raw_ptr = services:get("DS_LUAJIT_entity_get_raw_ptr")
local init = services:get("DS_LUAJIT_lag_comp_init")
local update_snapshot = services:get("DS_LUAJIT_lag_comp_update_snapshot")
local apply_all = services:get("DS_LUAJIT_lag_comp_apply_all")
local restore_all = services:get("DS_LUAJIT_lag_comp_restore_all")
local clear_slot = services:get("DS_LUAJIT_lag_comp_clear_slot")

local MAX_SLOTS
local player_slots = {}
local free_slots = {}

local RTT_REFRESH_INTERVAL = 2

-- Prefer the native per-client RTT (network.stats: DS_LUAJIT_net_client_ping)
-- over the Lua-side ping field; fall back to client.ping when unavailable.
local native_client_ping = ctx.services:get("DS_LUAJIT_net_client_ping")
local warned_native_ping_missing = false

local function row_rtt_ms(client)
    if native_client_ping and type(client.userid) == "string" then
        local ok, ms = pcall(native_client_ping, client.userid)
        if ok and type(ms) == "number" and ms >= 0 then
            return ms, "native"
        end
    end
    return client.ping, "lua"
end

local cached_rtt_map = {}
local seen_rtt = {}
local snapshot_seen = {}

local function alloc_slot()
    local n = #free_slots
    if n == 0 then return nil end
    local slot = free_slots[n]
    free_slots[n] = nil
    return slot
end

local function free_slot(slot)
    clear_slot(slot)
    free_slots[#free_slots + 1] = slot
end

local function on_player_joined(world, player)
    if not player then return end
    local userid = player.userid
    if not userid or userid == "" then
        print("[sim.lagcomp] player joined without userid; slot not allocated")
        return
    end
    if player_slots[userid] then return end

    local slot = alloc_slot()
    if not slot then
        print("[sim.lagcomp] no free slot for userid=" .. tostring(userid))
        return
    end
    player_slots[userid] = { slot = slot }
    print("[sim.lagcomp] player slot userid=" .. tostring(userid) .. " slot=" .. tostring(slot))
end

local function on_player_left(world, player)
    if not player then return end
    local userid = player.userid
    if not userid then return end
    local entry = player_slots[userid]
    if not entry then return end
    free_slot(entry.slot)
    player_slots[userid] = nil
end

local function is_host_entry(client)
    return client.performance ~= nil
end

local function refresh_rtt_map()
    local map = {}
    local net = g("TheNet")
    local ok, clients = pcall(function() return net:GetClientTable() end)
    if not ok or not clients then
        cached_rtt_map = map
        return
    end
    local saw_client = false
    local saw_native = false
    for _, client in ipairs(clients) do
        if not is_host_entry(client) and client.userid then
            saw_client = true
            local rtt_ms, source = row_rtt_ms(client)
            if type(rtt_ms) == "number" then
                map[client.userid] = rtt_ms / 2000.0
                saw_native = saw_native or source == "native"
                if seen_rtt[client.userid] ~= rtt_ms then
                    seen_rtt[client.userid] = rtt_ms
                    print("[sim.lagcomp] rtt userid=" .. tostring(client.userid)
                        .. " ms=" .. tostring(rtt_ms) .. " source=" .. tostring(source)
                        .. " half_rtt_s=" .. tostring(rtt_ms / 2000.0))
                end
            end
        end
    end
    if saw_client and not saw_native and not warned_native_ping_missing then
        warned_native_ping_missing = true
        print("[sim.lagcomp] native client ping unavailable, falling back to GetClientTable().ping")
    end
    cached_rtt_map = map
end

local function update_all_snapshots()
    local players = g("AllPlayers")
    if not players then return end

    for _, player in ipairs(players) do
        local userid = player.userid
        local entry = userid and player_slots[userid]
        if entry then
            local half_rtt = cached_rtt_map[userid] or 0
            local ent_ud = player.entity
            if ent_ud then
                local raw_ptr = get_raw_ptr(ent_ud)
                if raw_ptr then
                    if not snapshot_seen[entry.slot] then
                        snapshot_seen[entry.slot] = true
                        print("[sim.lagcomp] snapshot slot=" .. tostring(entry.slot)
                            .. " userid=" .. tostring(userid) .. " half_rtt=" .. tostring(half_rtt))
                    end
                    update_snapshot(raw_ptr, entry.slot, half_rtt)
                end
            end
        end
    end
end

local sim = g("TheSim")
local sim_mt = sim and getmetatable(sim) and getmetatable(sim).__index
if not sim_mt then
    print("[sim.lagcomp] skipped: TheSim metatable unavailable")
    return
end
local original_FindEntities = sim_mt.FindEntities
local pcall = GLOBAL.pcall
local error = GLOBAL.error
local select = GLOBAL.select
local unpack = GLOBAL.unpack

local function pack_call(...)
    return select("#", ...), { ... }
end

sim_mt.FindEntities = function(...)
    apply_all()
    local n, results = pack_call(pcall(original_FindEntities, ...))
    restore_all()
    if not results[1] then
        error(results[2], 0)
    end
    return unpack(results, 2, n)
end

local add_sim_post_init = ctx.mod_env and rawget(ctx.mod_env, "AddSimPostInit")
if type(add_sim_post_init) ~= "function" then
    print("[sim.lagcomp] skipped: AddSimPostInit unavailable")
    return
end
add_sim_post_init(function()
    local net = g("TheNet")
    local world = g("TheWorld")
    local players = g("AllPlayers")
    local scheduler = g("scheduler")
    local staticScheduler = g("staticScheduler")
    local frame_count = g("FRAMES")
    MAX_SLOTS = (net and net:GetServerMaxPlayers()) or 6
    if not world or not world.ismastersim then
        print("[sim.lagcomp] inactive phase=not_mastersim")
        return
    end
    init(MAX_SLOTS)
    print("[sim.lagcomp] active slots=" .. tostring(MAX_SLOTS)
        .. " scheduler=" .. tostring(scheduler ~= nil)
        .. " staticScheduler=" .. tostring(staticScheduler ~= nil))

    for i = MAX_SLOTS - 1, 0, -1 do
        free_slots[#free_slots + 1] = i
    end

    for _, player in ipairs(players or {}) do
        on_player_joined(world, player)
    end

    world:ListenForEvent("ms_playerjoined", on_player_joined)
    world:ListenForEvent("ms_playerleft", on_player_left)

    refresh_rtt_map()

    if scheduler then
        scheduler:ExecutePeriodic(RTT_REFRESH_INTERVAL, function()
            refresh_rtt_map()
        end, nil, nil, "lag_comp_rtt_refresh")
    end

    if staticScheduler then
        staticScheduler:ExecutePeriodic(frame_count, function()
            update_all_snapshots()
        end, nil, nil, "lag_comp_snapshot_tick")
    end
end)
