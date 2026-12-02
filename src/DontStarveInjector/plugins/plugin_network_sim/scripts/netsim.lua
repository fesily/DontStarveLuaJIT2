-- netsim.lua
-- Lua bridge for the native C++ network simulator (client-side only).
local ctx = ...
local services = ctx.services
local enable = services:get("DS_LUAJIT_net_sim_enable")
local set = services:get("DS_LUAJIT_net_sim_set")
local update = services:get("DS_LUAJIT_net_sim_update")
local get_stats = services:get("DS_LUAJIT_net_sim_get_stats")

local NetSim = {}

function NetSim.Enable(on)
    enable(on)
end

function NetSim.Set(delay_ms, jitter_ms, loss_pct)
    set(delay_ms, jitter_ms, loss_pct)
end

function NetSim.Update()
    update()
end

function NetSim.GetStats()
    return get_stats()
end

function NetSim.Simulate(delay_ms, jitter_ms, loss_pct)
    NetSim.Set(delay_ms, jitter_ms, loss_pct)
    NetSim.Enable(true)
end

function NetSim.Stop()
    NetSim.Enable(false)
end

-- The view is plugin-local; NetSim is an engine global other scripts read.
local engine = rawget(_G, "GLOBAL") or _G
engine.NetSim = NetSim

AddSimPostInit(function()
    if not TheWorld or TheWorld.ismastersim then return end
    scheduler:ExecutePeriodic(0, function()
        update()
    end)
end)

-- HUD overlay: shows live NetSim stats on the player HUD (client only)
local Text = require "widgets/text"
AddClassPostConstruct("screens/playerhud", function(self)
    local text = self.over_root:AddChild(Text(BODYTEXTFONT, 18))
    text:SetColour(1, 0.843, 0, 0.8)  -- #FFD700 at 80% opacity
    text:SetPosition(0, -300)
    text:Hide()
    self.net_sim_display = text

    self.inst:DoPeriodicTask(0.5, function()
        local stats = NetSim.GetStats()
        if not stats then
            text:Hide()
            return
        end
        local stats_ref = ffi_get_stats ~= nil and stats[0] or stats
        if stats_ref.enabled then
            text:SetString(string.format(
                "NetSim: delay=%dms jitter=%dms loss=%d%% | queued=%d sent=%d dropped=%d",
                tonumber(stats_ref.delay_ms) or 0,
                tonumber(stats_ref.jitter_ms) or 0,
                math.floor((tonumber(stats_ref.loss_pct) or 0) + 0.5),
                tonumber(stats_ref.queue_depth) or 0,
                tonumber(stats_ref.packets_released) or 0,
                tonumber(stats_ref.packets_dropped) or 0
            ))
            text:Show()
        else
            text:Hide()
        end
    end)
end)
