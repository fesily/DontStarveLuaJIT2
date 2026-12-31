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

-- HUD overlay: shows live NetSim stats on the player HUD (client only).
-- parent under self.root: PlayerHud:CreateOverlays() kills all over_root
-- children and would otherwise leave this text stale.
local Text = require "widgets/text"
local function ensure_hud_text(self)
    local old = self.net_sim_display
    if old and old.inst and old.inst:IsValid() then
        return old
    end
    local text = self.root:AddChild(Text(BODYTEXTFONT, 22))
    text:SetColour(1, 0.843, 0, 1)
    text:SetHAnchor(ANCHOR_MIDDLE)
    text:SetVAnchor(ANCHOR_TOP)
    text:SetPosition(0, -95)
    text:Hide()
    self.net_sim_display = text
    return text
end

AddClassPostConstruct("screens/playerhud", function(self)
    local text = ensure_hud_text(self)
    self.inst.net_sim_task = text.inst:DoPeriodicTask(0.5, function()
        if not self.inst:IsValid() then
            return
        end
        if not text.inst or not text.inst:IsValid() then
            text = ensure_hud_text(self)
        end
        local stats = NetSim.GetStats()
        if not stats then
            text:Hide()
            return
        end
        if stats.enabled then
            text:SetString(string.format(
                "NetSim: delay=%dms jitter=%dms loss=%d%% | queued=%d sent=%d dropped=%d",
                tonumber(stats.delay_ms) or 0,
                tonumber(stats.jitter_ms) or 0,
                math.floor((tonumber(stats.loss_pct) or 0) + 0.5),
                tonumber(stats.queue_depth) or 0,
                tonumber(stats.packets_released) or 0,
                tonumber(stats.packets_dropped) or 0
            ))
            text:Show()
        else
            text:Hide()
        end
    end)
end)
