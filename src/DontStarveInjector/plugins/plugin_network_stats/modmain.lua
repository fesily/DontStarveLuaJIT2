-- plugins/plugin_network_stats/modmain.lua
-- Expose the native per-client RTT (network.stats) as TheNet:GetClientPing.

local ctx = ...
local client_ping = ctx.services:get("DS_LUAJIT_net_client_ping")

local net = GLOBAL.rawget(GLOBAL, "TheNet")
local net_mt = net and getmetatable(net) and getmetatable(net).__index
if not net_mt then
    return
end

-- Returns the client's round-trip time in milliseconds, or -1 when unknown
-- (feature disabled / client not seen yet).
function net_mt:GetClientPing(userid)
    if type(userid) ~= "string" then
        return -1
    end
    return client_ping(userid)
end
