-- plugins/plugin_network_sim/modmain.lua
local ctx = ...
if ctx.is_client then
    ctx.import("scripts/netsim.lua")
end
