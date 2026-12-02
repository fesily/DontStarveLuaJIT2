-- plugins/plugin_sim_lagcomp/modmain.lua
local ctx = ...
if not ctx.is_client then
    ctx.import("scripts/lag_compensation.lua")
end
