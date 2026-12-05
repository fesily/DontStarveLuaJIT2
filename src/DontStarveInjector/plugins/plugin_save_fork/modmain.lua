print("Dedicated server, load fork_save")
local ctx = ...
if not ctx.is_client then
    AddGamePostInit(function()
        ctx.import("scripts/fork_save.lua")
    end)
end
