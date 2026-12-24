-- plugins/plugin_fps_render/modmain.lua
-- TargetRenderFPS → DS_LUAJIT_set_target_fps + SetNetbookMode.
-- Non-Windows GetModConfigData returns nil (HookGetModConfigData).

local ctx = ...
if not ctx.is_client then
    return
end

local targetfps
if type(GetModConfigData) == "function" then
    targetfps = GetModConfigData("TargetRenderFPS")
end
if not targetfps then
    return
end
if ctx.services:get("DS_LUAJIT_set_target_fps")(targetfps, 1) > 0 then
    local sim = rawget(GLOBAL, "TheSim")
    if sim and type(sim.SetNetbookMode) == "function" then
        print("Reset fps by SetNetbookMode", targetfps)
        sim:SetNetbookMode(false)
        print("fps.render: SetNetbookMode(false) applied", targetfps)
    else
        print("fps.render: TheSim unavailable in this phase; target fps set without SetNetbookMode")
    end
end
