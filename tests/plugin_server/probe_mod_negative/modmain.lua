-- Negative-control probe: a healthy world that immediately pauses the server
-- before the direct API Tick check, proving the runner reports failure (not a
-- false green) when API Tick evidence shows the server was already paused.
local _G = GLOBAL
local print = _G.print
local tostring = _G.tostring
local type = _G.type
local rawget = _G.rawget
local pcall = _G.pcall

local function token(name, body)
    print("[lg_probe] TOKEN " .. name .. " " .. (body or "1"))
end

AddGamePostInit(function()
    token("LG_MOD_LOADED", "probe_mod_negative")
    if rawget(_G, "GameInjector") == nil and rawget(_G, "GameLuaInjector") == nil then
        token("LG_INJECT_SCRUBBED", "GameInjector/GameLuaInjector nil (expected)")
    else
        token("LG_INJECT_LEAK", "GameInjector/GameLuaInjector visible")
    end
end)

AddSimPostInit(function()
    token("LG_WORLD_READY", "sim_post_init")
    local sim = rawget(_G, "TheSim")
    local net = rawget(_G, "TheNet")
    local tick = "none"
    local paused = "unknown"
    local api_ok = true
    if sim ~= nil and type(sim.GetTick) == "function" then
        local ok, value = pcall(function() return sim:GetTick() end)
        if ok then
            tick = tostring(value)
        else
            api_ok = false
            tick = "error:" .. tostring(value)
        end
    else
        api_ok = false
        tick = "missing"
    end
    if net ~= nil then
        local ok, value = pcall(function() return net:IsServerPaused() end)
        if ok then
            paused = tostring(value and true or false)
        else
            paused = "error:" .. tostring(value)
        end
    else
        paused = "missing"
    end
    token("LG_API_READY", "tick=" .. tick .. " paused=" .. paused .. " api_ok=" .. tostring(api_ok))
    if net ~= nil and type(net.SetServerPaused) == "function" then
        local ok, err = pcall(function() net:SetServerPaused(true) end)
        token("LG_NEGATIVE_PAUSE", "ok=" .. tostring(ok) .. " err=" .. tostring(err))
    else
        token("LG_NEGATIVE_PAUSE", "ok=false err=missing_SetServerPaused")
    end
end)
