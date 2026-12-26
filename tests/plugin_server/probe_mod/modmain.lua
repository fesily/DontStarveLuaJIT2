-- L-G probe: emit log tokens for the dedicated harness.
-- The normal-mod surface must not expose the private native injector tables;
-- pause/Tick phases are driven externally through the server console API.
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
    token("LG_MOD_LOADED", "probe_modmain")
    local gi = rawget(_G, "GameInjector")
    local gli = rawget(_G, "GameLuaInjector")
    if gi == nil and gli == nil then
        token("LG_INJECT_SCRUBBED", "GameInjector/GameLuaInjector nil (expected for a stock mod)")
    else
        token("LG_INJECT_LEAK",
            "GameInjector=" .. tostring(gi ~= nil) .. " GameLuaInjector=" .. tostring(gli ~= nil))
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
end)
