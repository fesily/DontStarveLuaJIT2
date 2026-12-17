-- DST Android 2.3.1 fixture automation, loaded through the engine console:
--   dofile("dst_android_fixture.lua")
--
-- Python stages this file into the game's "<saves>/motd_images/" KleiFile
-- mount and sends the dofile command; all gameplay automation lives here,
-- equivalent to a tiny mod.

if rawget(_G, "__dst_android_fixture_running") then
    return
end
if not TheFrontEnd or type(StartStaticThread) ~= "function" then
    return
end

local function active_screen()
    return TheFrontEnd and TheFrontEnd:GetActiveScreen()
end

local function log(...)
    print("[DST_ANDROID_FIXTURE]", ...)
end

rawset(_G, "__dst_android_fixture_running", true)

local screen = active_screen()
local screen_name = screen and screen.name
log("LOADED", screen_name, "player", ThePlayer ~= nil)

if screen_name == "MainScreen" then
    log("HOSTING")
    local ok, err = pcall(function()
        screen:OnHostButton()
    end)
    log("HOST_RESULT", ok, tostring(err))
    return
end

-- After OnHostButton the engine restarts instance_0's Lua state, so Python
-- reloads this file via the console. Wait through worldgen/load for LobbyScreen,
-- call its final spawn callback directly (no button/panel clicks), close the
-- post-spawn dialog, and report the HUD screen once ThePlayer exists.
if rawget(_G, "DST_SNAPSHOT_MODE") then
    dofile("dst_bullet_snapshot.lua")
end
local spawn_requested = false
StartStaticThread(function()
    for _ = 1, 2400 do
        local s = active_screen()
        local name = s and s.name
        if not spawn_requested and name == "LobbyScreen" then
            spawn_requested = true
            local ok, err = pcall(function()
                s.cb("wilson", "wilson_none", "", "", "", "")
            end)
            log("SPAWN_REQUEST", ok, tostring(err))
        elseif ThePlayer ~= nil then
            if name == "PopupDialogScreen" or name == "PopupOverlayDialogScreen" then
                local ok, err = pcall(function()
                    Profile:SetTouchControlShowed(true)
                    Profile:Save()
                    if s.Close then
                        s:Close()
                    else
                        TheFrontEnd:PopScreen(s)
                    end
                end)
                log("POPUP_CLOSE", ok, tostring(err))
            elseif name and name ~= "" then
                log("ENTERED", name, "player_spawned")
                return
            end
        end
        Sleep(0.1)
    end
    log("TIMEOUT")
end, "dst_android_fixture_enter")
