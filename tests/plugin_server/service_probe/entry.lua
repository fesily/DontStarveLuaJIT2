-- Test-only plugin service probe.
--
-- Consumes DS_LUAJIT_net_client_ping and DS_LUAJIT_fork_save_poll strictly
-- through ctx.services:get (never through GLOBAL.GameInjector), declares no
-- service of its own and writes no globals.
local ctx = ...
local GLOBAL = GLOBAL
local print = print
local tostring = tostring
local type = type
local ipairs = ipairs
local pcall = GLOBAL.pcall
local rawget = GLOBAL.rawget

local function token(name, body)
    print("[svc_probe] TOKEN " .. name .. (body and (" " .. body) or ""))
end

local function fmt_bool(value)
    return value and "true" or "false"
end

if type(ctx) ~= "table" or type(ctx.services) ~= "table" then
    token("SVC_PLUGIN_FAIL", "reason=missing_ctx")
    return
end

local ping = ctx.services:get("DS_LUAJIT_net_client_ping")
local fork_poll = ctx.services:get("DS_LUAJIT_fork_save_poll")
if type(ping) ~= "function" or type(fork_poll) ~= "function" then
    token("SVC_PLUGIN_FAIL",
        "ping=" .. type(ping) .. " poll=" .. type(fork_poll))
    return
end
token("SVC_PLUGIN_LOADED", "ping=function poll=function")

local function globals_leaked()
    local names = {
        "GameInjector",
        "GameLuaInjector",
        "ctx",
        "DS_LUAJIT_net_client_ping",
        "DS_LUAJIT_fork_save_poll",
        "DS_LUAJIT_fork_save",
        "DS_LUAJIT_fork_save_exit",
        "DS_LUAJIT_fork_save_wait",
        "DS_LUAJIT_fork_save_cleanup",
        "svc_probe_leak",
    }
    local leaked = ""
    for i = 1, #names do
        if rawget(GLOBAL, names[i]) ~= nil then
            if leaked ~= "" then
                leaked = leaked .. ","
            end
            leaked = leaked .. names[i]
        end
    end
    if leaked == "" then
        leaked = "none"
    end
    return leaked
end
do
    token("SVC_GLOBALS_HIDDEN", "leaked=" .. globals_leaked())
end

do
    local has_luajit = ctx.has_luajit == true
    local jit_ok, jit_mod = pcall(require, "jit")
    local version_num = "none"
    if jit_ok and type(jit_mod) == "table" and jit_mod.version_num ~= nil then
        version_num = tostring(jit_mod.version_num)
    end
    token("SVC_VM",
        "has_luajit=" .. fmt_bool(has_luajit)
        .. " require_jit_ok=" .. fmt_bool(jit_ok)
        .. " version_num=" .. version_num
        .. " global_jit_nil=" .. fmt_bool(rawget(GLOBAL, "jit") == nil)
        .. " global_ffi_nil=" .. fmt_bool(rawget(GLOBAL, "ffi") == nil))
end

local state = {
    last_poll_status = nil,
    saw_running = false,
    saw_completion = false,
    save_triggered = false,
    save_callback = false,
    valid_samples = 0,
    ping_min = nil,
    ping_max = nil,
    wait_logged = false,
    stable_emitted = false,
    error_contrast_emitted = false,
    player_valid_emitted = false,
}

local function poll_once()
    local ok, status = pcall(fork_poll)
    if not ok then
        token("SVC_POLL_ERROR", "error=1")
        return "error"
    end
    status = tostring(status)
    if status ~= state.last_poll_status then
        state.last_poll_status = status
        token("SVC_POLL_STATUS", "status=" .. status)
    end
    if status == "running" then
        state.saw_running = true
    end
    if state.saw_running and status == "idle" and not state.saw_completion then
        state.saw_completion = true
        token("SVC_POLL_COMPLETED", "status=idle")
    end
    return status
end

local function try_ping(value)
    local ok, result = pcall(ping, value)
    return ok, result
end

local function try_wrapper_ping(net, value)
    if net == nil then
        return false, "no_net"
    end
    local ok, result = pcall(function()
        return net:GetClientPing(value)
    end)
    return ok, result
end

do
    local e_ok, e_res = try_ping("")
    local u_ok, u_res = try_ping("not-a-connected-player")
    local n_ok, n_res = try_ping(nil)
    local nil_safe = true
    local nil_text = n_ok and tostring(n_res) or "error"
    token("SVC_PING_ERRORS",
        "empty_ok=" .. fmt_bool(e_ok) .. " empty=" .. tostring(e_res)
        .. " unknown_ok=" .. fmt_bool(u_ok) .. " unknown=" .. tostring(u_res)
        .. " nil_ok=" .. fmt_bool(n_ok) .. " nil=" .. nil_text
        .. " nil_safe=" .. fmt_bool(nil_safe))
end

local initial_status = poll_once()
token("SVC_POLL_LOAD", "status=" .. tostring(initial_status))

local trigger_save = false
if type(ctx.get_config) == "function" then
    local ok, value = pcall(ctx.get_config, "TriggerForkSave")
    trigger_save = ok and value == true
    local shown = ok and tostring(value) or "error"
    token("SVC_CONFIG", "TriggerForkSave=" .. shown)
elseif type(ctx.config) == "table" then
    trigger_save = ctx.config.TriggerForkSave == true
    token("SVC_CONFIG", "TriggerForkSave=" .. tostring(ctx.config.TriggerForkSave))
end

local function trigger_fork_save()
    if state.save_triggered then
        return
    end
    state.save_triggered = true
    local before = poll_once()
    token("SVC_FORK_SAVE_BEGIN", "pre_poll=" .. tostring(before))
    local savegame = rawget(GLOBAL, "SaveGame")
    if type(savegame) ~= "function" then
        token("SVC_FORK_SAVE_ERROR", "reason=SaveGame_missing")
        return
    end
    local function on_saved()
        state.save_callback = true
        local status = poll_once()
        token("SVC_FORK_SAVE_CALLBACK", "poll=" .. tostring(status) .. " done=true")
    end
    local ok, err = pcall(function()
        savegame(false, on_saved)
    end)
    local after = poll_once()
    token("SVC_FORK_SAVE_RETURN",
        "ok=" .. fmt_bool(ok)
        .. " poll=" .. tostring(after)
        .. " err=" .. (ok and "none" or "error"))
end

local function scan_clients()
    local net = rawget(GLOBAL, "TheNet")
    if net == nil or type(net.GetClientTable) ~= "function" then
        return
    end
    local ok, clients = pcall(function()
        return net:GetClientTable()
    end)
    if not ok or type(clients) ~= "table" then
        return
    end
    local all_players = rawget(GLOBAL, "AllPlayers")
    for i = 1, #clients do
        local client = clients[i]
        local userid = client and client.userid
        if type(userid) == "string" and userid ~= "" then
            local is_valid_player = false
            local all_players_userid = ""
            if type(all_players) == "table" then
                for j = 1, #all_players do
                    local player = all_players[j]
                    if player ~= nil and player.userid == userid then
                        is_valid_player = true
                        all_players_userid = tostring(player.userid)
                    end
                end
            end
            if is_valid_player then
                if not state.player_valid_emitted then
                    state.player_valid_emitted = true
                    token("SVC_PLAYER_SOURCES",
                        "clienttable=" .. userid
                        .. " allplayers=" .. all_players_userid
                        .. " matched=" .. fmt_bool(
                            userid == all_players_userid and all_players_userid ~= ""))
                    token("SVC_PLAYER_VALID", "userid=" .. userid)
                end
                local p_ok, native = pcall(ping, userid)
                local w_ok, wrapper = try_wrapper_ping(net, userid)
                if p_ok and type(native) == "number" and native >= 0 then
                    state.valid_samples = state.valid_samples + 1
                    if state.ping_min == nil or native < state.ping_min then
                        state.ping_min = native
                    end
                    if state.ping_max == nil or native > state.ping_max then
                        state.ping_max = native
                    end
                    if state.valid_samples <= 3 or state.valid_samples % 5 == 0 then
                        token("SVC_PING_VALID",
                            "userid=" .. userid
                            .. " native=" .. tostring(native)
                            .. " wrapper=" .. tostring(w_ok and wrapper or "error")
                            .. " sample=" .. tostring(state.valid_samples))
                    end
                    if state.valid_samples >= 3 and not state.stable_emitted then
                        state.stable_emitted = true
                        token("SVC_PING_STABLE",
                            "userid=" .. userid
                            .. " min=" .. tostring(state.ping_min)
                            .. " max=" .. tostring(state.ping_max)
                            .. " samples=" .. tostring(state.valid_samples))
                        local e_ok, e_res = try_ping("")
                        local u_ok, u_res = try_ping("not-a-connected-player")
                        local we_ok, we_res = try_wrapper_ping(net, "")
                        local wn_ok, wn_res = try_wrapper_ping(net, nil)
                        local ok_all = e_ok and u_ok and we_ok and wn_ok
                        state.error_contrast_emitted = true
                        token("SVC_PING_ERROR_CONTRAST",
                            "native_empty=" .. tostring(e_res)
                            .. " native_unknown=" .. tostring(u_res)
                            .. " wrapper_empty=" .. tostring(we_res)
                            .. " wrapper_nil=" .. tostring(wn_res)
                            .. " ok=" .. fmt_bool(ok_all))
                    end
                elseif not state.wait_logged then
                    state.wait_logged = true
                    token("SVC_PING_WAIT",
                        "userid=" .. userid
                        .. " native=" .. tostring(native)
                        .. " wrapper=" .. tostring(w_ok and wrapper or "error"))
                end
            end
        end
    end
end

local function on_sim_post_init()
    token("SVC_WORLD_READY", "sim_post_init")
    local world = rawget(GLOBAL, "TheWorld")
    local session = "none"
    if world ~= nil and world.meta ~= nil and world.meta.session_identifier ~= nil then
        session = tostring(world.meta.session_identifier)
    end
    token("SVC_WORLD_SESSION", "id=" .. session)
    local world_poll = poll_once()
    token("SVC_POLL_WORLD", "status=" .. tostring(world_poll))

    local net = rawget(GLOBAL, "TheNet")
    local has_wrapper = false
    if net ~= nil then
        local ok_fn, fn = pcall(function() return net.GetClientPing end)
        has_wrapper = ok_fn and type(fn) == "function"
    end
    local we_ok, we_res = try_wrapper_ping(net, "")
    local wu_ok, wu_res = try_wrapper_ping(net, "not-a-connected-player")
    local wn_ok, wn_res = try_wrapper_ping(net, nil)
    local wt_ok, wt_res = try_wrapper_ping(net, 123)
    token("SVC_WRAPPER_ERRORS",
        "present=" .. fmt_bool(has_wrapper)
        .. " empty_ok=" .. fmt_bool(we_ok) .. " empty=" .. tostring(we_res)
        .. " unknown_ok=" .. fmt_bool(wu_ok) .. " unknown=" .. tostring(wu_res)
        .. " nil_ok=" .. fmt_bool(wn_ok) .. " nil=" .. tostring(wn_res)
        .. " number_ok=" .. fmt_bool(wt_ok) .. " number=" .. tostring(wt_res))

    if world ~= nil and type(world.DoPeriodicTask) == "function" then
        world:DoPeriodicTask(1.0, function()
            poll_once()
            scan_clients()
        end)
    end
    if trigger_save and world ~= nil and type(world.DoTaskInTime) == "function" then
        world:DoTaskInTime(3, function()
            trigger_fork_save()
        end)
    end
end

local add_sim_post_init = nil
if ctx.mod_env ~= nil then
    add_sim_post_init = ctx.mod_env["AddSimPostInit"]
end
if type(add_sim_post_init) ~= "function" then
    add_sim_post_init = AddSimPostInit
end
if type(add_sim_post_init) == "function" then
    add_sim_post_init(on_sim_post_init)
else
    token("SVC_PLUGIN_FAIL", "reason=AddSimPostInit_missing")
end
