-- jit.runtime — ForceJitOpt + EnabledJIT + frostxx/encrypted kleiloadlua hook.
-- Priority 70: last among jit-related (after debug.profiler prio 20).
--
-- Reads mod metadata published by jit.tailcall (prio 10).

local function get_config(ctx, key)
    local value
    local config = ctx and ctx.config
    if type(config) == "function" then
        value = config(key)
    elseif type(config) == "table" then
        value = config[key]
    end
    -- The projected view may only carry this state's keys; the installer env binds
    -- GetModConfigData for a built-in package, so fall through for the rest.
    if value == nil and type(GetModConfigData) == "function" then
        value = GetModConfigData(key)
    end
    return value
end

local function table_hmask(tab)
    if type(tab) ~= "table" then
        return 0
    end
    local count = 0
    for k, v in pairs(tab) do
        if k ~= nil and v ~= nil then
            count = count + 1
        end
    end
    return count
end

local function startWith(str, prefix)
    return str:find(prefix, 1, true) == 1
end

local function filename2modname(filename)
    local prefix = "../mods/"
    local modname_prefix_pos = #prefix + 1
    if startWith(filename, prefix) then
        local pos = filename:find("/", #prefix + 1, true)
        if pos then
            return filename:sub(modname_prefix_pos, pos - 1)
        end
    end
end

local function ForceJitOpt(has_luajit)
    if not has_luajit then
        return
    end
    local jit_opt = require("jit.opt")
    jit_opt.start(
        "maxtrace=4000",
        "minstitch=2",
        "maxrecord=8000",
        "sizemcode=64",
        "maxmcode=4000",
        "maxirconst=1000"
    )
end

local function HookKleiloadlua(encryptedMods, frostxxMods, injector, ctx)
    local function decrypt_file(filename)
        if not injector then
            return
        end
        local str = injector.DS_LUAJIT_Fengxun_Decrypt(filename)
        if str ~= nil then
            assert(type(str) == "string")
            -- '@' marks a file chunk: mods that derive names from
            -- debug.getinfo(1, "S").source (e.g. workshop-2979177306's
            -- components) would otherwise see "[string \"...\"]".
            return loadstring(str, "@" .. filename)
        end
    end

    local hmask = table_hmask(frostxxMods)
    -- Heuristically detected encrypted mods get PROTO_NOJIT so the encrypted
    -- loader never runs under the JIT. This is not a string.dump record: no
    -- per-mod dump policy exists.
    local emask = table_hmask(encryptedMods)
    if hmask > 0 or emask > 0 then
        local _kleiloadlua = kleiloadlua
        local jit_table = ctx and ctx.jit or nil
        GLOBAL.kleiloadlua = function(filename, ...)
            local modname = filename2modname(filename)
            if modname and hmask > 0 then
                if frostxxMods[modname] and not filename:find("modinfo.lua", 1, true) then
                    if filename:find("modmain.lua", 1, true) then
                        filename = filename:gsub("modmain.lua", "modmain0.lua")
                    elseif filename:find("modworldgenmain.lua", 1, true) then
                        filename = filename:gsub("modworldgenmain.lua", "modworldgenmain0.lua")
                    end

                    local fn = decrypt_file(filename)
                    if fn then
                        return fn
                    end
                end
            end

            local m = _kleiloadlua(filename, ...)
            if modname and type(m) == "function" and jit_table and jit_table.off then
                if emask > 0 and encryptedMods[modname] then
                    jit_table.off(m, true)
                end
            end
            return m
        end
    end
end

-- Run with the package loader's context.
local ctx = ...
ctx.jit = jit
local has_luajit = ctx and ctx.has_luajit
ForceJitOpt(has_luajit)

-- EnabledJIT uses GetModConfigData / ctx.config
if has_luajit then
    local jit_mod = ctx.jit
    if jit_mod and jit_mod.off then
        jit_mod.off()
    end
    local enabled_jit = get_config(ctx, "EnabledJIT")
    if enabled_jit and type(AddSimPostInit) == "function" then
        AddSimPostInit(function()
            local j = ctx and ctx.jit
            if j and j.on then
                j.on()
            end
        end)
    end
end

local manager, frostxx = ctx.services:get("jit.tailcall.mod_metadata")()
local encrypted = (manager and manager.EncryptedMods) or {}
HookKleiloadlua(encrypted, frostxx or {}, ctx.injector, ctx)
