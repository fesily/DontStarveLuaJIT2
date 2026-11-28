-- Mod/plugins/package_load.lua
--
-- The ONE Lua entry runner. The injector's C++ host owns the package plan, the
-- execution order, the declared gates and the resolved configuration; this chunk
-- only replays one package's Lua face inside the current state:
--
--   1. bind the reviewed manifest block in a controlled manifest env and take the
--      package's `can_load` / `when` closures from it (upvalues intact);
--   2. evaluate `can_load(ctx)`, then `when(ctx)` under protected calls — either one
--      saying false means "not for this state", not a failure;
--   3. run the package's entry file (`modmain.lua` built-in, `plugin_main.lua`
--      external) in a package env built on the parent env the host handed us.
--
-- `Mod/modmain.lua` belongs to DST and is never run here.

local M = {}

-- A DST mod env runs under scripts/strict.lua: a bare read of an undeclared name
-- raises instead of returning nil. The runner only ever asks "does this env provide
-- it?", so every parent read is raw-first and error-tolerant.
local function safe_get(env, key)
    if type(env) ~= "table" then
        return nil
    end
    local ok_raw, raw = pcall(rawget, env, key)
    if ok_raw and raw ~= nil then
        return raw
    end
    local ok, value = pcall(function() return env[key] end)
    if ok then
        return value
    end
    return nil
end

local function compile(source, chunkname, env)
    local loader = loadstring or load
    local chunk, err = loader(source, chunkname)
    if type(chunk) ~= "function" then
        return nil, tostring(err)
    end
    if env ~= nil then
        setfenv(chunk, env)
    end
    return chunk
end

local function default_choose_translation(tbl)
    if type(tbl) ~= "table" then
        return tbl
    end
    return tbl[1]
end

-- The manifest helpers a package's modinfo.lua may use. The C++ side already parsed
-- the same block; this env exists so the predicates keep their own upvalues.
local function make_manifest_env(descriptor)
    local locale = ""
    local function translate(t)
        if type(t) ~= "table" then
            return t
        end
        t.zhr = t.zh
        t.zht = t.zht or t.zh
        return t[locale] or t.en
    end
    local toggle = {
        { description = "On", data = true },
        { description = "Off", data = false },
    }
    local section_counter = 0
    local function AddSection(label, hover)
        section_counter = section_counter + 1
        return {
            section_start = true,
            name = "SECTION_" .. section_counter,
            label = label,
            hover = hover,
            options = { { description = "", data = "" } },
            default = "",
        }
    end
    local env = {
        folder_name = descriptor.stem or "",
        locale = locale,
        ChooseTranslationTable = default_choose_translation,
        translate = translate,
        toggle = toggle,
        AddSection = AddSection,
        disable_by_gen_gc = { option = "EnabledGenGC", value = true, reason = "" },
        disable_by_lua51 = { option = "LuaVmType", values = { "lua51", "game" }, reason = "" },
        disable_by_non_win = false,
        disable_by_non_x64 = false,
    }
    -- The manifest may use the plain helpers (table/string/math) exactly like the C++
    -- sandbox allows; nothing else from the game globals is off limits to a manifest
    -- that the review already executed.
    return setmetatable(env, { __index = _G })
end

local function normalize_import(name)
    if type(name) ~= "string" then
        error("modimport name must be string", 3)
    end
    local rel = name
    if rel:sub(-4) == ".lua" then
        rel = rel:sub(1, -5)
    end
    return rel
end

-- A package env on top of the parent env the host chose for this state/phase. Writes
-- land in the parent (engine mods expect that); reads fall through to it, except the
-- two injector tables for an external pack, which only get the explicit host grant.
local function make_package_env(descriptor, parent_env, api, ctx)
    -- Reads fall through to the parent env, then to the real globals: a package env
    -- is a mod env, not a fresh sandbox. An external pack additionally never borrows
    -- the two injector tables from either layer — only the host's explicit grant.
    local parent_index = function(_, key)
        if descriptor.external and (key == "GameInjector" or key == "GameLuaInjector") then
            return nil
        end
        local value = safe_get(parent_env, key)
        if value ~= nil then
            return value
        end
        -- raw: this chunk's _G may be a capability proxy with its own __index.
        return rawget(_G, key)
    end

    local config = descriptor.config or {}
    local function get_config(key)
        local value = config[key]
        if value == nil then
            return nil
        end
        return value -- `false` is a value, not "missing"
    end

    local env
    local function modimport(name)
        local rel = normalize_import(name)
        local source, reason = api.read(rel .. ".lua")
        if type(source) ~= "string" then
            error("package modimport failed: " .. tostring(reason or rel), 2)
        end
        local chunk, err = compile(source, "@" .. descriptor.root .. rel .. ".lua", env)
        if chunk == nil then
            error("package modimport failed: " .. tostring(err), 2)
        end
        return chunk()
    end

    -- The projected view only carries schema keys; the parent env's own
    -- GetModConfigData (the engine's, bound for the installer mod) still answers the
    -- UI-only rows a face may read.
    local engine_get_config = safe_get(parent_env, "GetModConfigData")
    local function get_config_for_mod(key)
        if api.config_for_mod then
            return api.config_for_mod(descriptor.modname, key)
        end
        local value = get_config(key)
        if value == nil and type(engine_get_config) == "function" then
            value = engine_get_config(key)
        end
        return value
    end
    env = {
        MODROOT = descriptor.root,
        print = api.print or print,
        GetModConfigData = get_config_for_mod,
        modimport = modimport,
    }
    if api.injector ~= nil then
        env.GameInjector = api.injector
    end
    if api.game_lua_injector ~= nil then
        env.GameLuaInjector = api.game_lua_injector
    end
    -- Engine hooks: the parent env first, then the deferred hooks the host handed over
    -- (the installer knows the engine's registration path for this state).
    local provided = api.hooks or {}
    for _, name in ipairs({ "AddGamePostInit", "AddSimPostInit", "AddPlayerPostInit",
                            "AddPrefabPostInit" }) do
        local hook = safe_get(parent_env, name)
        if type(hook) ~= "function" then
            hook = provided[name]
        end
        if type(hook) == "function" then
            env[name] = hook
        end
    end
    return setmetatable(env, {
        __index = parent_index,
        __newindex = parent_env or _G,
    })
end

-- run_lua_face(descriptor, parent_env, api) -> "ran" | "skipped" | nil, error
--
-- descriptor: id, plugin_id, stem, modname, root, entry_file, phase, external,
--             is_client, is_windows, has_luajit, is_mastersim, config, source,
--             has_predicates
-- parent_env: the env the host chose (framework env / owner mod env)
-- api:        injector, game_lua_injector, read(relpath), config_for_mod, print
function M.run_lua_face(descriptor, parent_env, api)
    if type(descriptor) ~= "table" then
        return nil, "descriptor expected"
    end
    if type(api) ~= "table" or type(api.read) ~= "function" then
        return nil, "api.read missing"
    end

    local ctx = {
        is_client = descriptor.is_client,
        is_windows = descriptor.is_windows,
        has_luajit = descriptor.has_luajit,
        is_mastersim = descriptor.is_mastersim,
        injector = api.injector,
        game_lua_injector = api.game_lua_injector,
        config = descriptor.config,
        mod_env = parent_env,
        phase = descriptor.phase,
    }

    -- 1. Predicates from the reviewed manifest bytes. A package without either one
    -- skips this step entirely: the C++ projection already decided its gate.
    if descriptor.has_predicates and type(descriptor.source) == "string"
        and descriptor.source ~= "" then
        local menv = make_manifest_env(descriptor)
        local chunk, err = compile(descriptor.source, "@modinfo.lua", menv)
        if chunk == nil then
            return nil, "manifest compile: " .. tostring(err)
        end
        local ok, run_err = pcall(chunk)
        if not ok then
            return nil, "manifest run: " .. tostring(run_err)
        end
        local can_load = rawget(menv, "can_load")
        local when = rawget(menv, "when")
        if type(can_load) == "function" then
            local ok_can, value = pcall(can_load, ctx)
            if not ok_can then
                return nil, "can_load: " .. tostring(value)
            end
            if value == false then
                return "skipped"
            end
        end
        if type(when) == "function" then
            local ok_when, value = pcall(when, ctx)
            if not ok_when then
                return nil, "when: " .. tostring(value)
            end
            if value == false then
                return "skipped"
            end
        end
    end

    -- 2. The entry file, in a package env built on the parent env.
    local source, reason = api.read(descriptor.entry_file or "modmain.lua")
    if type(source) ~= "string" then
        return nil, "read " .. tostring(descriptor.entry_file) .. ": " .. tostring(reason)
    end
    if source:sub(1, 1) == "\27" then
        return nil, "binary chunk refused"
    end
    local env = make_package_env(descriptor, parent_env, api, ctx)
    local chunk, err = compile(source, "@" .. tostring(descriptor.root) ..
        tostring(descriptor.entry_file), env)
    if chunk == nil then
        return nil, "compile: " .. tostring(err)
    end
    local ok, run_err = pcall(chunk, ctx)
    if not ok then
        return nil, "run: " .. tostring(run_err)
    end
    return "ran"
end

return M
