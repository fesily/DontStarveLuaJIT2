-- Mod/plugins/package_load.lua
-- Thin package loader: DST-like modinfo sandbox + modmain modimport rebind.
-- Not a second PluginHost.

local M = {}
M.last_modinfo_env = nil

local ENGINE_HARD = { "name", "description", "author", "version", "api_version" }
local ENGINE_COMPAT = { "dst_compatible", "dont_starve_compatible", "reign_of_giants_compatible" }
local ENGINE_ROLE = { "client_only_mod", "server_only_mod", "all_clients_require_mod" }

local function is_nil(v) return v == nil end

function M.validate_modinfo(env)
    for _, k in ipairs(ENGINE_HARD) do
        if is_nil(env[k]) then
            return false, "missing engine field: " .. k
        end
    end
    for _, k in ipairs(ENGINE_COMPAT) do
        if is_nil(env[k]) then
            return false, "missing explicit compat field: " .. k
        end
    end
    for _, k in ipairs(ENGINE_ROLE) do
        if is_nil(env[k]) then
            return false, "missing role field: " .. k
        end
    end
    if env.client_only_mod and env.all_clients_require_mod then
        return false, "client_only_mod and all_clients_require_mod are mutually exclusive"
    end
    if is_nil(env.plugin_id) or env.plugin_id == "" then
        return false, "missing plugin_id"
    end
    return true
end

local function default_choose_translation(tbl)
    if type(tbl) ~= "table" then return tbl end
    return tbl[1]
end

local function make_modinfo_env(stem, package_root, extras)
    extras = extras or {}
    local locale = extras.locale or ""
    local function translate(t)
        if type(t) ~= "table" then
            return t
        end
        t.zhr = t.zh
        t.zht = t.zht or t.zh
        return t[locale] or t.en
    end
    local toggle = {
        { description = translate({ en = "On", zh = "启用" }), data = true },
        { description = translate({ en = "Off", zh = "禁用" }), data = false },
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
    local disable_by_gen_gc = {
        option = "EnabledGenGC",
        value = true,
        reason = translate({ en = "Not compatible with generational GC", zh = "与分代GC不兼容" }),
    }
    local disable_by_lua51 = {
        option = "LuaVmType",
        values = { "lua51", "game" },
        reason = translate({ en = "Not compatible with Lua 5.1 VM", zh = "与Lua 5.1虚拟机不兼容" }),
    }
    local platform_info = extras.platform_info
    local disable_by_non_win = platform_info and not (platform_info.os == "Windows") or false
    local disable_by_non_x64 = platform_info and not (platform_info.os == "Windows" or platform_info.os == "Linux") or false
    local env = {
        folder_name = stem,
        locale = locale,
        ChooseTranslationTable = extras.ChooseTranslationTable or default_choose_translation,
        ds_luajit_package_host = true,
        ds_luajit_package_root = package_root,
        ds_luajit_package_stem = stem,
        translate = translate,
        toggle = toggle,
        AddSection = AddSection,
        disable_by_gen_gc = disable_by_gen_gc,
        disable_by_lua51 = disable_by_lua51,
        disable_by_non_win = disable_by_non_win,
        disable_by_non_x64 = disable_by_non_x64,
        platform_info = platform_info,
    }
    -- Free globals (TheNet, TheWorld, _G, …) fall through to parent/_G for when().
    -- Host markers stay raw fields on env; assignments write into env (no __newindex).
    local parent = extras.parent_env or _G
    return setmetatable(env, { __index = parent })
end

local function load_chunk(path, env, loader)
    -- loader: function(path) -> chunk|err string  (kleiloadlua or loadfile)
    local chunk = loader(path)
    if type(chunk) == "string" then
        error(path .. ": " .. chunk, 2)
    end
    if type(chunk) ~= "function" then
        error(path .. ": expected function chunk, got " .. type(chunk), 2)
    end
    setfenv(chunk, env)
    return chunk()
end

local function normalize_modimport_name(name)
    local rel = name
    if type(rel) ~= "string" then
        error("modimport name must be string", 2)
    end
    if rel:sub(-4) == ".lua" then
        rel = rel:sub(1, -5)
    end
    return rel
end

-- External packs are read through the C admission table (pack_readfile); the
-- returned text is compiled by this VM. No path is ever joined here, and the
-- loader never falls back to this mod's MODROOT.
local function external_reader(api)
    local read = api.readfile
    return function(rel)
        if type(read) ~= "function" then
            return "external package readfile is missing"
        end
        local source, err = read(rel)
        if type(source) ~= "string" then
            return "cannot read " .. tostring(rel) .. ": " .. tostring(err)
        end
        local chunk, compile_err = (loadstring or load)(source, "@" .. tostring(rel))
        if not chunk then
            return tostring(compile_err)
        end
        return chunk
    end
end

local function build_plugin_table(env, package_root, stem, api)
    api = api or {}
    local external = api.external == true
    local entry_file = api.entry_file or "modmain.lua"
    local cfg_name = api.config_modname
    local cfg_for = api.config_for_mod
    local config_lookup
    if type(cfg_for) == "function" then
        config_lookup = function(key)
            return cfg_for(cfg_name, key)
        end
    end
    local plugin = {
        id = rawget(env, "plugin_id"),
        version = rawget(env, "version"),
        depends = rawget(env, "depends") or {},
        soft_depends = rawget(env, "soft_depends") or {},
        conflicts = rawget(env, "conflicts") or {},
        phases = rawget(env, "phases") or "AfterModMain",
        options = M.derive_option_rule(rawget(env, "configuration_options")),
        configuration_options = rawget(env, "configuration_options"),
        config_modname = cfg_name,
        config_lookup = config_lookup,
        support_reload = rawget(env, "support_reload") and true or false,
        -- Pack-face marker (modinfo `luajit_plugin_pack = true`): such a package
        -- is meant for another mod's external discovery, not this mod's own
        -- registry (see plugins/init.lua).
        luajit_plugin_pack = rawget(env, "luajit_plugin_pack") and true or false,
        priority = rawget(env, "priority") or 100,
        when = rawget(env, "when"),  -- rawget: parent may be strict.lua (no bare when)
        can_load = rawget(env, "can_load"),
        -- External package marker: host.lua strips this plugin's context for it.
        external = external,
        entry_file = entry_file,
        load = function(ctx)
            local modmain_path = package_root .. entry_file
            -- External (other mod's) packages keep the host-granted injector tables but never
            -- this plugin's mod env or controller; generic config lookups stay available.
            if external and type(ctx) == "table" then
                local stripped = {}
                for key, value in pairs(ctx) do
                    if key ~= "mod_env" and key ~= "controller" then
                        stripped[key] = value
                    end
                end
                ctx = stripped
            end
            local parent_modimport = api.modimport
            local parent_env = api.parent_env or _G
            local reader = external and external_reader(api) or nil
            -- An external package's modimport must stay inside its own pack root: this mod's
            -- modimport resolves relative to its own MODROOT, which would load the wrong file.
            local package_modimport = api.package_modimport
            if external and type(package_modimport) ~= "function" then
                package_modimport = function(root, rel, package_env)
                    local chunk = reader(rel .. ".lua")
                    if type(chunk) ~= "function" then
                        error("package modimport failed: " .. rel .. ".lua " .. tostring(chunk), 2)
                    end
                    setfenv(chunk, package_env or parent_env)
                    return chunk()
                end
            end
            local mod_env
            local bound_modimport
            bound_modimport = function(name)
                -- Prefer package-root relative paths (DST-style scripts/...).
                local rel = normalize_modimport_name(name)
                if package_modimport then
                    return package_modimport(package_root, rel, mod_env)
                end
                if parent_modimport then
                    -- Fallback: call parent with package-relative path string for tests.
                    return parent_modimport(rel)
                end
                error("modimport not available in package load")
            end
            -- Host gate_ctx supplies injector/config for this mod's own packages. An external
            -- package gets only the explicit host grant carried on the discovery api
            -- (api.injector / api.game_lua_injector): never ctx, never its parent env.
            local injector, game_lua_injector
            if external then
                injector = api.injector
                game_lua_injector = api.game_lua_injector
            else
                injector = (ctx and ctx.injector) or rawget(_G, "GameInjector")
                game_lua_injector = (ctx and ctx.game_lua_injector)
                    or rawget(_G, "GameLuaInjector")
            end
            local get_config = config_lookup or api.GetModConfigData
            if type(get_config) ~= "function" and ctx and type(ctx.config) == "function" then
                get_config = ctx.config
            elseif type(get_config) ~= "function" and ctx and type(ctx.config) == "table" then
                local cfg = ctx.config
                get_config = function(key)
                    return cfg[key]
                end
            end
            local env_fields = {
                modimport = bound_modimport,
                MODROOT = package_root, -- package-local for this chunk only
                print = api.print or print,
                GetModConfigData = get_config,
                AddGamePostInit = api.AddGamePostInit or function(fn) fn() end,
            }
            if injector ~= nil then
                env_fields.GameInjector = injector
            end
            if game_lua_injector ~= nil then
                env_fields.GameLuaInjector = game_lua_injector
            end
            if not external then
                -- The host's thin chunk env owns the mod hooks; packages get them through the
                -- discovery api (the face no longer carries them, so GLOBAL stays clean).
                env_fields.AddSimPostInit = api.AddSimPostInit
                env_fields.AddPlayerPostInit = api.AddPlayerPostInit
                env_fields.AddPrefabPostInit = api.AddPrefabPostInit
            end
            -- The owning mod may carry its own bound injector tables; the parent env still
            -- may not answer these names (an external package only sees the host grant).
            local function parent_lookup(_, key)
                if external and (key == "GameInjector" or key == "GameLuaInjector") then
                    return nil
                end
                return parent_env[key]
            end
            mod_env = setmetatable(env_fields, {
                __index = external and parent_lookup or parent_env,
                __newindex = parent_env,
            })
            if external then
                load_chunk(entry_file, mod_env, reader)
            else
                local loader = api.kleiloadlua or function(p)
                    local f, err = loadfile(p)
                    if not f then return err end
                    return f
                end
                load_chunk(modmain_path, mod_env, loader)
            end
        end,
        unload = function(ctx) end,
    }
    return plugin
end

-- External manifest: marker + exact plugin id only (the identity the C admission
-- already matched). The old DS/RoG/role compatibility fields are not required
-- from a third-party root modinfo; DST itself owns those checks.
function M.validate_external_modinfo(env, expected_plugin_id)
    if rawget(env, "luajit_plugin_pack") ~= true then
        return false, "luajit_plugin_pack must be boolean true"
    end
    local id = rawget(env, "plugin_id")
    if type(id) ~= "string" or id == "" then
        return false, "missing plugin_id"
    end
    if type(expected_plugin_id) == "string" and expected_plugin_id ~= ""
        and id ~= expected_plugin_id then
        return false, "plugin_id mismatch (expected " .. expected_plugin_id .. ", got " .. id .. ")"
    end
    return true
end

-- Production path uses MODROOT + kleiloadlua from caller env.
function M.load_package(stem, api)
    api = api or {}
    local root = api.MODROOT or error("MODROOT required")
    local package_root = root .. "plugins/" .. stem .. "/"
    return M.load_package_from_root(package_root, stem, api)
end

function M.load_package_from_root(package_root, stem, api)
    api = api or {}
    if package_root:sub(-1) ~= "/" and package_root:sub(-1) ~= "\\" then
        package_root = package_root .. "/"
    end
    package_root = package_root:gsub("\\", "/")
    local env = make_modinfo_env(stem, package_root, api)
    M.last_modinfo_env = env
    local external = api.external == true
    if external then
        load_chunk("modinfo.lua", env, external_reader(api))
    else
        local loader = api.kleiloadlua or function(p)
            local f, err = loadfile(p)
            if not f then return err end
            return f
        end
        load_chunk(package_root .. "modinfo.lua", env, loader)
    end
    local ok, err
    if external then
        ok, err = M.validate_external_modinfo(env, api.expected_plugin_id)
    else
        ok, err = M.validate_modinfo(env)
    end
    if not ok then
        error("package " .. stem .. " modinfo: " .. err, 2)
    end
    if rawget(env, "options") ~= nil then
        error("package " .. stem .. " modinfo: obsolete field options; use configuration_options + host_gate", 2)
    end
    if type(api.config_modname) ~= "string" or api.config_modname == "" then
        error("package " .. stem .. " load: missing api.config_modname", 2)
    end
    return build_plugin_table(env, package_root, stem, api)
end

function M.load_flat(name, api)
    api = api or {}
    local root = api.MODROOT or error("MODROOT required")
    local path = root .. "plugins/" .. name .. ".lua"
    local loader = api.kleiloadlua or function(p)
        local f, err = loadfile(p)
        if not f then return err end
        return f
    end
    local parent_env = api.parent_env or _G
    local env = setmetatable({}, { __index = parent_env, __newindex = parent_env })
    local result = load_chunk(path, env, loader)
    if type(result) ~= "table" then
        error("flat plugin " .. name .. " must return table", 2)
    end
    return result
end

function M.derive_option_rule(configuration_options)
    if type(configuration_options) ~= "table" then
        return { always = true }
    end
    local all_of, any_of = {}, {}
    for i = 1, #configuration_options do
        local row = configuration_options[i]
        if type(row) == "table" and row.section_start ~= true then
            local name = row.name
            if type(name) == "string" and name ~= "" then
                local g = row.host_gate
                if g == true or g == "all_of" then
                    all_of[#all_of + 1] = name
                elseif g == "any_of" then
                    any_of[#any_of + 1] = name
                elseif g ~= nil and g ~= false then
                    error("unknown host_gate: " .. tostring(g), 2)
                end
            end
        end
    end
    if #all_of == 0 and #any_of == 0 then
        return { always = true }
    end
    local rule = {}
    if #all_of > 0 then
        rule.all_of = all_of
    end
    if #any_of > 0 then
        rule.any_of = any_of
    end
    return rule
end

return M
