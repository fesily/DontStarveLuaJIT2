-- Discover the game's selected external luajit_plugin_pack mods.
-- One external mod == one plugin: the mod root is the package root, and the C side
-- owns root mapping, identity, module counting and admission. This file only asks
-- pack_root(modname) for the tuple and loads the Lua face through pack_readfile.
-- It never touches the filesystem itself (no readdir, no path guessing).

local M = {}

local function try_load_package(api, modname, packaging)
    local package_load = api.package_load
    if not package_load or type(package_load.load_package_from_root) ~= "function" then
        return nil, "no_package_load"
    end
    local pack_api = {}
    for k, v in pairs(api) do
        pack_api[k] = v
    end
    pack_api.config_modname = modname
    pack_api.modname = modname
    -- External package: host-gated entry file inside the pack root, no modmain.lua
    -- (DST runs that one), exact declared identity, files read through C.
    pack_api.external = true
    pack_api.entry_file = "plugin_main.lua"
    -- Host grant (explicit): the injector tables a pack face may use. They never come from
    -- the owning mod's env, this runtime's view or the gate ctx.
    pack_api.injector = api.injector
    pack_api.game_lua_injector = api.game_lua_injector
    pack_api.expected_plugin_id = packaging.plugin_id
    pack_api.readfile = function(rel)
        return api.pack_readfile(modname, rel)
    end
    -- An external package belongs to that mod, not to this one: its parent env is
    -- the owning mod's authorised local env (never this plugin's). If the owner env
    -- is not available, only the shared engine GLOBAL view is offered.
    local owner_env
    if type(api.external_env_for) == "function" then
        owner_env = api.external_env_for(modname)
    end
    local engine_global = api.engine_global or _G
    pack_api.parent_env = owner_env
        or { GLOBAL = engine_global, require = engine_global.require }
    local ok, result = pcall(function()
        return package_load.load_package_from_root(packaging.root, packaging.stem, pack_api)
    end)
    if not ok then
        return nil, tostring(result)
    end
    return result, nil
end

--- api fields:
---   this_modname, modnames (the game's actual selection), pack_root(modname),
---   pack_readfile(modname, relpath), package_load, parent_env, engine_global,
---   injector, game_lua_injector (host grant; forwarded to every pack),
---   config_for_mod?, GetModConfigData?, external_env_for(modname)?
--- pack_root returns root, plugin_id, stem, has_lua_face; on refusal nil, reason.
function M.run(api)
    api = api or {}
    local out = {}
    local this_mod = api.this_modname
    local names = api.modnames or {}
    if type(api.pack_root) ~= "function" or type(api.pack_readfile) ~= "function" then
        print("[luajit][plugin-discover] skip reason=no_pack_io")
        return out
    end
    for i = 1, #names do
        local modname = names[i]
        if type(modname) == "string" and modname ~= "" and modname ~= this_mod then
            local root, plugin_id, stem, has_lua_face = api.pack_root(modname)
            if type(root) ~= "string" or root == "" then
                -- Second return of pack_root is the refusal reason.
                local reason = type(plugin_id) == "string" and plugin_id or "not_admitted"
                print("[luajit][plugin-discover] skip " .. tostring(modname) ..
                    " reason=" .. tostring(reason))
            elseif has_lua_face ~= true then
                -- Native-only (or no entry): nothing for the Lua host to run.
            elseif type(plugin_id) ~= "string" or plugin_id == ""
                or type(stem) ~= "string" or stem == "" then
                print("[luajit][plugin-discover] skip " .. tostring(modname) ..
                    " reason=bad_identity")
            else
                local plugin, err = try_load_package(api, modname, {
                    root = root,
                    plugin_id = plugin_id,
                    stem = stem,
                })
                if plugin then
                    out[#out + 1] = plugin
                    print("[luajit][plugin-discover] register mod=" .. tostring(modname) ..
                        " plugin_id=" .. tostring(plugin_id) .. " stem=" .. tostring(stem))
                else
                    print("[luajit][plugin-discover] skip " .. tostring(modname) ..
                        " plugin_id=" .. tostring(plugin_id) .. " reason=" .. tostring(err))
                end
            end
        end
    end
    return out
end

return M
