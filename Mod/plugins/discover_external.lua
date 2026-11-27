-- Discover the game's selected external luajit_plugin_pack mods.
-- One external mod == one plugin: the mod root is the package root, and the C side
-- owns root mapping, identity, module counting and admission. This file only asks
-- pack_root(modname) for the tuple; the Lua face is loaded later, when the owner
-- env is known (the InitializeModMain hook), so nothing here reads a file.

local M = {}

--- api fields:
---   this_modname, modnames (the game's actual selection), pack_root(modname)
--- pack_root returns root, plugin_id, stem, has_lua_face; on refusal nil, reason.
function M.run(api)
    api = api or {}
    local out = {}
    local this_mod = api.this_modname
    local names = api.modnames or {}
    if type(api.pack_root) ~= "function" then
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
                out[#out + 1] = {
                    modname = modname,
                    root = root,
                    plugin_id = plugin_id,
                    stem = stem,
                }
                print("[luajit][plugin-discover] candidate mod=" .. tostring(modname) ..
                    " plugin_id=" .. tostring(plugin_id) .. " stem=" .. tostring(stem))
            end
        end
    end
    return out
end

return M
