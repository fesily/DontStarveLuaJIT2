-- External pack fixture: one mod directory == one plugin.
-- luajit_plugin_pack is the opt-in marker; plugin_id is this plugin's only identity.
name = "Example External Pack"
description = "Fixture only — not for production."
author = "DontStarveLuaJit2"
version = "1.0.0"
api_version = 10
dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true
client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

luajit_plugin_pack = true
plugin_id = "example.external"

-- Host gate field (read from the root manifest, like built-in packages). External packs
-- keep the host-granted injector tables (ctx.injector / ctx.game_lua_injector) but never
-- see this runtime's mod env or controller.
when = function(ctx)
    return ctx ~= nil and ctx.injector ~= nil and ctx.game_lua_injector ~= nil
end
