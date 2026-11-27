-- plugins/plugin_dummy/modinfo.lua
-- Native-only smoke fixture: one package == one plugin (debug.dummy).
-- No Lua face, so it is never part of the Lua host registry.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "LuaJIT Plugin Dummy"
description = "Built-in fixture: one package == one plugin (debug.dummy)."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

-- Shared plugin fields (no Lua face in this package).
plugin_id = "debug.dummy"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
priority = 1000

native = {
    phases = "EarlyNative",
    priority = 1000,
    support_reload = false,
}
