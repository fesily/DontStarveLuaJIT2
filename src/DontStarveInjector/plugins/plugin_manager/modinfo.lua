-- plugins/plugin_manager/modinfo.lua
-- Native-only package: in-game plugin inventory / download / apply UI.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Plugin Manager"
description = "In-game LuaJIT plugin inventory, channel updates and apply pipeline."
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
plugin_id = "plugin.manager"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- Non-critical; inventory/UI only. No other plugin depends on us.
priority = 50

native = {
    phases = "EarlyNative",
    priority = 50,
    support_reload = false,
}
