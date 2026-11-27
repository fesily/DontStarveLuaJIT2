-- plugins/plugin_network_tick/modinfo.lua
-- Native-only package: network tick budget / scheduling helpers.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Network Tick"
description = "Network tick scheduling for DontStarveLuaJit2 (feature package)."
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
plugin_id = "network.tick"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
priority = 45

native = {
    phases = "EarlyNative",
    priority = 45,
    support_reload = false,
}
