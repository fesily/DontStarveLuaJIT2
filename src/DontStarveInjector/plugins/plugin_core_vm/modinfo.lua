-- plugins/plugin_core_vm/modinfo.lua
-- Native-only package: core.vm installs the Lua VM face and runs the signature path.
-- Identity, phase, ordering and gate live here; the module carries behavior only.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Core VM"
description = "LuaJIT VM install, signature resolution and Lua module replacement."
author = "fesil"
version = "0.2.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

-- Shared plugin fields (no Lua face in this package).
plugin_id = "core.vm"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
priority = 10

native = {
    phases = "EarlyNative",
    -- High priority (low number): native VM face before feature plugins.
    priority = 10,
    support_reload = false,
}
