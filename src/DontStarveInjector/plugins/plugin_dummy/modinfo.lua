-- Built-in fixture: this package is one plugin (debug.dummy).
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

priority = 1000

-- Marker only: "this package is a plugin". It carries no identity; plugin_dummy
-- keeps it so plugins/init.lua does not load it into its own registry (legacy
-- fixture usage, see docs/plugin-system.md).
luajit_plugin_pack = true
plugin_id = "debug.dummy"

phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- No options: treated as always eligible when pack is enabled
