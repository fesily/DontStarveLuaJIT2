-- plugins/plugin_render_angle/modinfo.lua
-- Native-only package: sideloads ds_* ANGLE and rebinds the engine's GL IAT slots.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Render ANGLE"
description = "Sideload a newer ANGLE build and rebind the engine's GL entry points."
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
plugin_id = "render.angle"
phases = { "EarlyNative" }
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- Client + Windows: the ANGLE stage ships win64 artifacts only (the scan prunes the
-- native phase everywhere else).
requires = { is_client = true }
priority = 30

native = {}
