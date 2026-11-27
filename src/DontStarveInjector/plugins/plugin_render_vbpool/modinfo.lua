-- plugins/plugin_render_vbpool/modinfo.lua
-- Native-only package: engine vertex-buffer pool.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Render VBPool"
description = "Engine vertex-buffer pooling (Windows, GLES)."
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
plugin_id = "render.vbpool"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
priority = 36

native = {
    phases = "EarlyNative",
    -- The EnableVBPool row stays hand-written in Mod/modinfo.lua (it is a
    -- release-channel feature switch, not a package-local option), so the gate is
    -- an explicit condition instead of the "host_gate" row scan.
    -- render.angle sideloads ds_* ANGLE and rebinds the engine's GL IAT slots; GL
    -- entry points must be resolved after that rebind. Soft dep: when the angle
    -- plugin is absent the engine keeps its own ANGLE module and the IAT still
    -- resolves to the live renderer.
    soft_depends = { "render.angle" },
    -- After render.angle (30) / render.shadow (35), before network.rpc (40).
    priority = 36,
    support_reload = false,
    option_rule = { all_of = { "EnableVBPool" } },
}
