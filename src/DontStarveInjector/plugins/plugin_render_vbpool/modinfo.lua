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
phases = { "EarlyNative" }
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- Client-only: the VB pool hook is a client renderer path; the module ships win64 only.
requires = { is_client = true }
priority = 36

configuration_options = {
    {
        name = "EnableVBPool",
        label = translate({ en = "Vertex buffer pool", zh = "顶点缓冲池" }),
        hover = translate({
            en = "Reuse GPU vertex buffers to reduce allocation overhead. Preview feature.",
            zh = "复用GPU顶点缓冲区以减少分配开销。预览功能。",
        }),
        options = toggle,
        default = false,
        disabled_value = false,
        require_restart = true,
        disabled_by = disable_by_non_win,
        host_gate = true,
    },
}

native = {
    -- render.angle sideloads ds_* ANGLE and rebinds the engine's GL IAT slots; GL
    -- entry points must be resolved after that rebind. Soft dep: when the angle
    -- plugin is absent the engine keeps its own ANGLE module and the IAT still
    -- resolves to the live renderer.
    soft_depends = { "render.angle" },
    -- After render.angle (30) / render.shadow (35), before network.rpc (40).
}
