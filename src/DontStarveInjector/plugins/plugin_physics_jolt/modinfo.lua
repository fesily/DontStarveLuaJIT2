-- plugins/plugin_physics_jolt/modinfo.lua
-- Safe under engine sandbox: data + function defs only (no TheNet at top-level).

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Physics Jolt (Preview)"
description = "Optional Jolt physics backend for DST's Bullet 2.82 world (Windows x64 and Linux x86_64)."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

-- Optional engine
priority = 65

configuration_options = {
    {
        name = "EnablePhysicsJolt",
        label = translate({ en = "Physics backend: Jolt (Preview)", zh = "物理后端：Jolt（预览）" }),
        hover = translate({
            en = "Replace Bullet 2.82 stepping with Jolt 5.7 for supported worlds "
                 .. "(Windows x64 and Linux x86_64; falls back to Bullet when unsupported).",
            zh = "对支持的世界用 Jolt 5.7 替换 Bullet 2.82 步进（Windows x64 与 Linux x86_64；不支持时回退 Bullet）。",
        }),
        options = toggle,
        default = false,
        disabled_value = false,
        host_gate = true,
        require_restart = true,
    },
}
