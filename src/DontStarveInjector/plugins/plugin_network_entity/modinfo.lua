-- plugins/plugin_network_entity/modinfo.lua
-- Lua-only package: SpawnPrefab extension for the network.rpc entity serialize hooks.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Network Entity"
description = "Network entity extension registration (Lua face of network.rpc)."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

plugin_id = "network.entity"
phases = { "AfterModMain" }
depends = { "network.rpc" }
soft_depends = {}
conflicts = {}
support_reload = false
priority = 40

configuration_options = {
    {
        name = "NetworkOptEntity",
        label = translate({ en = "Network Entity Optimizations", zh = "网络实体优化" }),
        hover = translate({
            en = "Optimize network entity transmission, out-of-order sending of entities, may have unexpected situations",
            zh = "优化网络实体传输, 并行发送实体, 可能导致意外的情况",
        }),
        options = toggle,
        default = true,
        disabled_value = false,
        disabled_by = disable_by_non_win,
        host_gate = true,
    },
}
