-- plugins/plugin_network_sim/modinfo.lua
-- Safe under engine sandbox: data + function defs only (no TheNet at top-level).

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Network Sim"
description = "Client-side network simulator for DontStarveLuaJit2 (feature package)."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = true
server_only_mod = false
all_clients_require_mod = false

-- Optional engine
priority = 60

-- Private Host fields (additive; Host invokes `when` later with real ctx)
plugin_id = "network.sim"
phases = { "EarlyNative", "AfterModMain" }
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- Client-side simulated latency: LuaJIT (FFI stats read) + client role. The Win-only
-- hooks live in GameNetworkSim.cpp behind _WIN32, so other platforms load and no-op.
requires = { has_luajit = true, is_client = true }

configuration_options = {
    {
        name = "EnableNetSim",
        label = translate({ en = "Enable Network Simulator", zh = "启用网络模拟器" }),
        hover = translate({
            en = "Simulate packet delay/jitter/loss (client-side, Win x64 only)",
            zh = "模拟网络延迟/抖动/丢包（仅客户端，仅Win x64）",
        }),
        options = toggle,
        default = false,
        disabled_value = false,
        disabled_by = disable_by_non_win,
        host_gate = true,
    },
}


native = {}
