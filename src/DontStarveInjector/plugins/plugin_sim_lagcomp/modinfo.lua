-- plugins/plugin_sim_lagcomp/modinfo.lua
-- Safe under engine sandbox: data + function defs only (no TheNet at top-level).

-- Engine-required / compatibility (DST InitializeModInfo)
name = "Sim Lag Compensation"
description = "Master-sim lag compensation for DontStarveLuaJit2 (feature package)."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = true
all_clients_require_mod = false

-- Optional engine
priority = 60

-- Private Host fields (additive; Host invokes `when` later with real ctx)
plugin_id = "sim.lagcomp"
phases = { "EarlyNative", "AfterModMain" }
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
-- Server-side lag compensation: LuaJIT (FFI) + dedicated server. The Win-only entity
-- walk lives in GameSimHook.cpp behind _WIN32.
requires = { has_luajit = true, is_client = false }

configuration_options = {
    {
        name = "EnableLagCompensation",
        label = translate({ en = "Lag Compensation (Preview)", zh = "延迟补偿" }),
        hover = translate({
            en = "Extrapolate remote player positions before spatial queries. Server-side only, Win x64 only.",
            zh = "在空间查询前外推远程玩家位置。仅服务端生效，仅支持 Win x64。",
        }),
        options = toggle,
        default = false,
        disabled_value = false,
        disabled_by = {
            option = "LuaVmType",
            values = { "lua51", "game" },
            reason = translate({ en = "Not compatible with Lua 5.1 VM", zh = "与Lua 5.1虚拟机不兼容" }),
        },
        host_gate = true,
    },
}


native = {
    depends = { "core.vm" },
    requires_services = { "ds_core_vm_get_game_lua_context" },
}
