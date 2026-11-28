-- plugins/plugin_jit_runtime/modinfo.lua
-- Lua-only package: ForceJitOpt + EnabledJIT + frostxx/encrypted kleiloadlua hook.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "JIT Runtime"
description = "JIT on/off policy and the encrypted-mod loader hook."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false

plugin_id = "jit.runtime"
phases = { "AfterModMain" }
depends = {}
soft_depends = { "jit.tailcall", "debug.profiler" }
conflicts = {}
support_reload = false
requires = { has_luajit = true }
priority = 70
-- AlwaysOn when has_luajit: ForceJitOpt + EnabledJIT apply from the resolved config
-- (EnabledJIT is a hand-written Mod/modinfo.lua option, not a package row).
configuration_options = {}

