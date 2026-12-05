-- plugins/plugin_jit_tailcall/modinfo.lua
-- Lua-only package: encrypted-mod detection feeds jit.runtime's loader hook.

-- Engine-required / compatibility (DST InitializeModInfo)
name = "JIT Tailcall"
description = "Encrypted/frostxx mod detection for DontStarveLuaJit2."
author = "fesil"
version = "1.0.0"
api_version = 10

dont_starve_compatible = false
reign_of_giants_compatible = false
dst_compatible = true

client_only_mod = false
server_only_mod = false
all_clients_require_mod = false
-- AlwaysOn when has_luajit: encrypted-mod detection feeds jit.runtime's hook.
configuration_options = {}

