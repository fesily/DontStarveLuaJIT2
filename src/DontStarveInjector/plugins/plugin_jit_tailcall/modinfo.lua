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

plugin_id = "jit.tailcall"
phases = "AfterModMain"
depends = {}
soft_depends = {}
conflicts = {}
support_reload = false
priority = 10
-- AlwaysOn when has_luajit: encrypted-mod detection feeds jit.runtime's hook.
configuration_options = {}

when = function(ctx)
    if not ctx or not ctx.has_luajit then
        return false
    end
    return true
end
