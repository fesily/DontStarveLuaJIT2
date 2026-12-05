name = "ds_harness_puc_dump"
description = "Harness probe: a mod's string.dump must return real PUC Lua 5.1 bytecode under LuaJIT."
author = "harness"
version = "1.0.0"

api_version = 10

dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false

client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
priority = 3e53

-- These retired markers must not grant the normal mod scripts any capabilities.
luajit_compatible = true
luajit_plugin_pack = true
