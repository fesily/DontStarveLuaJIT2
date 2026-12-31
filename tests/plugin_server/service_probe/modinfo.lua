name = "plugin_service_probe"
description = "Test-only plugin service probe (network ping + fork save poll)"
author = "DontStarveLuaJIT2"
version = "1.0.0"
api_version = 10
dst_compatible = true
client_only_mod = false
server_only_mod = true
all_clients_require_mod = false
priority = 2e52

configuration_options = {
    {
        name = "TriggerForkSave",
        label = "Trigger fork save",
        hover = "Test-only: trigger one asynchronous fork save after world ready",
        options = {
            { description = "Off", data = false },
            { description = "On", data = true },
        },
        default = false,
    },
}
