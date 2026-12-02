// Companion fixture: declares the CURRENT ABI and an init that fails. The loader
// must then report `init_failed` (init ran) instead of `abi_mismatch` (gate).
#include "core/PluginSdk.h"

extern "C" DS_PLUGIN_EXPORT const char *ds_plugin_module_abi_version() {
    return "4";
}

extern "C" DS_PLUGIN_EXPORT bool ds_plugin_module_init(void *) {
    return false;
}
