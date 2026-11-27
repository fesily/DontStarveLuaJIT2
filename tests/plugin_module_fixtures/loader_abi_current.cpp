// Companion fixture: declares the CURRENT ABI and an init that fails. The loader
// must then report `init_failed` (init ran) instead of `abi_mismatch` (gate).
#include "core/PluginModuleAbi.hpp"

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION;
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *) {
    return false;
}
