// Module fixture for the dynamic-loader ABI gate.
//
// Self-contained on purpose: no Injector link and no host calls, so a bare ctest
// can dlopen it (a real plugin MODULE imports Injector and every transitive
// runtime, which only the game process can satisfy).
//
// Declares the OLD ABI "1" and an init that would FAIL if it ever ran: the loader
// reports `abi_mismatch` only when the ABI string is refused before init, so an
// `init_failed` result here would mean the gate leaked.
#include "core/PluginModuleAbi.hpp"

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return "1";
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *) {
    return false;
}
