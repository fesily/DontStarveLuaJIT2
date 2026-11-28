#pragma once

#include "PluginHost.hpp"

// Host expects exactly this major string from the required
// ds_plugin_module_abi_version() export. ABIs are not compatible across a change of
// the module registration contract, so a module that does not declare the current
// string is refused before its init runs.
inline constexpr const char *DS_PLUGIN_ABI_VERSION = "3";

// Module-side export (plugin_*.dll)
#if defined(_WIN32)
#  define DS_PLUGIN_MODULE_EXPORT extern "C" __declspec(dllexport)
#else
#  define DS_PLUGIN_MODULE_EXPORT extern "C" __attribute__((visibility("default")))
#endif

// Required:
//   DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version();
//   DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host);

namespace ds::plugin {

// True when `handle` (HMODULE / dlopen handle) exports
// ds_plugin_module_abi_version() and it returns DS_PLUGIN_ABI_VERSION. A missing
// export is a mismatch: the module predates the registration contract.
bool module_abi_matches(void *handle);

} // namespace ds::plugin
