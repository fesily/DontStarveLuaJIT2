#include "PluginModuleAbi.hpp"

#include <cstring>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#endif

namespace ds::plugin {
namespace {

using AbiVersionFn = const char *(*)();

} // namespace

bool module_abi_matches(void *handle) {
    if (handle == nullptr) {
        return false;
    }
#if defined(_WIN32)
    auto *abi = reinterpret_cast<AbiVersionFn>(
        GetProcAddress(static_cast<HMODULE>(handle), "ds_plugin_module_abi_version"));
#else
    auto *abi = reinterpret_cast<AbiVersionFn>(dlsym(handle, "ds_plugin_module_abi_version"));
#endif
    if (abi == nullptr) {
        return false;
    }
    const char *version = abi();
    return version != nullptr && std::strcmp(version, DS_PLUGIN_ABI_VERSION) == 0;
}

} // namespace ds::plugin
