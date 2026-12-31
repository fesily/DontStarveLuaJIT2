#pragma once

#include "PluginHost.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// Maps modules scheduled for EarlyNative and invokes SDK registration.
// Successful module handles are retained for process lifetime (never FreeLibrary).
//
class DynamicPluginLoader {
public:
    DynamicPluginLoader() = default;
    // Successful handles intentionally not closed (plugins may hold live vtables).
    ~DynamicPluginLoader();

    DynamicPluginLoader(const DynamicPluginLoader &) = delete;
    DynamicPluginLoader &operator=(const DynamicPluginLoader &) = delete;

    // Prepares packaged dependencies and private DLL search roots.
    void prepare_startup();

    bool load_module_path(PluginHost &host, const PluginPackageSpec &spec,
                          std::string *skip_reason = nullptr,
                          void **published_handle = nullptr);

    // Native SDK v6 modules are discovered, admitted and started by the
    // NativeModuleHost attached to PluginHost. The loader owns no handles for
    // them; the runtime keeps them resident for the process lifetime.
    bool load_sdk_modules(PluginHost &host, bool is_client,
                          const std::vector<std::filesystem::path> &files,
                          const std::set<std::string> &roots, std::string *detail = nullptr);

    static std::vector<std::filesystem::path> default_search_dirs();

private:
    std::vector<void *> handles_; // HMODULE / void *
};

} // namespace ds::plugin
