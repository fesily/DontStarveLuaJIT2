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

    static std::vector<std::filesystem::path> default_search_dirs();

private:
    std::vector<void *> handles_; // HMODULE / void *
};

} // namespace ds::plugin
