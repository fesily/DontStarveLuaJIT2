#pragma once

#include "PluginHost.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

struct DynamicLoadReport {
    std::vector<std::string> loaded_modules; // absolute paths
    std::vector<std::string> skipped;        // path + reason short
};

// Loads plugin_* shared libraries from search dirs and invokes module init.
// Successful module handles are retained for process lifetime (never FreeLibrary).
class DynamicPluginLoader {
public:
    DynamicPluginLoader() = default;
    // Successful handles intentionally not closed (plugins may hold live vtables).
    ~DynamicPluginLoader();

    DynamicPluginLoader(const DynamicPluginLoader &) = delete;
    DynamicPluginLoader &operator=(const DynamicPluginLoader &) = delete;

    // is_client selects enabled-mod enumeration sources for external packs.
    DynamicLoadReport load_all(PluginHost &host, bool is_client = true);
    // Test seam: scan a single directory (built-in roots only).
    DynamicLoadReport load_directory(PluginHost &host, const std::filesystem::path &dir);

    // Load one module path (package or flat).
    // Built-in callers pass no stem: the package directory name is the stem and
    // it is pre-reserved before the load (first root wins).
    // External callers pass the C-computed stem and the declared plugin_id:
    // identity is reserved only after the registration transaction published,
    // and the module must commit exactly that one plugin.
    // On failure returns false and sets skip_reason when non-null.
    bool load_module_path(PluginHost &host, const std::filesystem::path &path,
                          std::string *skip_reason = nullptr,
                          std::string_view stem_override = {},
                          std::string_view expected_plugin_id = {});

    static std::vector<std::filesystem::path> default_search_dirs();

private:
    // Plugin stems this loader already handled (loaded or refused). An external
    // enabled pack can carry a stem the built-in root already handled; initializing
    // a second copy re-registers its services and crashes the host, so the first
    // copy wins per stem.
    std::vector<std::string> handled_stems_;
    std::vector<void *> handles_; // HMODULE / void *
};

} // namespace ds::plugin
