#pragma once

#include "PluginTypes.hpp"
#include "config/ConfigSchema.hpp"
#include "config/InjectorHostConfig.hpp"

#include <cstddef>
#include <filesystem>
#include <string_view>

namespace ds::plugin {

struct PluginModinfo {
    bool ok = false;
    bool client_only_mod = false;
    std::string parse_error;
    std::vector<OptionSchemaEntry> configuration;

    // Filled by plugin.json, never by modinfo.lua.
    std::string plugin_id;
    std::optional<PluginManifest> native;
    std::vector<std::string> lua_services_provided;
    std::vector<std::string> lua_services_required;
};

inline constexpr std::size_t kPluginModinfoMaxBytes = 1024 * 1024;

DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo(const std::filesystem::path &modinfo_path);
DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo_bytes(std::string_view bytes,
                                                           std::string_view folder_name);
DS_INJECTOR_CXX_API bool plugin_id_is_safe(std::string_view plugin_id);

enum class EnabledEntryFilter { ProfileEntry, ClientIndexEntry };

DS_INJECTOR_CXX_API std::vector<std::string>
parse_enabled_mod_table(std::string_view bytes, std::string_view chunk_name,
                        EnabledEntryFilter filter, std::string *error = nullptr);

} // namespace ds::plugin
