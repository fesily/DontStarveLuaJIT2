#pragma once
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API
#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// One external mod == one plugin. `plugin_id` on the mod's root modinfo is that
// plugin's only identity; `luajit_plugin_pack` is a boolean opt-in marker and
// carries nothing else. Parsed in a restricted PUC Lua 5.1 sandbox that never
// touches the game VM and never loads libraries.
struct ExternalPluginModinfo {
    bool ok = false;
    bool luajit_plugin_pack = false;
    bool client_only_mod = false;
    std::string plugin_id;
    std::string parse_error;
};

// Hard caps for a manifest/profile file handed to the sandbox.
inline constexpr std::size_t kExternalModinfoMaxBytes = 1024 * 1024;

// Reads and sandbox-executes `<mod_root>/modinfo.lua`.
DS_INJECTOR_CXX_API ExternalPluginModinfo
parse_external_plugin_modinfo(const std::filesystem::path &modinfo_path);

// Same parse for already-read bytes (startup cache / DS_LUAJIT_pack_readfile).
DS_INJECTOR_CXX_API ExternalPluginModinfo
parse_external_plugin_modinfo_bytes(std::string_view bytes, std::string_view folder_name);

// Trust gate: parsed, marker is boolean true, plugin_id is safe.
DS_INJECTOR_CXX_API bool external_plugin_trust_ok(const ExternalPluginModinfo &info);

// Non-empty, <= 96 bytes, valid UTF-8, no '/' '\\' ':' "..", no whitespace or
// control bytes. Legal non-ASCII UTF-8 ids are allowed.
DS_INJECTOR_CXX_API bool plugin_id_is_safe(std::string_view plugin_id);

// C's single stem computation: every UTF-8 byte outside [A-Za-z0-9_] -> '_'.
DS_INJECTOR_CXX_API std::string external_pack_stem(std::string_view plugin_id);

// Which enabled entries a profile table contributes.
enum class EnabledEntryFilter {
    // `enabled == true` only (server modoverrides.lua).
    ProfileEntry,
    // `enabled == true` and none of temp_disabled / disabled_bad /
    // disabled_incompatible_with_mode (client modindex file).
    ClientIndexEntry,
};

// Restricted parse of a DST profile table: the chunk must return a table whose
// string keys map to entry tables. Returns enabled mod names in file order.
DS_INJECTOR_CXX_API std::vector<std::string>
parse_enabled_mod_table(std::string_view bytes, std::string_view chunk_name,
                        EnabledEntryFilter filter, std::string *error = nullptr);

} // namespace ds::plugin
