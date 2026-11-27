#pragma once
#include "PluginTypes.hpp"
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// One package (built-in or external) == one `modinfo.lua` at the package root.
// Shared plugin fields are top-level (`plugin_id`, `version`, `priority`,
// `support_reload`, `configuration_options`, host_gate rows, Lua host phases /
// depends / ...). The native face, when the package ships a module beside the
// manifest, is declared by `native = { ... }`. External packs additionally set
// `luajit_plugin_pack = true` and their DST display/compat/role fields.
//
// Parsed by executing the manifest in a restricted PUC Lua 5.1 sandbox that never
// touches the game VM and never loads libraries.
struct PluginModinfo {
    bool ok = false;
    std::string parse_error;
    bool luajit_plugin_pack = false;
    bool client_only_mod = false;
    std::string plugin_id;
    std::string version;
    // Top-level dependency lists: the Lua plugin id space (a Lua-only package may be
    // named there). The native face's id space lives in `native.depends`.
    std::vector<std::string> depends;
    std::vector<std::string> soft_depends;
    // Present when the manifest declares `native = { ... }`.
    std::optional<PluginManifest> native;
    // `plugin_build_config` stamp (written by the install/staging step only).
    std::optional<std::string> build_config;
};

// Hard cap for a manifest file handed to the sandbox.
inline constexpr std::size_t kPluginModinfoMaxBytes = 1024 * 1024;

// Reads and sandbox-executes `<root>/modinfo.lua`.
DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo(const std::filesystem::path &modinfo_path);

// Same parse for already-read bytes (built-in readfile / DS_LUAJIT_pack_readfile).
DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo_bytes(std::string_view bytes,
                                                            std::string_view folder_name);

// Trust gate for an external pack: parsed, marker is boolean true, plugin_id is safe.
DS_INJECTOR_CXX_API bool plugin_pack_trust_ok(const PluginModinfo &info);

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
