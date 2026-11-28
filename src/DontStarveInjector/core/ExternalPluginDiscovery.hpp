#pragma once
#include "ExternalPackFs.hpp"
#include "PluginModinfo.hpp"
#include "PluginTypes.hpp"
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <filesystem>
#include <string>
#include <vector>

namespace ds::plugin {

// True if candidate is the same as root or a path strictly under root after
// weakly_canonical. Used as path jail for the built-in tree
// (DS_LUAJIT_readfile_abs). External packs use ExternalPackFs' O_NOFOLLOW /
// handle-based reader instead.
DS_INJECTOR_CXX_API bool path_under_root(const std::filesystem::path &root,
                                         const std::filesystem::path &candidate);

// One external pack this startup may run. The whole record is frozen here: the
// reviewed manifest bytes, the pinned root identity, the resolved phase plan, the
// current-platform module, the Lua entry and the owner's own option view. Nothing
// after this point re-reads a pack root, so enabling/disabling a pack at runtime
// needs a restart (the plan is process-fixed).
struct ExternalPluginCandidate {
    std::string modname;       // DST owner mod name (the real one, never an alias)
    std::string root;          // canonical pack root (UTF-8 generic)
    PackRootIdentity root_id{};
    PluginModinfo info;        // reviewed manifest, phase_plan resolved
    std::string modinfo_bytes; // exact bytes this startup reviewed
    std::string plugin_id;
    std::string stem;
    std::filesystem::path module;    // current-platform module; empty => Lua only
    std::filesystem::path lua_entry; // plugin_main.lua when the pack ships one
    ConfigView config;               // owner's startup options (defaults + saved)
};

struct ExternalDiscoverReport {
    size_t mods_seen = 0;
    size_t plugins_accepted = 0;
    std::vector<std::string> skipped; // "modname: reason"
    std::vector<ExternalPluginCandidate> candidates;
};

// Startup admission: one external mod == one plugin rooted at the mod directory.
// The profile decides enablement, the root manifest decides identity, the pinned
// root identity decides which files count, and the owner's saved
// configuration_options decide the gate — this installation's env/cmd and luajit
// config file never do. Accepted packs enter the process plan here and only here.
DS_INJECTOR_CXX_API ExternalDiscoverReport
discover_enabled_external_plugins(bool is_client, const std::filesystem::path &this_mod_root);

} // namespace ds::plugin
