#pragma once
#include "config/InjectorHostConfig.hpp"
#include "PluginHost.hpp"

#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// True if candidate is the same as root or a path strictly under root after
// weakly_canonical. Used as path jail for the built-in tree
// (DS_LUAJIT_readfile_abs). External packs use ExternalPackFs' O_NOFOLLOW /
// handle-based reader instead.
DS_INJECTOR_CXX_API bool path_under_root(const std::filesystem::path &root,
                                         const std::filesystem::path &candidate);

struct ExternalDiscoverReport {
    size_t mods_seen = 0;
    size_t plugins_accepted = 0; // native registrations that published
    size_t modules_loaded = 0;
    std::vector<std::string> skipped; // reason lines
    std::vector<std::string> loaded_modules;
};

// Optional test seam: if set, called instead of real LoadLibrary path.
// `stem` comes from C (never the module file name) and `manifest` is the native
// projection already parsed out of the reviewed root modinfo.lua.
using ExternalModuleLoadFn = std::function<bool(const std::filesystem::path &module_path,
                                                std::string_view stem, PluginManifest manifest,
                                                std::string *skip_reason)>;

// Startup (EarlyNative) admission: one external mod == one plugin rooted at the
// mod directory. Native candidates are the root's plugin_*<ext> files; the
// profile decides enablement, the root manifest decides identity. Lua faces are
// bound later per lua_State (see ExternalPluginAdmission.hpp).
DS_INJECTOR_CXX_API ExternalDiscoverReport
discover_and_load_external_plugins(PluginHost &host, bool is_client,
                                   const std::filesystem::path &this_mod_root,
                                   ExternalModuleLoadFn load_fn = {});

} // namespace ds::plugin
