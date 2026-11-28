#pragma once

#include "PluginModinfo.hpp"
#include "config/ConfigSchema.hpp"
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <filesystem>
#include <string>
#include <vector>

namespace ds::plugin {

// One installed plugin package on disk. Identity and every declaration come from the
// package root's own modinfo.lua; the layout facts (Lua entry, current-platform
// module) select the executable faces through resolve_phase_plan().
struct PluginPackage {
    PluginModinfo info;
    std::filesystem::path root;      // package directory
    std::string stem;                // directory name (built-in) / C stem (external)
    std::filesystem::path module;    // current-platform module, empty when none
    std::filesystem::path lua_entry; // modmain.lua (built-in) / plugin_main.lua (external)
};

struct PluginPackageScan {
    std::vector<PluginPackage> packages; // stem order, phase plans resolved
    std::vector<std::string> rejected;   // "<stem>: reason"
    std::vector<std::string> no_face;    // installed, but nothing executable here
};

// Installed built-in packages: `plugin_*` directories carrying modinfo.lua under the
// single plugin root. One copy per stem (first root wins), exactly like the loader.
// The phase plan is resolved for this platform, so `packages` holds only packages
// that have something to run; a package whose native face this platform does not
// ship keeps its Lua faces (info.native_pruned) and is listed in `no_face` when it
// has none.
DS_INJECTOR_CXX_API PluginPackageScan scan_builtin_plugin_packages();

// Registers one package's scalar `configuration_options` rows into `into`.
// `preset` holds the keys the process owns itself (L0 identity, the VM trio,
// AngleBackend): those win over any package row. Two packages may share a key only
// with an identical definition; a differing definition rejects the whole package and
// leaves nothing behind.
// One external owner's option schema: only that package's scalar rows, with the saved
// source enabled. An external owner has no installer env/cmd and no luajit config
// file, so its gate can never be turned on by this installation's settings.
DS_INJECTOR_CXX_API ConfigSchemaRegistry owner_option_schema(const PluginModinfo &info);

DS_INJECTOR_CXX_API bool register_package_options(ConfigSchemaRegistry &into,
                                                  const ConfigSchemaRegistry &preset,
                                                  const PluginModinfo &info,
                                                  std::string *conflict);

} // namespace ds::plugin
