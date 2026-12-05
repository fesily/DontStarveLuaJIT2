#pragma once

#include "PluginModinfo.hpp"
#include "config/ConfigSchema.hpp"
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <filesystem>
#include <string>
#include <vector>

namespace ds::plugin {

// One deployed plugin package. plugin.json declares its entries and modinfo.lua
// supplies its configuration schema.
struct PluginPackage {
    PluginModinfo info;
    std::filesystem::path root;      // package directory
    std::string stem;                // directory name (built-in) / C stem (external)
    std::filesystem::path module;    // current-platform module, empty when none
    std::filesystem::path lua_entry; // modmain.lua (built-in) / plugin_main.lua (external)
};

struct PluginPackageScan {
    std::vector<PluginPackage> packages; // stem order
    std::vector<std::string> rejected;   // "<stem>: reason"
    std::vector<std::string> no_face;    // installed, but nothing executable here
};

// Scans the deployed `plugin_*` directories, keeping the first copy of each stem.
DS_INJECTOR_CXX_API PluginPackageScan scan_builtin_plugin_packages();

// Registers one package's scalar `configuration_options` rows into `into`.
// `preset` holds the keys the process owns itself (L0 identity, the VM trio,
// AngleBackend): those win over any package row. Two packages may share a key only
// with an identical definition; a differing definition rejects the whole package and
// leaves nothing behind.
DS_INJECTOR_CXX_API bool register_package_options(ConfigSchemaRegistry &into,
                                                  const ConfigSchemaRegistry &preset,
                                                  const PluginModinfo &info,
                                                  std::string *conflict);

} // namespace ds::plugin
