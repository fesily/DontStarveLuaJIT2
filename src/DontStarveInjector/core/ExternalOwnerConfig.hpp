#pragma once
#include "PluginModinfo.hpp"
#include "PluginTypes.hpp"
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <string>

namespace ds::plugin {

// Reads one external owner's own saved `configuration_options`:
//   client: <mod_config_data>/modconfiguration_<modname> (Klei persistent string)
//   server: the shard's modoverrides.lua entry for the real modname
// `out` receives only keys the pack's own rows declare, already coerced to their
// types. A missing or unreadable source returns false and leaves `out` empty; the
// caller keeps the package defaults in that case.
//
// The installer's own env/cmd and luajit config file are never consulted here: an
// external owner's options belong to that owner, not to this installation.
DS_INJECTOR_CXX_API bool read_external_owner_config(bool is_client, const std::string &modname,
                                                    const PluginModinfo &info, ConfigView *out);

// Test seam: use this directory instead of the account's mod_config_data folder
// (the OS profile path is not sandboxable on every platform). Empty clears.
DS_INJECTOR_CXX_API void set_external_owner_config_dir_for_test(
    const std::filesystem::path &dir);

} // namespace ds::plugin
