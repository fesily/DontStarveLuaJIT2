#pragma once

#include "PluginHost.hpp"

#include <set>

namespace ds::plugin {

struct ExternalPluginScan {
    std::vector<PluginPackageSpec> packages;
    std::vector<std::string> rejected;
};

// Only the current process's enabled DST mods participate in native startup.
ExternalPluginScan scan_external_native_plugins(
    bool is_client, const std::set<std::string> &builtin_ids);

} // namespace ds::plugin
