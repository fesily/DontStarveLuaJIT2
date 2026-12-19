#pragma once

#include <string>
#include <vector>

namespace ds::plugin {
    // Host policy for lifecycle modules, not part of the binary descriptor.
    struct ModuleManifest {
        std::vector<std::string> requires_services;
        std::vector<std::string> provides_services;
        bool sdk_exports_require_start = true;
    };
}// namespace ds::plugin
