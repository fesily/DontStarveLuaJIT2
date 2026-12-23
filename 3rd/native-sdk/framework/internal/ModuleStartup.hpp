#pragma once

#include "ModuleManifest.hpp"

#include <map>
#include <set>

namespace native_sdk::host {
    using ModuleEdges = std::map<std::string, std::set<std::string>>;

    // Walk in link order. A library without startup can still call a stateful provider.
    inline ModuleEdges startup_dependencies(const std::vector<std::string> &order, const ModuleEdges &imports,
                                            const std::map<std::string, ModuleManifest> &manifests) {
        ModuleEdges dependencies;
        for (const auto &id: order) {
            auto &required = dependencies[id];
            const auto it = imports.find(id);
            if (it == imports.end()) continue;
            for (const auto &provider: it->second) {
                const auto manifest = manifests.find(provider);
                if (manifest != manifests.end() && manifest->second.sdk_exports_require_start) {
                    required.insert(provider);
                } else {
                    const auto &inherited = dependencies.at(provider);
                    required.insert(inherited.begin(), inherited.end());
                }
            }
        }
        return dependencies;
    }
}// namespace native_sdk::host
