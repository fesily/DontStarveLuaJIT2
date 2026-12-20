#pragma once

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace native_sdk::host {

struct ServiceGraphEntry {
    std::string id;
    const std::vector<std::string> *provides;
    const std::vector<std::string> *requires_services;
};

struct ServiceGraphOrder {
    std::vector<std::string> ready;
    std::map<std::string, std::string> conflicts;
    std::set<std::string> blocked;
    std::map<std::string, std::set<std::string>> prerequisites;
};

inline ServiceGraphOrder order_service_entries(const std::vector<ServiceGraphEntry> &entries,
                                                const std::set<std::string> &reserved = {},
                                                const std::map<std::string, std::set<std::string>> &startup = {}) {
    ServiceGraphOrder result;
    std::map<std::string, std::vector<std::string>> providers;
    for (const auto &entry : entries) {
        for (const auto &service : *entry.provides) {
            providers[service].push_back(entry.id);
        }
    }
    for (auto &[service, owners] : providers) {
        if (reserved.contains(service)) {
            for (const auto &id : owners) {
                result.conflicts.try_emplace(id, service + " already belongs to another provider");
            }
            continue;
        }
        if (owners.size() < 2) {
            continue;
        }
        std::ranges::sort(owners);
        std::string detail = service + " provided by";
        for (const auto &id : owners) {
            detail += " " + id;
        }
        for (const auto &id : owners) {
            result.conflicts.try_emplace(id, detail);
        }
    }
    std::map<std::string, std::set<std::string>> waiting;
    for (const auto &entry : entries) {
        if (result.conflicts.contains(entry.id)) {
            continue;
        }
        auto &dependencies = waiting[entry.id];
        if (auto it = startup.find(entry.id); it != startup.end()) {
            dependencies = it->second;
        }
        for (const auto &service : *entry.requires_services) {
            const auto provider = providers.find(service);
            if (!reserved.contains(service) && provider != providers.end() && provider->second.size() == 1 &&
                !result.conflicts.contains(provider->second.front())) {
                dependencies.insert(provider->second.front());
            }
        }
    }
    result.prerequisites = waiting;
    while (!waiting.empty()) {
        const auto next = std::ranges::find_if(waiting, [](const auto &entry) {
            return entry.second.empty();
        });
        if (next == waiting.end()) {
            break;
        }
        const auto id = next->first;
        result.ready.push_back(id);
        waiting.erase(next);
        for (auto &[consumer, dependencies] : waiting) {
            dependencies.erase(id);
        }
    }
    for (const auto &[id, dependencies] : waiting) {
        result.blocked.insert(id);
    }
    return result;
}

} // namespace native_sdk::host
