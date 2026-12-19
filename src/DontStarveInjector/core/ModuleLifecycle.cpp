#include "ModuleLifecycle.hpp"
#include "PluginServiceGraph.hpp"

#include <stdexcept>

namespace ds::plugin {
    ModuleLifecycle::ModuleLifecycle(dst::sdk::LinkPlan plan, const std::map<std::string, PluginManifest> &manifests,
                                     const std::set<std::string> &available_services)
        : plan_(std::move(plan)) {
        if (plan_.modules.empty()) throw std::invalid_argument("missing root module");
        std::vector<ServiceGraphEntry> entries;
        auto services = available_services;
        for (const auto &module: plan_.modules) {
            const auto &id = module.consumer;
            if (id.empty() || id == "native" || !phases_.emplace(id, ModulePhase::Planned).second)
                throw std::invalid_argument("invalid module id: " + id);
            const auto it = manifests.find(id);
            if (it == manifests.end()) throw std::invalid_argument("missing manifest: " + id);
            const auto &manifest = it->second;
            entries.push_back({id, &manifest.provides_services, &manifest.requires_services});
            services.insert(manifest.provides_services.begin(), manifest.provides_services.end());
        }
        // A missing service is not a graph cycle. Reject it before the first host operation.
        for (const auto &entry: entries)
            for (const auto &service: *entry.requires_services)
                if (!services.contains(service))
                    throw std::invalid_argument(entry.id + ": required service unavailable: " + service);
        auto order = order_service_entries(entries, available_services);
        if (!order.conflicts.empty()) {
            const auto &[id, detail] = *order.conflicts.begin();
            throw std::invalid_argument(id + ": " + detail);
        }
        if (!order.blocked.empty())
            throw std::invalid_argument(*order.blocked.begin() + ": service dependency cycle or blocked by cycle");
        startup_ = std::move(order.ready);
    }

    bool ModuleLifecycle::activate(const ModuleOperations &ops) {
        if (attempted_) throw std::logic_error("module activation already attempted");
        if (!ops.load || !ops.link || !ops.register_module || !ops.start)
            throw std::invalid_argument("incomplete module operations");
        attempted_ = true;
        auto advance = [&](const std::string &id, ModulePhase next, const auto &operation, const auto &argument) {
            try {
                operation(argument);
                phases_.at(id) = next;
                return true;
            } catch (const std::exception &error) {
                failure_ = ModuleFailure{id, next, error.what()};
            } catch (...) {
                failure_ = ModuleFailure{id, next, "unknown host exception"};
            }
            return false;
        };
        for (const auto &module: plan_.modules)
            if (!advance(module.consumer, ModulePhase::Loaded, ops.load, module.consumer)) return false;
        for (const auto &module: plan_.modules)
            if (!advance(module.consumer, ModulePhase::Linked, ops.link, module)) return false;
        for (const auto &id: startup_) {
            if (!advance(id, ModulePhase::Registered, ops.register_module, id)) return false;
            if (!advance(id, ModulePhase::Running, ops.start, id)) return false;
        }
        return true;
    }
}// namespace ds::plugin
