#include "ModuleDiscovery.hpp"
#include "ModuleDescriptor.hpp"
#include "ModuleStartup.hpp"
#include "PluginServiceGraph.hpp"

namespace native_sdk::host {
    using namespace native_sdk;

    ModuleScan discover_modules(const std::vector<std::filesystem::path> &paths, const ModuleInspector &inspect,
                                const ContractSymbols *catalog) {
        if (!inspect) throw std::invalid_argument("missing module inspector");
        if (!catalog) throw std::invalid_argument("missing contract catalog");
        ModuleScan scan;
        for (const auto &path: paths) {
            try {
                scan.modules.push_back(decode_module(path, inspect(path, catalog), *catalog));
            } catch (const std::runtime_error &error) {
                scan.rejected.emplace(path, error.what());
            }
        }
        return scan;
    }

    ModuleAdmission plan_available_modules(const BindingTable &table, const ModuleInputs &inputs,
                                           const std::string &platform, Image image, const Callbacks &callbacks,
                                           const std::optional<DatabaseInput> &database) {
        ModuleAdmission result{std::nullopt, {}, inputs.excluded, {}};
        auto roots = inputs.roots;
        auto empty = [&] { return roots.plugins.empty() && roots.active_providers.empty(); };
        if (empty()) return result;

        std::map<std::string, std::vector<std::string>> owners;
        std::map<std::string, std::string> unavailable;
        for (const auto &[id, manifest]: inputs.manifests)
            for (const auto &name: manifest.provides_services) owners[name].push_back(id);
        for (const auto &[id, manifest]: inputs.manifests) {
            for (const auto &name: manifest.requires_services) {
                if (inputs.available_services.contains(name)) continue;
                const auto &candidates = owners[name];
                if (candidates.size() == 1) roots.activates[id].insert(candidates.front());
                else
                    unavailable[id] = (candidates.empty() ? "missing service: " : "ambiguous service: ") + name;
            }
        }

        auto plan = [&] { return plan_modules(table, roots, platform, image, inputs.providers, callbacks, database); };
        auto batch = plan();
        // Unknown root imports stop the strict planner before any resolution or provider checks.
        if (!batch.unknown_imports.empty()) {
            for (const auto &[id, names]: batch.unknown_dependencies) {
                result.excluded[id] = {AdmissionFailure::Unsatisfied, "unknown import: " + *names.begin()};
                if (auto node = roots.plugins.extract(id); !node.empty()) roots.on_demand_plugins.insert(std::move(node));
                roots.active_providers.erase(id);
            }
            if (empty()) return result;
            batch = plan();
        }
        std::vector<ServiceGraphEntry> entries;
        std::map<std::string, std::set<std::string>> dependents;
        for (const auto &[id, manifest]: inputs.manifests) {
            if (!batch.module_imports.contains(id)) continue;
            entries.push_back({id, &manifest.provides_services, &manifest.requires_services});
            if (unavailable.contains(id)) result.excluded[id] = {AdmissionFailure::Unsatisfied, unavailable.at(id)};
            for (const auto &owner: roots.activates[id]) dependents[owner].insert(id);
        }
        // A module becomes usable only when every selected provider is usable. Never retry
        // selection with a different provider after a failure in its dependencies.
        ModuleEdges waiting, consumers, imports;
        std::vector<std::string> order;
        for (const auto &[id, keys]: batch.module_imports) {
            auto &dependencies = waiting[id];
            if (auto it = batch.unknown_dependencies.find(id); it != batch.unknown_dependencies.end())
                result.excluded[id] = {AdmissionFailure::Unsatisfied, "unknown import: " + *it->second.begin()};
            for (const auto &key: keys) {
                const auto &row = batch.required.at(key);
                if (!row.selected) {
                    result.excluded[id] = {AdmissionFailure::Unsatisfied, "unresolved symbol: " + key};
                } else if (row.selected->kind == ProviderKind::Compiled) {
                    dependencies.insert(row.selected->provider_id);
                    imports[id].insert(row.selected->provider_id);
                    consumers[row.selected->provider_id].insert(id);
                    dependents[row.selected->provider_id].insert(id);
                }
            }
            if (dependencies.empty() && !result.excluded.contains(id)) order.push_back(id);
        }
        for (std::size_t i = 0; i < order.size(); ++i) {
            for (const auto &consumer: consumers[order[i]]) {
                auto &dependencies = waiting.at(consumer);
                dependencies.erase(order[i]);
                if (dependencies.empty() && !result.excluded.contains(consumer)) order.push_back(consumer);
            }
        }
        for (const auto &[id, dependencies]: waiting) {
            if (!dependencies.empty() && !result.excluded.contains(id))
                result.excluded[id] = {AdmissionFailure::Unsatisfied, "blocked by provider: " + *dependencies.begin()};
        }

        const auto services = order_service_entries(entries, inputs.available_services,
                                                    startup_dependencies(order, imports, inputs.manifests));
        for (const auto &[id, detail]: services.conflicts) result.excluded[id] = {AdmissionFailure::Rejected, detail};
        for (const auto &id: services.blocked)
            result.excluded[id] = {AdmissionFailure::Unsatisfied, "startup cycle or blocked by cycle"};

        std::vector<std::string> failed;
        for (const auto &[id, issue]: result.excluded) failed.push_back(id);
        for (std::size_t i = 0; i < failed.size(); ++i) {
            for (const auto &consumer: dependents[failed[i]]) {
                if (result.excluded.contains(consumer)) continue;
                result.excluded[consumer] = {AdmissionFailure::Unsatisfied, "blocked by module: " + failed[i]};
                failed.push_back(consumer);
            }
        }

        BindingPlan ready;
        std::vector<std::string> pending;
        for (const auto &id: batch.roots) {
            if ((roots.plugins.contains(id) || roots.active_providers.contains(id)) && !result.excluded.contains(id)) {
                ready.roots.insert(id);
                pending.push_back(id);
            }
        }
        if (pending.empty()) return result;
        std::set<std::string> needed;
        while (!pending.empty()) {
            auto id = std::move(pending.back());
            pending.pop_back();
            if (!needed.insert(id).second) continue;
            result.dependencies[id] = roots.activates[id];
            for (const auto &owner: roots.activates[id]) {
                ready.roots.insert(owner);
                pending.push_back(owner);
            }
            for (const auto &key: batch.module_imports.at(id)) {
                const auto &source = *batch.required.at(key).selected;
                if (source.kind == ProviderKind::Compiled) {
                    result.dependencies[id].insert(source.provider_id);
                    pending.push_back(source.provider_id);
                }
            }
        }
        for (const auto &id: services.ready) {
            if (!needed.contains(id)) continue;
            result.startup_order.push_back(id);
            result.startup_dependencies.emplace(id, services.prerequisites.at(id));
        }
        for (const auto &id: order) {
            if (!needed.contains(id)) continue;
            ready.provider_order.push_back(id);
            if (inputs.link_only.contains(id)) result.link_only.insert(id);
            auto &keys = batch.module_imports.at(id);
            if (ready.roots.contains(id)) ready.direct.insert(keys.begin(), keys.end());
            for (const auto &key: keys) {
                if (ready.required.contains(key)) continue;
                auto &row = batch.required.at(key);
                ready.required.emplace(key, std::move(row));
            }
            ready.module_imports.emplace(id, std::move(keys));
        }
        result.bindings.emplace(std::move(ready));
        return result;
    }
}// namespace native_sdk::host
