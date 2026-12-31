#include "ModulePlan.hpp"
#include "ModuleStartup.hpp"
#include "PluginServiceGraph.hpp"

namespace native_sdk::host {
    static ModuleEdges reverse_edges(const ModuleEdges &edges) {
        ModuleEdges result;
        for (const auto &[consumer, providers]: edges)
            for (const auto &provider: providers) result[provider].insert(consumer);
        return result;
    }

    ModulePlan ModulePlan::build(const ContractCatalog &catalog, ModuleInputs inputs, const std::string &platform,
                                 native_sdk::Image image, const native_sdk::Callbacks &callbacks,
                                 const std::optional<native_sdk::DatabaseInput> &database) {
        ModulePlan plan;
        auto roots = inputs.roots.active_providers;
        for (const auto &[id, imports]: inputs.roots.plugins) roots.insert(id);

        // Virtual consumers share provider selection with physical roots. Descriptor IDs exclude ':'.
        inputs.providers.host_exports.insert(native_sdk::service_lookup_key);
        std::map<std::string, ServiceKey> queries;
        for (const auto &[key, entry]: catalog.table) {
            if (entry.service_type.empty()) continue;
            const auto &id = catalog.symbols.owners.at(entry.link_name);
            const auto request = "query:" + id + ":" + entry.service_type;
            if (!queries.emplace(request, ServiceKey{id, entry.service_type}).second)
                throw std::invalid_argument("duplicate service accessor: " + request);
            if (!inputs.roots.plugins.emplace(request, std::set{entry.link_name}).second)
                throw std::invalid_argument("reserved service request: " + request);
        }
        auto admission = plan_available_modules(catalog.table, inputs, platform, image, callbacks, database);
        plan.excluded_ = std::move(admission.excluded);
        for (const auto &[id, key]: queries)
            if (auto issue = plan.excluded_.extract(id); !issue.empty())
                plan.unavailable_.emplace(key, std::move(issue.mapped()));
        if (!admission.bindings) return plan;
        auto links = native_sdk::make_link_plan(*admission.bindings);
        plan.startup_ = std::move(admission.startup_order);
        plan.link_only_ = std::move(admission.link_only);
        auto expand = [&](const std::string &root, Closure &closure) {
            std::vector<std::string> pending{root};
            while (!pending.empty()) {
                auto id = std::move(pending.back());
                pending.pop_back();
                if (!closure.insert(id).second) continue;
                const auto &deps = admission.dependencies.at(id);
                pending.insert(pending.end(), deps.begin(), deps.end());
            }
        };
        for (const auto &id: roots)
            if (links.roots.contains(id)) expand(id, plan.initial_);
        for (auto &module: links.modules) {
            const auto &id = module.consumer;
            auto query = queries.find(id);
            if (query == queries.end()) {
                if (plan.link_only_.contains(id) == inputs.manifests.contains(id))
                    throw std::invalid_argument("missing or conflicting module lifecycle: " + id);
                plan.links_.modules.push_back(std::move(module));
                continue;
            }
            links.roots.erase(id);
            const auto &key = query->second;
            if (module.imports.size() != 1) throw std::invalid_argument("invalid service accessor: " + id);
            const auto &[name, edge] = *module.imports.begin();
            const auto *provider = std::get_if<native_sdk::ExportTarget>(&edge.target);
            if (!provider) {
                plan.unavailable_[key] = {AdmissionFailure::Unsatisfied, "service requires a module export: " + name};
                continue;
            }
            auto &request = plan.requests_[key];
            request.digest = catalog.target.digests.at(key.contract);
            request.provider = provider->module_id;
            request.accessor = name;
            for (const auto &dep: admission.dependencies.at(id)) expand(dep, request.needed);
        }
        plan.links_.roots = std::move(links.roots);
        for (const auto &[id, key]: queries) admission.dependencies.erase(id);
        plan.dependents_ = reverse_edges(admission.dependencies);
        plan.startup_dependents_ = reverse_edges(admission.startup_dependencies);
        return plan;
    }

    // A bare linker plan has not passed host admission. Validate it and schedule all modules once.
    ModulePlan ModulePlan::from_links(native_sdk::LinkPlan links, const std::map<std::string, ModuleManifest> &manifests,
                                      const Closure &available_services, const Closure &link_only) {
        if (links.modules.empty()) throw std::invalid_argument("missing root module");
        ModulePlan plan;
        std::vector<ServiceGraphEntry> entries;
        ModuleEdges imports;
        std::vector<std::string> order_ids;
        auto services = available_services;
        for (const auto &module: links.modules) {
            const auto &id = module.consumer;
            order_ids.push_back(id);
            for (const auto &[name, edge]: module.imports) {
                if (const auto *target = std::get_if<native_sdk::ExportTarget>(&edge.target)) {
                    if (!plan.initial_.contains(target->module_id)) throw std::invalid_argument("invalid link order: " + id);
                    imports[id].insert(target->module_id);
                }
            }
            if (id.empty() || id == "native" || !plan.initial_.insert(id).second)
                throw std::invalid_argument("invalid module id: " + id);
            const auto it = manifests.find(id);
            if (link_only.contains(id)) {
                if (it != manifests.end()) throw std::invalid_argument("link-only module has plugin manifest: " + id);
                plan.link_only_.insert(id);
                continue;
            }
            if (it == manifests.end()) throw std::invalid_argument("missing manifest: " + id);
            const auto &manifest = it->second;
            entries.push_back({id, &manifest.provides_services, &manifest.requires_services});
            services.insert(manifest.provides_services.begin(), manifest.provides_services.end());
        }
        for (const auto &entry: entries)
            for (const auto &service: *entry.requires_services)
                if (!services.contains(service))
                    throw std::invalid_argument(entry.id + ": required service unavailable: " + service);
        auto order = order_service_entries(entries, available_services, startup_dependencies(order_ids, imports, manifests));
        if (!order.conflicts.empty()) {
            const auto &[id, detail] = *order.conflicts.begin();
            throw std::invalid_argument(id + ": " + detail);
        }
        if (!order.blocked.empty())
            throw std::invalid_argument(*order.blocked.begin() + ": startup dependency cycle or blocked by cycle");
        plan.startup_ = std::move(order.ready);
        plan.startup_dependents_ = reverse_edges(order.prerequisites);
        plan.dependents_ = plan.startup_dependents_;
        for (const auto &[id, providers]: imports)
            for (const auto &provider: providers) plan.dependents_[provider].insert(id);
        plan.links_ = std::move(links);
        return plan;
    }
}// namespace native_sdk::host
