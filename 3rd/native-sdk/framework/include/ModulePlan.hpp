#pragma once

#include "LinkPlan.hpp"
#include "ModuleDiscovery.hpp"

namespace native_sdk::host {
    class ModulePlan {
    public:
        using Closure = std::set<std::string>;
        struct ServiceKey {
            std::string contract, type;
            auto operator<=>(const ServiceKey &) const = default;
        };
        struct Request {
            std::string digest, provider, accessor;
            Closure needed;
        };

        static ModulePlan build(const ContractCatalog &catalog, ModuleInputs inputs, const std::string &platform,
                                native_sdk::Image image, const native_sdk::Callbacks &callbacks = {},
                                const std::optional<native_sdk::DatabaseInput> &database = std::nullopt);
        static ModulePlan from_links(native_sdk::LinkPlan links, const std::map<std::string, ModuleManifest> &manifests,
                                     const Closure &available_services = {}, const Closure &link_only = {});

        const auto &links() const { return links_; }
        const auto &startup_order() const { return startup_; }
        const auto &initial() const { return initial_; }
        const auto &link_only() const { return link_only_; }
        const auto &requests() const { return requests_; }
        const auto &unavailable() const { return unavailable_; }
        const auto &excluded() const { return excluded_; }
        const auto &dependents() const { return dependents_; }
        const auto &startup_dependents() const { return startup_dependents_; }

    private:
        ModulePlan() = default;
        native_sdk::LinkPlan links_;
        std::vector<std::string> startup_;
        Closure initial_, link_only_;
        std::map<std::string, Closure> dependents_, startup_dependents_;
        std::map<ServiceKey, Request> requests_;
        std::map<ServiceKey, ModuleIssue> unavailable_;
        std::map<std::string, ModuleIssue> excluded_;
    };
}// namespace native_sdk::host
