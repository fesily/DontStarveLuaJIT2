#pragma once

#include "ModulePlan.hpp"
#include "DstService.hpp"

#include <functional>
#include <map>
#include <set>

namespace ds::plugin {
    enum class ModulePhase { Planned,
                             Loaded,
                             Linked,
                             Running,
                             Stopped };

    struct ModuleFailure {
        std::string id;
        ModulePhase attempted;
        std::string detail;
    };

    // Host operations throw on failure. Handles and published services remain host-owned.
    struct ModuleOperations {
        std::function<void(const std::string &)> load;
        std::function<void(const dst::sdk::ModuleLinks &)> link;
        std::function<bool(const std::string &)> initialize;
        // Resolve only the verified named export of the selected, resident provider.
        std::function<dst::sdk::ServiceAccessor(const std::string &, const std::string &)> accessor{};
    };

    class ModuleLifecycle {
    public:
        explicit ModuleLifecycle(ModulePlan plan);
        const ModulePlan &plan() const { return plan_; }
        // Each planned module needs either a plugin manifest or explicit link-only membership.
        ModuleLifecycle(dst::sdk::LinkPlan plan, const std::map<std::string, ModuleManifest> &manifests,
                        const std::set<std::string> &available_services = {},
                        const std::set<std::string> &link_only = {});
        ModuleLifecycle(const ModuleLifecycle &) = delete;
        ModuleLifecycle &operator=(const ModuleLifecycle &) = delete;

        // Single-threaded, one attempt per closure. Failure preserves the last completed phase.
        bool activate(const ModuleOperations &ops);
        // Explicit host shutdown, never unload. Stop at the first failure to retain its dependencies.
        bool shutdown(const std::function<void(const std::string &)> &stop);
        const std::optional<ModuleFailure> &shutdown_failure() const { return shutdown_failure_; }
        ModulePhase phase(const std::string &id) const { return phases_.at(id); }
        const std::optional<ModuleFailure> &failure() const { return failure_; }
        const auto &startup_order() const { return plan_.startup_order(); }

    private:
        friend class ModuleSession;
        enum class FailurePolicy { Stop, Isolate };
        bool activate_subset(const ModuleOperations &ops, const ModulePlan::Closure &needed, FailurePolicy policy);
        void isolate(const ModuleFailure &failure);
        bool unavailable(const std::string &id) const { return failures_.contains(id) || blocked_.contains(id); }
        const ModulePlan plan_;
        std::map<std::string, ModuleFailure> failures_;
        std::map<std::string, std::string> blocked_;
        std::map<std::string, ModulePhase> phases_;
        std::vector<std::string> started_;
        std::optional<ModuleFailure> failure_;
        std::optional<ModuleFailure> shutdown_failure_;
        bool attempted_ = false;
        bool activating_ = false;
        bool shutdown_attempted_ = false;
    };
}// namespace ds::plugin
