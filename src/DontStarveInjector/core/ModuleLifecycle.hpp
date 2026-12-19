#pragma once

#include "LinkPlan.hpp"
#include "PluginTypes.hpp"

#include <functional>
#include <map>
#include <set>

namespace ds::plugin {
    enum class ModulePhase { Planned,
                             Loaded,
                             Linked,
                             Registered,
                             Running };

    struct ModuleFailure {
        std::string id;
        ModulePhase attempted;
        std::string detail;
    };

    // Host operations throw on failure. Handles and published services remain host-owned.
    struct ModuleOperations {
        std::function<void(const std::string &)> load;
        std::function<void(const dst::sdk::ModuleLinks &)> link;
        std::function<void(const std::string &)> register_module;
        std::function<void(const std::string &)> start;
    };

    class ModuleLifecycle {
    public:
        ModuleLifecycle(dst::sdk::LinkPlan plan, const std::map<std::string, PluginManifest> &manifests,
                        const std::set<std::string> &available_services = {});
        ModuleLifecycle(const ModuleLifecycle &) = delete;
        ModuleLifecycle &operator=(const ModuleLifecycle &) = delete;

        // Single-threaded, one attempt per closure. Failure preserves the last completed phase.
        bool activate(const ModuleOperations &ops);
        ModulePhase phase(const std::string &id) const { return phases_.at(id); }
        const std::optional<ModuleFailure> &failure() const { return failure_; }
        const std::vector<std::string> &startup_order() const { return startup_; }

    private:
        dst::sdk::LinkPlan plan_;
        std::map<std::string, ModulePhase> phases_;
        std::vector<std::string> startup_;
        std::optional<ModuleFailure> failure_;
        bool attempted_ = false;
    };
}// namespace ds::plugin
