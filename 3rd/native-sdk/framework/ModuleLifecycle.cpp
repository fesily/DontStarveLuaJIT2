#include "ModuleLifecycle.hpp"

#include <stdexcept>

namespace native_sdk::host {
    ModuleLifecycle::ModuleLifecycle(native_sdk::LinkPlan plan, const std::map<std::string, ModuleManifest> &manifests,
                                     const std::set<std::string> &available_services,
                                     const std::set<std::string> &link_only)
        : ModuleLifecycle(ModulePlan::from_links(std::move(plan), manifests, available_services, link_only)) {}

    ModuleLifecycle::ModuleLifecycle(ModulePlan plan) : plan_(std::move(plan)) {
        for (const auto &module: plan_.links().modules) phases_.emplace(module.consumer, ModulePhase::Planned);
    }

    bool ModuleLifecycle::activate(const ModuleOperations &ops) {
        if (attempted_) throw std::logic_error("module activation already attempted");
        return activate_subset(ops, plan_.initial(), FailurePolicy::Stop);
    }

    void ModuleLifecycle::isolate(const ModuleFailure &failure) {
        failures_.emplace(failure.id, failure);
        // Stateless imports can remain linked even when the provider's own startup fails.
        const auto &edges = failure.attempted == ModulePhase::Running ? plan_.startup_dependents() : plan_.dependents();
        std::vector<std::string> pending{failure.id};
        for (std::size_t i = 0; i < pending.size(); ++i) {
            auto it = edges.find(pending[i]);
            if (it == edges.end()) continue;
            for (const auto &consumer: it->second) {
                if (unavailable(consumer)) continue;
                blocked_.emplace(consumer, failure.id);
                pending.push_back(consumer);
            }
        }
    }

    bool ModuleLifecycle::activate_subset(const ModuleOperations &ops, const ModulePlan::Closure &needed,
                                          FailurePolicy policy) {
        if (activating_ || shutdown_attempted_) throw std::logic_error("invalid module activation");
        if (!ops.load || !ops.link || (!startup_order().empty() && !ops.initialize))
            throw std::invalid_argument("incomplete module operations");
        started_.reserve(startup_order().size());
        attempted_ = true;
        activating_ = true;
        bool complete = true;
        auto advance = [&](const std::string &id, ModulePhase next, const auto &operation, const auto &argument) {
            if (!needed.contains(id)) return true;
            if (unavailable(id)) {
                complete = false;
                return true;
            }
            if (phases_.at(id) >= next) return true;
            try {
                operation(argument);
                phases_.at(id) = next;
                if (next == ModulePhase::Running) started_.push_back(id);
                return true;
            } catch (const std::exception &error) {
                failure_ = ModuleFailure{id, next, error.what()};
            } catch (...) {
                failure_ = ModuleFailure{id, next, "unknown host exception"};
            }
            if (policy == FailurePolicy::Isolate) {
                isolate(*failure_);
                complete = false;
                return true;
            }
            activating_ = false;
            return false;
        };
        for (const auto &module: plan_.links().modules)
            if (!advance(module.consumer, ModulePhase::Loaded, ops.load, module.consumer)) return false;
        for (const auto &module: plan_.links().modules)
            if (!advance(module.consumer, ModulePhase::Linked, ops.link, module)) return false;
        auto initialize = [&](const std::string &id) {
            if (!ops.initialize(id)) throw std::runtime_error("NativeModuleInitialize returned false");
        };
        for (const auto &id: startup_order())
            if (!advance(id, ModulePhase::Running, initialize, id)) return false;
        activating_ = false;
        return complete;
    }

    bool ModuleLifecycle::shutdown(const std::function<void(const std::string &)> &stop) {
        if (!attempted_ || activating_ || shutdown_attempted_) throw std::logic_error("invalid module shutdown");
        if (!stop && !started_.empty()) throw std::invalid_argument("missing stop operation");
        shutdown_attempted_ = true;
        for (auto it = started_.rbegin(); it != started_.rend(); ++it) {
            auto &phase = phases_.at(*it);
            if (phase != ModulePhase::Running) continue;
            try {
                stop(*it);
                phase = ModulePhase::Stopped;
            } catch (const std::exception &error) {
                shutdown_failure_ = ModuleFailure{*it, ModulePhase::Stopped, error.what()};
                return false;
            } catch (...) {
                shutdown_failure_ = ModuleFailure{*it, ModulePhase::Stopped, "unknown host exception"};
                return false;
            }
        }
        return true;
    }
}// namespace native_sdk::host
