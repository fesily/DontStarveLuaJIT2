#pragma once

#include "ModuleLifecycle.hpp"

namespace ds::plugin {
    // Single host thread. Planning consumes the catalog once; queries never call a resolver.
    class ModuleSession {
    public:
        ModuleSession(ModulePlan plan, ModuleOperations operations);
        const ModulePlan &plan() const { return lifecycle_.plan(); }
        ModuleSession(const ContractCatalog &catalog, ModuleInputs inputs, ModuleOperations operations,
                      const std::string &platform, dst::sdk::Image image, const dst::sdk::Callbacks &callbacks = {},
                      const std::optional<dst::sdk::DatabaseInput> &database = std::nullopt);
        ~ModuleSession();

        bool start();
        bool shutdown(const std::function<void(const std::string &)> &stop);
        const auto &excluded() const { return plan().excluded(); }
        const auto &failures() const { return lifecycle_.failures_; }
        const auto &blocked() const { return lifecycle_.blocked_; }
        const auto &shutdown_failure() const { return lifecycle_.shutdown_failure(); }

    private:
        friend bool dst::sdk_v1::LookupService(const char *, const char *, const char *, unsigned,
                                               dst::sdk::ServiceAccessor *) noexcept;
        std::map<ModulePlan::ServiceKey, dst::sdk::ServiceAccessor> accessors_;
        bool lookup(const char *contract, const char *digest, const char *type, dst::sdk::ServiceMode mode,
                    dst::sdk::ServiceAccessor *out);
        bool activate(const ModulePlan::Closure &needed);
        ModuleOperations ops_;
        ModuleLifecycle lifecycle_;
        bool started_ = false, closed_ = false;
    };
}// namespace ds::plugin
