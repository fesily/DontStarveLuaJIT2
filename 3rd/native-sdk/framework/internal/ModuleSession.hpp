#pragma once

#include "ModuleLifecycle.hpp"

namespace native_sdk::host {
    // Single host thread. Planning consumes the catalog once; queries never call a resolver.
    class ModuleSession {
    public:
        ModuleSession(ModulePlan plan, ModuleOperations operations);
        const ModulePlan &plan() const { return lifecycle_.plan(); }
        ModuleSession(const ContractCatalog &catalog, ModuleInputs inputs, ModuleOperations operations,
                      const std::string &platform, native_sdk::Image image, const native_sdk::Callbacks &callbacks = {},
                      const std::optional<native_sdk::DatabaseInput> &database = std::nullopt);
        ~ModuleSession();

        bool start();
        bool shutdown(const std::function<void(const std::string &)> &stop);
        const auto &excluded() const { return plan().excluded(); }
        const auto &failures() const { return lifecycle_.failures_; }
        const auto &blocked() const { return lifecycle_.blocked_; }
        const auto &shutdown_failure() const { return lifecycle_.shutdown_failure(); }

    private:
        friend bool native_sdk::abi_v1::LookupService(const char *, const char *, const char *, unsigned,
                                               native_sdk::ServiceAccessor *) noexcept;
        std::map<ModulePlan::ServiceKey, native_sdk::ServiceAccessor> accessors_;
        bool lookup(const char *contract, const char *digest, const char *type, native_sdk::ServiceMode mode,
                    native_sdk::ServiceAccessor *out);
        bool activate(const ModulePlan::Closure &needed);
        ModuleOperations ops_;
        ModuleLifecycle lifecycle_;
        bool started_ = false, closed_ = false;
    };
}// namespace native_sdk::host
