#include "ModuleSession.hpp"

namespace {
    thread_local native_sdk::host::ModuleSession *active_session = nullptr;
}

namespace native_sdk::inline abi_v1 {
#if defined(_WIN32) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
    __declspec(dllexport)
#elif !defined(_WIN32)
    __attribute__((visibility("default")))
#endif
    bool LookupService(const char *contract, const char *digest, const char *type, unsigned mode,
                       ServiceAccessor *out) noexcept {
        if (out) *out = nullptr;
        try {
            return active_session && active_session->lookup(contract, digest, type, static_cast<ServiceMode>(mode), out);
        } catch (...) {
            return false;
        }
    }
}

namespace native_sdk::host {
    ModuleSession::ModuleSession(const ContractCatalog &catalog, ModuleInputs inputs, ModuleOperations operations,
                                 const std::string &platform, native_sdk::Image image, const native_sdk::Callbacks &callbacks,
                                 const std::optional<native_sdk::DatabaseInput> &database)
        : ModuleSession(ModulePlan::build(catalog, std::move(inputs), platform, image, callbacks, database),
                        std::move(operations)) {}

    ModuleSession::ModuleSession(ModulePlan plan, ModuleOperations operations)
        : ops_(std::move(operations)), lifecycle_(std::move(plan)) {
        if (!this->plan().links().modules.empty() &&
            (!ops_.load || !ops_.link || (!lifecycle_.startup_order().empty() && !ops_.initialize)))
            throw std::invalid_argument("incomplete module operations");
    }

    ModuleSession::~ModuleSession() {
        if (active_session == this) active_session = nullptr;
    }

    bool ModuleSession::lookup(const char *contract, const char *digest, const char *type, native_sdk::ServiceMode mode,
                               native_sdk::ServiceAccessor *out) {
        using namespace native_sdk;
        if (!started_ || closed_ || !contract || !digest || !type || !ops_.accessor) return false;
        const ModulePlan::ServiceKey request{contract, type};
        auto planned = plan().requests().find(request);
        if (planned == plan().requests().end() || planned->second.digest != digest) return false;
        const auto &entry = planned->second;
        if (auto it = accessors_.find(request); it != accessors_.end() && !it->second) return false;
        bool ready = true;
        for (const auto &id: entry.needed) {
            if (lifecycle_.unavailable(id)) return false;
            const auto phase = plan().link_only().contains(id) ? ModulePhase::Linked : ModulePhase::Running;
            if (lifecycle_.phase(id) != phase) ready = false;
        }
        if (mode == ServiceMode::Available) return true;
        if (!out || (mode != ServiceMode::Find && mode != ServiceMode::Query)) return false;
        if (!ready && (mode == ServiceMode::Find || !activate(entry.needed))) return false;
        // A null entry records a failed or in-progress lookup, including a throwing resolver.
        auto [slot, first] = accessors_.try_emplace(request, nullptr);
        if (first) slot->second = ops_.accessor(entry.provider, entry.accessor);
        *out = slot->second;
        return *out != nullptr;
    }

    bool ModuleSession::activate(const ModulePlan::Closure &needed) {
        if (needed.empty()) return true;
        if (lifecycle_.activating_) return false;
        return lifecycle_.activate_subset(ops_, needed, ModuleLifecycle::FailurePolicy::Isolate);
    }

    bool ModuleSession::start() {
        if (started_ || closed_ || active_session) throw std::logic_error("invalid or overlapping session start");
        started_ = true;
        active_session = this;
        return activate(plan().initial());
    }

    bool ModuleSession::shutdown(const std::function<void(const std::string &)> &stop) {
        if (!started_ || closed_ || active_session != this || lifecycle_.activating_)
            throw std::logic_error("invalid session shutdown");
        if (!lifecycle_.started_.empty() && !stop) throw std::invalid_argument("missing stop operation");
        closed_ = true;
        const bool stopped = lifecycle_.started_.empty() || lifecycle_.shutdown(stop);
        active_session = nullptr;
        return stopped;
    }
}// namespace native_sdk::host
