#pragma once

#include "config/ConfigSchema.hpp"
#include "SignatureProvider.hpp"
#include "PluginTypes.hpp"
#include "GameInjectorLuaRegistry.hpp"
#include "GiTypeTraits.hpp"

#include <string>
#include <string_view>
#include <optional>
#include <unordered_map>
#include <vector>

// C++ export for PluginHost methods used across the Injector <-> plugin DLL boundary.
// Not covered by DONTSTARVEINJECTOR_API (which is always extern "C").
#if defined(_WIN32)
#  if defined(DONTSTARVEINJECTOR_BUILD)
#    define DS_PLUGIN_HOST_API __declspec(dllexport)
#  elif defined(DS_PLUGIN_HOST_STATIC)
// Standalone unit tests compile PluginHost.cpp into the test binary (no DLL).
#    define DS_PLUGIN_HOST_API
#  else
#    define DS_PLUGIN_HOST_API __declspec(dllimport)
#  endif
#else
#  define DS_PLUGIN_HOST_API __attribute__((visibility("default")))
#endif

namespace ds::plugin {

struct ResolveResult {
    std::vector<std::string> enabled; // option+gate candidates before conflict/dep fail
    std::vector<std::string> failed;
    std::vector<std::string> disabled;
};

struct LoadResult {
    std::vector<std::string> loaded_order;
    bool ok = true;
};

class PluginHost {
public:
    DS_PLUGIN_HOST_API void register_plugin(IPlugin *plugin); // non-owning; caller keeps lifetime
    DS_PLUGIN_HOST_API bool register_option_schema(OptionSchemaEntry e);
    // Service registration — only while registration window is open (module_init).
    DS_PLUGIN_HOST_API bool register_service(const char *name, const ds::plugin::GiType *types, size_t ntypes, void *fn);
    template <size_t N>
    bool register_service(const char *name, const ds::plugin::GiType (&types)[N], void *fn) {
        return register_service(name, types, N, fn);
    }
    // Preferred: schema auto-deduced from Fn.
    template <class Fn>
    bool register_service(const char *name, Fn fn) {
        using Sig = ds::plugin::GiSignature<Fn>;
        return register_service(name, Sig::types, Sig::ntypes, reinterpret_cast<void *>(fn));
    }
    // GameInjector Lua export (module_init window). Preferred: auto-deduce from Fn.
    DS_PLUGIN_HOST_API bool register_game_injector_export(const char *name, const ds::plugin::GiType *types, size_t ntypes, void *fn);
    template <size_t N>
    bool register_game_injector_export(const char *name, const ds::plugin::GiType (&types)[N], void *fn) {
        return register_game_injector_export(name, types, N, fn);
    }
    template <class Fn>
    bool register_game_injector_export(const char *name, Fn fn) {
        using Sig = ds::plugin::GiSignature<Fn>;
        return register_game_injector_export(name, Sig::types, Sig::ntypes, reinterpret_cast<void *>(fn));
    }
    // Fixed-signature provider registration (module_init window). The table is
    // copied; it must stay valid for the process lifetime. Registration is
    // staged and only published after the module's init succeeded, so a module
    // that fails init never leaves a provider behind.
    DS_PLUGIN_HOST_API bool register_signature_provider(const ds::sig::ProviderV1 *provider);
    // Publishes the registration window. Returns false when an external window
    // (non-null expected_plugin_id) was rejected: nothing is left behind.
    DS_PLUGIN_HOST_API bool publish_module_registration();
    DS_PLUGIN_HOST_API void discard_module_registration();
    // Published providers, for the Injector to adopt into its SignatureManager
    // (the single runtime registry). Empty in the DS_PLUGIN_HOST_STATIC tests.
    DS_PLUGIN_HOST_API size_t signature_provider_count() const;
    DS_PLUGIN_HOST_API const ds::sig::ProviderV1 *signature_provider(size_t index) const;

    // expected_plugin_id == nullptr: built-in module window (registrations apply
    // immediately, as before). Non-null: external window, where plugin entries,
    // option schemas, services, exports and providers are staged and published
    // only if the module commits exactly one IPlugin whose manifest id matches.
    DS_PLUGIN_HOST_API void begin_module_registration(const char *expected_plugin_id = nullptr);
    DS_PLUGIN_HOST_API void end_module_registration();
    DS_PLUGIN_HOST_API ConfigSchemaRegistry &option_schema();
    DS_PLUGIN_HOST_API const ConfigSchemaRegistry &option_schema() const;

    ResolveResult resolve(const ConfigView &config, const PluginContext &gate_ctx);
    LoadResult load_phase(PluginPhase phase);
    // Only if support_reload; returns false if sticky or not loaded.
    bool unload_plugin(std::string_view id, PluginContext &ctx);

    const std::vector<PluginEvent> &events() const { return events_; }
    void clear_events() { events_.clear(); }

    PluginStatus status(std::string_view id) const;
    PluginFailReason fail_reason(std::string_view id) const;
    std::vector<std::string> loaded_order(PluginPhase phase) const;

private:
    struct Entry {
        IPlugin *plugin = nullptr;
        PluginStatus status = PluginStatus::Registered;
        PluginFailReason reason = PluginFailReason::None;
        std::string fail_detail;
        bool option_enabled = false;
        bool gate_ok = false;
        bool resolved = false;
        std::vector<PluginPhase> loaded_phases;
    };

    void push_event(std::string_view id, PluginPhase phase, PluginStatus st, PluginFailReason reason,
                    std::string_view detail = {});
    Entry *find(std::string_view id);
    const Entry *find(std::string_view id) const;
    std::vector<std::string> topo_order_for_phase(PluginPhase phase) const;

    // External module registration window: everything a module registers is
    // staged here and published atomically only after the module's init reported
    // success and the transaction shape was accepted. A rejected window therefore
    // leaves no schema/schema-shadowing, service, export or provider behind.
    struct StagedService {
        std::string name;
        std::vector<GiType> types;
        void *fn = nullptr;
    };
    struct StagedExport {
        std::string name;
        std::vector<GiType> types;
        void *fn = nullptr;
    };
    struct StagedModule {
        bool external = false;
        std::string expected_id;
        std::vector<IPlugin *> plugins;
        std::vector<StagedService> services;
        std::vector<StagedExport> exports;
        std::vector<OptionSchemaEntry> schemas;
        std::vector<std::string> schema_keys; // built-in window rollback
        size_t conflicts = 0;
    };
    void rollback_staged(StagedModule &staged);

    std::vector<Entry> entries_;
    std::unordered_map<std::string, size_t> index_;
    std::vector<PluginEvent> events_;
    ConfigView last_config_;
    PluginContext last_ctx_{};
    bool resolved_ = false;
    ConfigSchemaRegistry option_schema_;
    // Staged during module_init; published only when init reported success.
    std::vector<::ds::sig::ProviderV1> pending_providers_;
    std::vector<::ds::sig::ProviderV1> providers_;
    std::optional<StagedModule> staged_;
    // Production: closed until DynamicPluginLoader opens around module_init.
    // DS_PLUGIN_HOST_STATIC tests: open by default so graph tests stay simple.
#if defined(DS_PLUGIN_HOST_STATIC)
    bool registration_open_ = true;
#else
    bool registration_open_ = false;
#endif
};

} // namespace ds::plugin
