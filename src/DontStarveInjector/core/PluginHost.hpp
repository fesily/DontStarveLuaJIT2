#pragma once

#include "SignatureProvider.hpp"
#include "ExternalPackFs.hpp"
#include "PluginModinfo.hpp"
#include "PluginTypes.hpp"
#include "GameInjectorLuaRegistry.hpp"
#include "GiTypeTraits.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <optional>
#include <unordered_map>
#include <vector>

struct lua_State;

namespace ds::plugin {
class PluginHost;
} // namespace ds::plugin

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

// One package as this process schedules it: the manifest projection (identity,
// declarations, option rows), the layout facts, and the owner's frozen option view.
// A built-in package carries no owner_modname; an external one is owned by the DST
// mod it lives in.
struct PluginPackageSpec {
    PluginModinfo info;
    std::filesystem::path root;
    std::string stem;
    std::string owner_modname; // external owner; empty for built-in
    std::filesystem::path module;
    std::filesystem::path lua_entry;
    ConfigView config;
    bool external = false;
    // External packs only: the directory object this plan reviewed and the exact
    // manifest bytes it executed. Every later read re-checks the identity, so a
    // swapped root cannot feed the Lua face different bytes.
    PackRootIdentity root_id{};
    std::string modinfo_bytes;
};

// A module's state-phase hook: the native face of a state phase runs here, inside the
// current lua_State's VM API. `noexcept`: the host still wraps it in a protected call
// boundary, and a throwing hook is a failed entry, never a process abort.
using PluginLuaPhaseCallback = bool (*)(const PluginContext &, lua_State *) noexcept;

// What the Lua host needs to run one package's Lua face in the current state. The
// runner is provided by core.vm (it owns the Lua API and the package loader chunk);
// the host decides identity, order and configuration.
struct PluginLuaEntryRequest {
    std::string_view id;
    std::string_view owner_modname;
    const std::filesystem::path *root = nullptr;
    const std::filesystem::path *lua_entry = nullptr;
    const PackRootIdentity *root_id = nullptr;
    bool external = false;
    const PluginModinfo *info = nullptr;
    const ConfigView *config = nullptr;
    PluginPhase phase = PluginPhase::None;
    const PluginContext *ctx = nullptr;
};
// Ran    — the Lua face executed (entry chunk returned).
// Skipped— `can_load`/`when` said no for this state: not a failure, not a load.
// Failed — the face threw; `error` says where.
enum class PluginLuaFaceResult : std::uint8_t { Ran, Skipped, Failed };

using PluginLuaEntryRunner =
    PluginLuaFaceResult (*)(const PluginLuaEntryRequest &, lua_State *, std::string *error);

// Facts only the current state can know. They re-evaluate `requires` for the state
// phases: `has_luajit` is that VM's own truth, `is_mastersim` is TheWorld's.
struct PluginStateFacts {
    bool has_luajit = false;
    bool is_mastersim = false;
};

// Loader seam: the Injector wires this to DynamicPluginLoader so a module is mapped
// exactly when the host reaches its first native phase. Tests substitute their own.
using NativeModuleLoader = bool (*)(PluginHost &host, const std::filesystem::path &module,
                                    std::string_view stem, const PluginManifest &manifest,
                                    bool external, std::string *reason);

class PluginHost {
public:
    // --- candidate registration (before the plan is frozen) --------------------
    // Registers one package. The plan is process-fixed: a package accepted here can
    // only be removed by a restart, never toggled at runtime.
    DS_PLUGIN_HOST_API bool register_package(PluginPackageSpec spec);
    DS_PLUGIN_HOST_API size_t package_count() const;

    // --- module registration window (opened by the loader) --------------------
    // The module's single plugin object (non-owning; caller keeps lifetime). Only
    // valid inside a registration window opened by the loader: the window carries
    // the manifest projection read from the package's modinfo.lua.
    DS_PLUGIN_HOST_API void register_plugin(IPlugin *plugin);
    // Service registration — only while the registration window is open.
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
    // GameInjector Lua export (module registration window). Preferred: auto-deduce.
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
    // Fixed-signature provider registration (module registration window). Staged and
    // published only after the module's init succeeded, so a module that fails init
    // never leaves a provider behind.
    DS_PLUGIN_HOST_API bool register_signature_provider(const ds::sig::ProviderV1 *provider);
    // A state-phase native hook. Exactly one per (package, phase) is allowed, and only
    // for a phase the package declared with a native face; a package that declares
    // such a face must register one before the window is published.
    DS_PLUGIN_HOST_API bool register_lua_phase_callback(PluginPhase phase, PluginLuaPhaseCallback cb);
    // Publishes the registration window. Returns false when it was rejected: nothing
    // is left behind.
    DS_PLUGIN_HOST_API bool publish_module_registration();
    DS_PLUGIN_HOST_API void discard_module_registration();
    // Published providers, for the Injector to adopt into its SignatureManager
    // (the single runtime registry). Empty in the DS_PLUGIN_HOST_STATIC tests.
    DS_PLUGIN_HOST_API size_t signature_provider_count() const;
    DS_PLUGIN_HOST_API const ds::sig::ProviderV1 *signature_provider(size_t index) const;
    // Adopts each newly published provider (the Injector points this at its
    // SignatureManager; tests leave it unset).
    DS_PLUGIN_HOST_API void set_provider_sink(
        std::function<void(const ds::sig::ProviderV1 *)> sink);

    // Opens the registration window for one module. `manifest` is the native
    // projection parsed from that package's modinfo.lua; the module itself carries no
    // identity. Returns false (window stays closed) when the projection id is
    // already registered, so the loader can refuse to run the module's init.
    DS_PLUGIN_HOST_API bool begin_module_registration(PluginManifest manifest, bool external);
    DS_PLUGIN_HOST_API void end_module_registration();

    // --- seams -----------------------------------------------------------------
    DS_PLUGIN_HOST_API void set_native_module_loader(NativeModuleLoader loader);
    DS_PLUGIN_HOST_API void set_lua_entry_runner(PluginLuaEntryRunner runner);
#if defined(DS_PLUGIN_HOST_STATIC)
    // Test seams. The pure-logic tests have no module window and no discovery, so they
    // register an in-process package directly: every declared phase is a native face
    // (the object's load() is the native body).
    DS_PLUGIN_HOST_API bool register_test_package(PluginManifest manifest);
    DS_PLUGIN_HOST_API bool register_test_plugin(IPlugin *plugin, PluginManifest manifest);
    // The gate view the test's process would have resolved (options/roles).
    DS_PLUGIN_HOST_API void set_startup_config_for_test(const ConfigView &config);
    DS_PLUGIN_HOST_API bool is_test_package(std::string_view id) const;
#endif

    // --- the plan --------------------------------------------------------------
    // Freezes the order from the registered packages and the startup role facts.
    // Runs before any module is mapped; a package whose gate/role/dependencies cannot
    // be satisfied is failed here, and everything it would have blocked follows.
    DS_PLUGIN_HOST_API ResolveResult resolve_startup(bool is_client, bool is_windows,
                                                     bool has_luajit);
    // Runs one process phase (EarlyNative). State phases go through
    // dispatch_lua_phase(): they need a lua_State and a registry.
    DS_PLUGIN_HOST_API LoadResult activate_native(PluginPhase phase);
    // Runs one state phase for one registry. `L` is that registry's lua_State; the
    // Lua faces run through the installed PluginLuaEntryRunner. Each registry and
    // phase executes at most once (re-entry returns the recorded outcome).
    DS_PLUGIN_HOST_API LoadResult dispatch_lua_phase(PluginPhase phase, lua_State *L,
                                                     std::uint64_t registry_token,
                                                     const PluginStateFacts &facts = {});
    // Drops one registry's recorded outcomes (called before the state closes).
    DS_PLUGIN_HOST_API void release_registry(std::uint64_t registry_token);
    // Explicit unload of a reloadable package (support_reload only).
    DS_PLUGIN_HOST_API bool unload_plugin(std::string_view id, PluginContext &ctx);

    // The frozen execution order (tests and diagnostics).
    DS_PLUGIN_HOST_API const std::vector<std::string> &order() const { return order_; }
    const std::vector<PluginEvent> &events() const { return events_; }
    void clear_events() { events_.clear(); }
    DS_PLUGIN_HOST_API std::optional<PluginPackageSpec> package(std::string_view id) const;
    // The plan's record for one external pack (its DST owner mod name).
    DS_PLUGIN_HOST_API std::optional<PluginPackageSpec>
    package_for_owner(std::string_view owner_modname) const;
    // One registry (lua_State) id. Monotonic; never reused.
    DS_PLUGIN_HOST_API static std::uint64_t allocate_registry_token();

    // Process-wide status (native activation); state-phase outcomes are per registry.
    DS_PLUGIN_HOST_API PluginStatus status(std::string_view id) const;
    DS_PLUGIN_HOST_API PluginFailReason fail_reason(std::string_view id) const;
    DS_PLUGIN_HOST_API std::vector<std::string> loaded_order(PluginPhase phase) const;
    DS_PLUGIN_HOST_API PluginStatus registry_status(std::uint64_t registry_token,
                                                    std::string_view id,
                                                    PluginPhase phase) const;

private:
    enum class NativeState : std::uint8_t { Pending, Activating, Active, Failed };

    struct Entry {
        PluginPackageSpec spec;
        IPlugin *plugin = nullptr; // set once the module published its object
        // Executable faces of this package, resolved once at plan time.
        bool has_native = false;
        bool has_lua = false;
        PluginPhase native_phases = PluginPhase::None;
        PluginPhase lua_phases = PluginPhase::None;
        PluginManifest manifest; // native projection (identity/order/dep id space)
        // Process-level state.
        NativeState native = NativeState::Pending;
        PluginStatus status = PluginStatus::Registered;
        PluginFailReason reason = PluginFailReason::None;
        std::string fail_detail;
        bool enabled = false; // option/role gate result at plan time
        std::unordered_map<std::uint32_t, PluginLuaPhaseCallback> lua_phase_callbacks;
        // Declared state-phase native faces still missing their hook.
        PluginPhase missing_callbacks = PluginPhase::None;
        bool test_package = false; // DS_PLUGIN_HOST_STATIC seam
    };

    struct EntryOutcome {
        PluginStatus status = PluginStatus::Registered;
        PluginFailReason reason = PluginFailReason::None;
        std::string detail;
    };

    struct RegistryState {
        std::unordered_map<std::uint32_t, bool> latched; // phase -> ran
        std::unordered_map<std::string, std::unordered_map<std::uint32_t, EntryOutcome>> outcomes;
        std::unordered_map<std::uint32_t, std::vector<std::string>> loaded;
    };

    // Staged registration window.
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
        PluginManifest manifest;
        IPlugin *plugin = nullptr;
        std::vector<StagedService> services;
        std::vector<StagedExport> exports;
        std::vector<std::string> service_keys;
        std::vector<std::string> export_keys;
        std::unordered_map<std::uint32_t, PluginLuaPhaseCallback> lua_phase_callbacks;
        size_t conflicts = 0;
    };

    void push_event(std::string_view id, PluginPhase phase, PluginStatus st, PluginFailReason reason,
                    std::string_view detail = {});
    Entry *find(std::string_view id);
    const Entry *find(std::string_view id) const;
    void rollback_staged(StagedModule &staged);

    // Graph construction over the registered entries (process-fixed).
    void build_order();
    void mark_failed(Entry &e, PluginFailReason reason, std::string_view detail);
    // One phase, one registry: gates, conflicts, deps, services, execution.
    LoadResult run_phase(PluginPhase phase, lua_State *L, std::uint64_t token,
                         RegistryState *registry, PluginContext base_ctx);
    bool entry_gate_ok(const Entry &e, const PluginContext &ctx) const;
    // Native activation of one entry (maps the module the first time).
    bool activate_entry(Entry &e, const PluginContext &ctx);
    PluginContext context_for(const Entry &e) const;
    RegistryState &registry_state(std::uint64_t token);

    std::vector<Entry> entries_;
    std::unordered_map<std::string, size_t> index_;
    std::vector<std::string> order_;
    bool planned_ = false;
    bool planned_is_client_ = true;
    bool planned_is_windows_ = false;
    bool planned_has_luajit_ = false;
    std::vector<PluginEvent> events_;
    // Staged during a module window; published only when init reported success.
    std::vector<::ds::sig::ProviderV1> pending_providers_;
    std::vector<::ds::sig::ProviderV1> providers_;
    std::optional<StagedModule> staged_;
    NativeModuleLoader native_loader_ = nullptr;
    PluginLuaEntryRunner lua_runner_ = nullptr;
    std::function<void(const ::ds::sig::ProviderV1 *)> provider_sink_;
    std::unordered_map<std::uint64_t, RegistryState> registries_;
    std::vector<std::string> loaded_native_order_; // EarlyNative result
#if defined(DS_PLUGIN_HOST_STATIC)
    ConfigView test_config_;
#endif
    // Production: closed until DynamicPluginLoader opens around module_init.
    // DS_PLUGIN_HOST_STATIC tests: open by default so graph tests stay simple.
#if defined(DS_PLUGIN_HOST_STATIC)
    bool registration_open_ = true;
#else
    bool registration_open_ = false;
#endif
};

} // namespace ds::plugin
