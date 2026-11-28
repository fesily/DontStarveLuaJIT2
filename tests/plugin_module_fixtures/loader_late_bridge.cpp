// Companion fixture: a package whose only native face is a STATE phase
// (AfterLuaBridge). The host must not map this module before that phase runs, must map
// it exactly once when it does, and the native hook must run once per registry.
//
// Counters are exported so the test can read them from the mapped handle:
//   constructor calls, module init calls, native state-phase hook calls.
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"

namespace {

int g_ctor_calls = 0;
int g_init_calls = 0;
int g_phase_calls = 0;

struct ConstructorProbe {
    ConstructorProbe() { ++g_ctor_calls; }
};
ConstructorProbe g_constructor_probe;

struct LateBridgePlugin final : ds::plugin::IPlugin {
    int loads = 0;
    void load(ds::plugin::PluginContext &) override { ++loads; }
    void unload(ds::plugin::PluginContext &) override {}
};
LateBridgePlugin g_plugin;

bool on_after_lua_bridge(const ds::plugin::PluginContext &, lua_State *) noexcept {
    ++g_phase_calls;
    return true;
}

} // namespace

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION;
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host) {
    if (host == nullptr) {
        return false;
    }
    ++g_init_calls;
    host->register_plugin(&g_plugin);
    return host->register_lua_phase_callback(ds::plugin::PluginPhase::AfterLuaBridge,
                                             &on_after_lua_bridge);
}

DS_PLUGIN_MODULE_EXPORT int ds_fixture_ctor_calls() {
    return g_ctor_calls;
}

DS_PLUGIN_MODULE_EXPORT int ds_fixture_init_calls() {
    return g_init_calls;
}

DS_PLUGIN_MODULE_EXPORT int ds_fixture_phase_calls() {
    return g_phase_calls;
}
