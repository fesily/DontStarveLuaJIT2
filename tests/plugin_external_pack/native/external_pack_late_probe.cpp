// tests/plugin_external_pack/native/external_pack_late_probe.cpp
//
// Second external-pack native module: its declared native faces are two STATE phases
// (AfterLuaBridge and AfterModMain). It must stay unmapped until the first one runs,
// publish one export the dependent package can call, and run each phase's callback exactly
// once per state -- the AfterModMain callback before the same package's Lua face.
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"

#include <cstdio>

namespace {

using namespace ds::plugin;

// Typed GameInjector export: `types[0]` is the return type, so a plain int() is
// materialized as a Lua function returning 4243 (an untyped lua_CFunction would have to
// push its own result -- returning the value as the result *count* crashes the state).
int ds_ep_late_value() {
    return 4243;
}

struct LateProbe final : IPlugin {
    bool can_load(const PluginContext &) const override { return true; }
    void load(PluginContext &) override {
        std::fprintf(stderr, "[external_pack_late_probe] TOKEN EP_LATE_NATIVE_ONCE load\n");
        std::fflush(stderr);
    }
    void unload(PluginContext &) override {}
};

LateProbe g_probe;

bool on_after_lua_bridge(const PluginContext &, lua_State *) noexcept {
    std::fprintf(stderr, "[external_pack_late_probe] TOKEN EP_LATE_BRIDGE phase\n");
    std::fflush(stderr);
    return true;
}

bool on_after_mod_main(const PluginContext &, lua_State *) noexcept {
    std::fprintf(stderr, "[external_pack_late_probe] TOKEN EP_LATE_NATIVE_MODMAIN phase\n");
    std::fflush(stderr);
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
    host->register_plugin(&g_probe);
    if (!host->register_game_injector_export("DS_EP_LATE_VALUE", &ds_ep_late_value)) {
        std::fprintf(stderr, "[external_pack_late_probe] export conflict DS_EP_LATE_VALUE\n");
        return false;
    }
    return host->register_lua_phase_callback(ds::plugin::PluginPhase::AfterLuaBridge,
                                             &on_after_lua_bridge) &&
           host->register_lua_phase_callback(ds::plugin::PluginPhase::AfterModMain,
                                            &on_after_mod_main);
}
