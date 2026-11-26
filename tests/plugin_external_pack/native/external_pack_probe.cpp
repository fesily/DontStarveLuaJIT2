// tests/plugin_external_pack/native/external_pack_probe.cpp
//
// Real external-pack native module: one plugin (id "ep.probe") that is loaded by
// the Injector's EarlyNative external admission, i.e. only when the startup
// profile authorises it. Every execution prints one marker line so the harness
// can count executions instead of trusting a discovery log.
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"

#include <cstdio>

namespace {

using namespace ds::plugin;

struct ExternalPackProbe final : IPlugin {
    PluginManifest man{};
    ExternalPackProbe() {
        man.id = "ep.probe";
        man.version = "1.0.0";
        man.phases = PluginPhase::EarlyNative;
        man.support_reload = false;
        man.priority = 10;
        man.options.kind = OptionRuleKind::AlwaysOn;
    }
    const PluginManifest &manifest() const override { return man; }
    bool can_load(const PluginContext &) const override { return true; }
    void load(PluginContext &) override {
        std::fprintf(stderr, "[external_pack_probe] TOKEN EP_NATIVE_ONCE native\n");
        std::fflush(stderr);
    }
    void unload(PluginContext &) override {}
};

ExternalPackProbe g_probe;

} // namespace

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION;
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host) {
    if (host == nullptr) {
        return false;
    }
    host->register_plugin(&g_probe);
    return true;
}
