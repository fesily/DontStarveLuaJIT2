#include "core/PluginSdkBindings.hpp"
#include "NetworkSimSignatures.hpp"
#include "ctx.hpp"

namespace {
int start(const ds_plugin_start_context_v1 *, void *, const char **detail) {
    if (!function_relocation::init_ctx()) {
        *detail = "network.sim: function relocation setup failed";
        return DS_PLUGIN_FAILED;
    }
    return DS_PLUGIN_STARTED;
}
}

extern "C" void DS_LUAJIT_net_sim_enable(bool enable);
extern "C" void DS_LUAJIT_net_sim_set(unsigned, unsigned, unsigned);
extern "C" void DS_LUAJIT_net_sim_update();
extern "C" const NetSimStats *DS_LUAJIT_net_sim_get_stats();

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_NETWORK_SIM)
    if (!add_signatures(*sdk, ds::network_sim::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_net_sim_enable", &DS_LUAJIT_net_sim_enable) &&
           provide(*sdk, "DS_LUAJIT_net_sim_set", &DS_LUAJIT_net_sim_set) &&
           provide(*sdk, "DS_LUAJIT_net_sim_update", &DS_LUAJIT_net_sim_update) &&
           provide(*sdk, "DS_LUAJIT_net_sim_get_stats", &DS_LUAJIT_net_sim_get_stats) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
