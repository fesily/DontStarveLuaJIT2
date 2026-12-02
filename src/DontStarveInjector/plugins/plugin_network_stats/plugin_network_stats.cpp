#include "core/PluginSdkBindings.hpp"
#include "ClientPingHook.hpp"
#include "NetStatsSignatures.hpp"
#include "ctx.hpp"

namespace {
int start(const ds_plugin_start_context_v1 *, void *, const char **detail) {
    if (!function_relocation::init_ctx() || !ds::net_stats::install()) {
        *detail = "network.stats: failed to install the client ping listener";
        return DS_PLUGIN_FAILED;
    }
    return DS_PLUGIN_STARTED;
}
}

extern "C" int32_t DS_LUAJIT_net_client_ping(const char *userid);

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_NETWORK_STATS)
    if (!add_signatures(*sdk, ds::net_stats::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_net_client_ping", &DS_LUAJIT_net_client_ping) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
