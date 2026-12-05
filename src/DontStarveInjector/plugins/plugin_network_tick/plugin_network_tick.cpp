#include "core/PluginSdkBindings.hpp"
#include "NetworkTickSignatures.hpp"

extern "C" int DS_LUAJIT_replace_network_tick(char upload_tick, char download_tick, bool isclient);

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_NETWORK_TICK)
    if (!add_signatures(*sdk, ds::network_tick::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_replace_network_tick", &DS_LUAJIT_replace_network_tick) &&
           sdk->set_start(sdk->context, &start_ready, nullptr);
}
