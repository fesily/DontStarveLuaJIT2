// plugin_network_tick — thin business facade over the NetworkTickSdk provider.
#include "NetworkTickSdk.hpp"
#include "config/InjectorHostConfig.hpp"
#include "InjectorHostSupport.hpp"

DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_replace_network_tick(char upload_tick, char download_tick,
                                                              bool isclient) {
    auto *sdk = NetworkTickSdk::GetNetworkTick();
    if (!sdk) return 0;
    const bool host_is_client = ds::native_host::is_client();
    if (isclient != host_is_client) return 0;
    return sdk->Replace(upload_tick, download_tick, host_is_client);
}
