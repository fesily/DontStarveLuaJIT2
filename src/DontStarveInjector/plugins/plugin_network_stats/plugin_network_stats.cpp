#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "NetworkStatsSdk.hpp"
#include "NetworkStatsSdkQuery.hpp"
#include "DstSdkDigest.hpp"
#include "NetworkStatsSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "ClientPingHook.hpp"

extern "C" int32_t DS_LUAJIT_net_client_ping(const char *userid);

DS_NATIVE_MODULE_DESCRIPTOR_3("network.stats", "1.0.0",
                              "NetworkStatsSdk", DS_NETWORK_STATS_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    if (!ds::net_stats::install()) return false;
    return ds::native_host::provide("DS_LUAJIT_net_client_ping", &DS_LUAJIT_net_client_ping);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
