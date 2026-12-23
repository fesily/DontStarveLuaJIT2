#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "NetworkSimSdk.hpp"
#include "NetworkSimSdkDigest.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" void DS_LUAJIT_net_sim_enable(bool enable);
extern "C" void DS_LUAJIT_net_sim_set(unsigned, unsigned, unsigned);
extern "C" void DS_LUAJIT_net_sim_update();
extern "C" const NetSimStats *DS_LUAJIT_net_sim_get_stats();

DS_NATIVE_MODULE_DESCRIPTOR_3("network.sim", "1.0.0",
                              "NetworkSimSdk", DS_NETWORK_SIM_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using ds::native_host::provide;
    return provide("DS_LUAJIT_net_sim_enable", &DS_LUAJIT_net_sim_enable) &&
           provide("DS_LUAJIT_net_sim_set", &DS_LUAJIT_net_sim_set) &&
           provide("DS_LUAJIT_net_sim_update", &DS_LUAJIT_net_sim_update) &&
           provide("DS_LUAJIT_net_sim_get_stats", &DS_LUAJIT_net_sim_get_stats);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
