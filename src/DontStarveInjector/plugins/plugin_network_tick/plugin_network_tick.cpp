#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "NetworkTickSdk.hpp"
#include "NetworkTickSdkQuery.hpp"
#include "DstSdkDigest.hpp"
#include "NetworkTickSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" int DS_LUAJIT_replace_network_tick(char upload_tick, char download_tick, bool isclient);

DS_NATIVE_MODULE_DESCRIPTOR_3("network.tick", "1.0.0",
                              "NetworkTickSdk", DS_NETWORK_TICK_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    return ds::native_host::provide("DS_LUAJIT_replace_network_tick",
                                    &DS_LUAJIT_replace_network_tick);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
