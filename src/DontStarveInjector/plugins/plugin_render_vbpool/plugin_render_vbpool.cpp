#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" void DS_LUAJIT_set_vbpool_enabled(bool enable);

DS_NATIVE_MODULE_DESCRIPTOR_2("render.vbpool", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using ds::native_host::provide;
    if (!provide("DS_LUAJIT_set_vbpool_enabled", &DS_LUAJIT_set_vbpool_enabled)) return false;
    if (ds::native_host::is_client()) {
        DS_LUAJIT_set_vbpool_enabled(true);
    }
    return true;
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
