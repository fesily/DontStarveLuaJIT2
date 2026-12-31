#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

#include <cstdio>

DS_NATIVE_MODULE_DESCRIPTOR_2("debug.dummy", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    std::fprintf(stderr, "[plugin_dummy] dynamic plugin dummy load\n");
    return true;
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
