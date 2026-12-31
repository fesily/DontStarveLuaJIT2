#include "GameOpenGl.hpp"
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" const char *DS_LUAJIT_get_render_backend_name();

DS_NATIVE_MODULE_DESCRIPTOR_2("render.angle", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using ds::native_host::provide;
    if (ds::native_host::is_client()) {
        InitGameOpenGl();
    }
    return provide("DS_LUAJIT_get_render_backend_name", &DS_LUAJIT_get_render_backend_name);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
