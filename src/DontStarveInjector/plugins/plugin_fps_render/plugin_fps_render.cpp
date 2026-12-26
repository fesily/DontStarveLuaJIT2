#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "FpsRenderSdk.hpp"
#include "FpsRenderSdkQuery.hpp"
#include "DstSdkDigest.hpp"
#include "FpsRenderSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" int DS_LUAJIT_set_target_fps(int fps, int tt);
extern "C" float DS_LUAJIT_get_frame_time_s();

DS_NATIVE_MODULE_DESCRIPTOR_3("fps.render", "1.0.0",
                              "FpsRenderSdk", DS_FPS_RENDER_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using ds::native_host::provide;
    return provide("DS_LUAJIT_get_frame_time_s", &DS_LUAJIT_get_frame_time_s) &&
           provide("DS_LUAJIT_set_target_fps", &DS_LUAJIT_set_target_fps);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
