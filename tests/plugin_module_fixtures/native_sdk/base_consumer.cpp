// Business module using only the generated base DstSDK headers. Native symbols
// stay unresolved in this ELF and are bound by the host ModuleRuntime.
#include "DstSdk.hpp"
#include "NativeModule.hpp"

NATIVE_SDK_MODULE("base.consumer", "1.0.0");

extern "C" long long native_sdk_base_tick() {
    return static_cast<long long>(dst::GetStaticTick()) +
           static_cast<long long>(dst::staticTick);
}

extern "C" const char *native_sdk_base_build_type() {
    return dst::GetBuildType();
}
