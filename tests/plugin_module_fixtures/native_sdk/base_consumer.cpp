#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <cstdint>

NATIVE_SDK_MODULE("base.consumer", "1.0.0");

extern "C" long long native_sdk_base_tick() {
    return static_cast<long long>(reinterpret_cast<uintptr_t>(&dst::CoreVm::lua_module));
}

extern "C" const char *native_sdk_base_build_type() {
    return dst::AppVersion::GetBranch(nullptr);
}
