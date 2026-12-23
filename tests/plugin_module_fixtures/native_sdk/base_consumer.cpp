#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <cstdint>

NATIVE_SDK_MODULE("base.consumer", "1.0.0");

extern "C" long long native_sdk_base_tick() {
    return static_cast<long long>(
        reinterpret_cast<uintptr_t>(dst::address_of(dst::symbols::CoreVm_lua_module)));
}
 
extern "C" const char *native_sdk_base_build_type() {
    using BuildTypeFn = const char *(*)(void *);
    BuildTypeFn volatile build_type =
        reinterpret_cast<BuildTypeFn>(dst::address_of(dst::symbols::CoreVm_build_type));
    if (!build_type) return nullptr;
    return build_type(nullptr);
}
