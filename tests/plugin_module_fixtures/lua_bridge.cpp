#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"

#include <cstdio>

namespace {

double mix(const char *text, int32_t offset, float scale, double base, bool enabled) {
    return enabled ? base + (text[0] + offset) * scale : -1;
}

} // namespace

DS_NATIVE_MODULE_DESCRIPTOR_2("probe.native", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    double value = 0;
    if (!ds::native_host::get_number("ProbeValue", &value) || value != 42) {
        ds::native_host::set_error("expected owner-specific ProbeValue=42");
        return false;
    }
    if (!ds::native_host::provide("probe.native.mix", &mix)) return false;
    std::fprintf(stderr, "[probe] external native started\n");
    return true;
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
