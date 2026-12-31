// Module that publishes a service and then fails: the host must discard the
// staged publication and never expose it to later modules.
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"

#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

#include <cstring>

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> records[2];
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("rollback.consumer", "1.0.0", native_sdk::module::Startup::DEFAULT),
    {native_sdk::module::contract("DstSDK", DST_SDK_CONTRACT_DIGEST),
     native_sdk::module::contract("InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST)}};

static int staged_fn(int value) { return value + 1; }
static int g_shutdown_calls = 0;

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    if (!ds::native_host::bind_host()) return false;
    const unsigned char types[2] = {3, 3};
    (void)ds::native_host::provide("staged.service", staged_fn);
    (void)types;
    return false;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {
    ++g_shutdown_calls;
    ds::native_host::clear_host();
}

extern "C" int rollback_shutdown_calls() { return g_shutdown_calls; }
