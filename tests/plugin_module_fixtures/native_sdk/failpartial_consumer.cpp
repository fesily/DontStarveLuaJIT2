// Module that requests fatal partial status and throws during initialization:
// the host must still terminate with the FailPartial contract rather than
// downgrading the exception to an ordinary module failure.
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"

#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

#include <stdexcept>

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> records[2];
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("failpartial.consumer", "1.0.0", native_sdk::module::Startup::DEFAULT),
    {native_sdk::module::contract("DstSDK", DST_SDK_CONTRACT_DIGEST),
     native_sdk::module::contract("InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST)}};

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    auto *host = ds::native_host::bind_host();
    if (!host) return false;
    host->FailPartial("fixture fatal partial before throw");
    throw std::runtime_error("fixture throw after FailPartial");
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {
    ds::native_host::clear_host();
}
