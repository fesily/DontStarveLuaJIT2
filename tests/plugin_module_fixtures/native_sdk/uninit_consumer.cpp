// Constructor/destructor fixture for B8: the build post-step marks its
// executable PT_LOAD writable (W+X), so load_native_elf maps the image but
// backend.link fails in protect_native_elf before DT_INIT_ARRAY runs. reset()
// must not call the destructor of an uninitialized image.
#include "NativeModule.hpp"
#include "DstSdkDigest.hpp"

#include <cstdio>
#include <cstdlib>

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> record;
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("uninit.consumer", "1.0.0", native_sdk::module::Startup::DEFAULT),
    native_sdk::module::contract("DstSDK", DST_SDK_CONTRACT_DIGEST)};

namespace {
void write_uninit_marker(const char *text) {
    const char *path = std::getenv("DS_NATIVE_SDK_UNINIT_FILE");
    if (!path || !*path) return;
    if (std::FILE *file = std::fopen(path, "ab")) {
        std::fputs(text, file);
        std::fclose(file);
    }
}
} // namespace

// Compiler-emitted DT_FINI_ARRAY entry (does not depend on a constructor having
// run and registered an atexit hook). If reset() ignored initialized, unmap of
// a link-failed W+X image would execute this destructor and write "D".
extern "C" __attribute__((destructor)) void uninit_cleanup() {
    write_uninit_marker("D");
}

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() { return true; }
extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {}
