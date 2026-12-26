// Verifies that the custom ELF loader runs DT_FINI_ARRAY and DT_FINI before
// unmapping a resident module, and closes dependency handles afterwards.
#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

NATIVE_SDK_MODULE("finalizer.consumer", "1.0.0");

namespace {
struct FinalizerProbe {
    ~FinalizerProbe() {
        const char *path = std::getenv("DS_NATIVE_SDK_FINALIZER_FILE");
        if (!path || !*path) return;
        if (std::FILE *file = std::fopen(path, "ab")) {
            std::fputs("F", file);
            std::fclose(file);
        }
    }
};
FinalizerProbe g_probe;
} // namespace

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() { return true; }
extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {}
