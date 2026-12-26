// C1 fixture: a resident module with both PT_TLS and a real ELF destructor
// (DT_FINI_ARRAY). The destructor reads its thread_local value, which must
// still be valid when LoadedNativeElf::reset() runs before TLS retirement.
#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <cstdio>
#include <cstdlib>

NATIVE_SDK_MODULE("tls.finalizer.consumer", "1.0.0");

namespace {
thread_local int g_tls_finalizer_value = 7;
}

extern "C" int tls_finalizer_probe() { return g_tls_finalizer_value; }

extern "C" __attribute__((destructor)) void tls_finalizer_cleanup() {
    const char *path = std::getenv("DS_NATIVE_SDK_TLS_FINALIZER_FILE");
    if (!path || !*path) return;
    if (std::FILE *file = std::fopen(path, "ab")) {
        std::fputs(g_tls_finalizer_value == 42 ? "T42" : "BAD", file);
        std::fclose(file);
    }
}

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    g_tls_finalizer_value = 42;
    return true;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {}
