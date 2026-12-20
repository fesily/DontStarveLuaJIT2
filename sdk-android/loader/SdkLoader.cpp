#include "ModuleLoader.hpp"

#include <cstdio>

__attribute__((constructor)) static void dst_sdk_android_loader_start() {
    const bool ok = native_sdk::host::start_loader();
    std::fprintf(stderr, "[dst-sdk-android] startup %s\n", ok ? "ok" : "incomplete");
}

__attribute__((destructor)) static void dst_sdk_android_loader_stop() {
    native_sdk::host::shutdown_loader();
}
