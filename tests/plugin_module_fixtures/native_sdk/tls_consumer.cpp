// ABI fixture for NativeElfLoader: own PT_TLS, external libstdc++ TLS
// (std::call_once), and a C++ throw/catch that depends on .eh_frame.
#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <mutex>
#include <stdexcept>
#include <thread>

NATIVE_SDK_MODULE("tls.consumer", "1.0.0");

namespace {
thread_local int tls_counter = 41;
thread_local int tls_marker = 5;
std::once_flag once_flag;
int once_value = 0;
bool caught = false;
} // namespace

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    std::call_once(once_flag, [] { once_value = 1; });
    tls_counter = 42;
    tls_marker = 7;
    bool child_ok = false;
    std::thread child([&] {
        const bool fresh = tls_counter == 41 && tls_marker == 5;
        tls_counter = 100;
        tls_marker = 200;
        std::call_once(once_flag, [] { once_value = 2; });
        child_ok = fresh && tls_counter == 100 && tls_marker == 200 && once_value == 1;
    });
    child.join();
    if (!child_ok || tls_counter != 42 || tls_marker != 7 || once_value != 1) return false;
    try {
        throw std::runtime_error("tls fixture throw");
    } catch (const std::runtime_error &) {
        caught = true;
    }
    return once_value == 1 && tls_counter == 42 && caught;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() { tls_counter = 0; }

extern "C" int native_sdk_tls_probe() { return tls_counter; }
