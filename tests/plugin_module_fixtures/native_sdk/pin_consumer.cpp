// C2 fixture: consumer A keeps a live worker thread with its own synthetic TLS
// block while the host is destroyed, and later calls a strongly imported
// independent provider B (TestExt::Multiply) from that worker. The host must
// pin B as part of A's dependency closure so the worker does not jump into an
// unmapped provider image.
#include "TestExt.hpp"
#include "NativeModule.hpp"

#include <atomic>
#include <thread>

NATIVE_SDK_MODULE("pin.consumer", "1.0.0");

namespace {
thread_local int g_pin_worker_tls = 5;
std::atomic<bool> g_pin_release{false};
std::atomic<bool> g_pin_worker_ready{false};
std::atomic<bool> g_pin_worker_tls_ok{false};
int g_pin_worker_result = -1;
std::thread g_pin_worker;
} // namespace

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    g_pin_worker = std::thread([] {
        g_pin_worker_tls = 77;
        g_pin_worker_tls_ok.store(g_pin_worker_tls == 77, std::memory_order_release);
        g_pin_worker_ready.store(true, std::memory_order_release);
        while (!g_pin_release.load(std::memory_order_acquire)) std::this_thread::yield();
        const int value = TestExt::Multiply(6, 7);
        g_pin_worker_result = g_pin_worker_tls == 77 ? value : -2;
    });
    while (!g_pin_worker_ready.load(std::memory_order_acquire)) std::this_thread::yield();
    return g_pin_worker_tls_ok.load(std::memory_order_acquire);
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {}

extern "C" int pin_consumer_release_and_wait() {
    g_pin_release.store(true, std::memory_order_release);
    if (g_pin_worker.joinable()) g_pin_worker.join();
    return g_pin_worker_result;
}
