// plugin_debug_profiler — replace_profiler / tracy / framegc API bodies (Task 2).
#include "GameProfilerHook.hpp"

#include "config/InjectorHostConfig.hpp"
#include "DstSdk.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <frida-gum.h>
#include <spdlog/spdlog.h>
#include "util/frida_gum_interceptor.hpp"

bool tracy_active = false;

DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_replace_profiler_api() {
    static std::atomic_char replaced;
    if (replaced) {
        return 1;
    }
#if !defined(_WIN32) && !defined(__linux__)
    // macOS (and anything else): the FrameProfiler shapes are not modelled yet.
    // Not registering a definition is what keeps this an explicit "unsupported"
    // instead of a pattern that silently never matches.
    return 0;
#else
    // FrameProfiler addresses come from the base DstSDK contract. The generated
    // header is the single owner of patterns/FDE rules.
    const auto push_addr = reinterpret_cast<uintptr_t>(&dst::FrameProfiler::Push);
    const auto pop_addr = reinterpret_cast<uintptr_t>(&dst::FrameProfiler::Pop);
#ifdef __linux__
    const auto singleton_addr = reinterpret_cast<uintptr_t>(&dst::FrameProfiler::PushSingleton);
    if (!singleton_addr) {
        return 0;
    }
#endif
    if (!push_addr || !pop_addr) {
        return 0;
    }
    if (!Hook((uint8_t *) push_addr, (uint8_t *) hook_profiler_push)) {
        spdlog::error("[debug.profiler] FrameProfiler::Push hook failed");
        return 0;
    }
#ifdef __linux__
    if (!Hook((uint8_t *) singleton_addr, (uint8_t *) hook_profiler_push)) {
        std::fprintf(stderr, "[debug.profiler] fatal: push_singleton hook failed after push\n");
        std::exit(EXIT_FAILURE);
    }
#endif
    if (!Hook((uint8_t *) pop_addr, (uint8_t *) ProfilerHooker::hook_profiler_pop)) {
        std::fprintf(stderr, "[debug.profiler] fatal: pop hook failed after push\n");
        std::exit(EXIT_FAILURE);
    }
#ifdef profiler_lua_gc
    auto interceptor = InjectorCtx::instance()->GetGumInterceptor();
    static Gum::InvocationListenerProxy linstener{new Gum::InvocationListenerProfiler()};
    ds::gum::attach(interceptor, (void *) get_luajit_address("lua_gc"),
                    GUM_INVOCATION_LISTENER(linstener.cproxy), (void *) "lua_gc");
#endif
    replaced = 1;
    spdlog::info("[debug.profiler] hooks installed push={:#x} pop={:#x}",
                 static_cast<unsigned long long>(push_addr),
                 static_cast<unsigned long long>(pop_addr));
    return replaced;
#endif
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_enable_tracy(int en) {
    tracy_active = en != 0;
    spdlog::info("[debug.profiler] tracy_active={}", en);
}
