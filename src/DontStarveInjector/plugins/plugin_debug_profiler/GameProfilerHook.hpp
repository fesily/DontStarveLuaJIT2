#pragma once
// plugin_debug_profiler — Tracy / FrameGC / profiler push-pop hooks + FullGC policy (Task 3).
#include "FullGcPolicy.hpp"
#include "config/InjectorHostConfig.hpp"
#include "InjectorHostSupport.hpp"
#include "util/inlinehook.hpp"
#include "GameLua.hpp"
#include <lj_arch.h>
#include "plugins/plugin_core_vm/LuaEvent.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#else
#include <dlfcn.h>
#endif
#include <frida-gum.h>
#include <list>
#include <string>
#include <filesystem>
#include <atomic>
#include <unordered_map>
#include <mutex>
#include <thread>
#include <chrono>
#include <cstring>
#include <lua.hpp>
#include <spdlog/spdlog.h>
#ifndef DISABLE_TRACY_FUTURE
#include <tracy/TracyC.h>
#include <tracy/Tracy.hpp>
#else
#define ___tracy_emit_frame_mark(...) 0
#define ___tracy_alloc_srcloc_name(...) 0
#define ___tracy_emit_zone_begin_alloc(...) 0
#define ___tracy_emit_zone_end(...) 0
typedef uint32_t TracyCZoneCtx;
#define ZoneScopedN(...) 0
#endif
#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <unistd.h>
#include <pthread.h>
#endif

static uint64_t get_time_ns() {
    auto now = std::chrono::high_resolution_clock::now();
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
}

struct Profiler {
    std::list<TracyCZoneCtx> ctx;
    uint64_t start_time_ns = 0;
    int stack = 0;
    lua_State *L = nullptr;
};
inline thread_local Profiler profiler;

// FullGC deferred counters live in FullGcPolicy (same DLL).
// Resolve lua_gc once from the active lua51 module — no core.vm ptr exports.
static int (*ResolveLuaGcFunc())(void *L, int, int) {
    using LuaGc = int (*)(void *, int, int);
    static LuaGc cached = nullptr;
    static bool resolved = false;
    if (resolved) {
        return cached;
    }
    resolved = true;

    GumModule *mod = nullptr;
    if (auto *ctx = ds::core_vm::TryGetGameLuaContext()) {
        auto name = ctx->GetLibraryName();
        if (!name.empty() && name != "<Game>") {
            mod = gum_process_find_module_by_name(name.c_str());
        }
    }
    if (!mod) {
        // Fallbacks: common LuaJIT / lua51 module basenames used by core.vm.
        static const char *const kCandidates[] = {
            "lua51DS",
            "lua51DS_gengc",
            "lua51Original",
            "lua51",
            "liblua51DS.so",
            "liblua51DS_gengc.so",
            "liblua51Original.so",
            "liblua51.so",
        };
        for (const char *cand : kCandidates) {
            mod = gum_process_find_module_by_name(cand);
            if (mod) {
                break;
            }
        }
    }
    if (mod) {
        cached = reinterpret_cast<LuaGc>(gum_module_find_export_by_name(mod, "lua_gc"));
    }
    return cached;
}

inline std::atomic<int> frame_gc_time_ns{0};
inline std::atomic<bool> enable_frame_gc{false};
// Defined in ProfilerApi.cpp (non-static so enable_tracy can set it).
extern bool tracy_active;

// Injector export — avoid importing mutable frame_time_s across DLL boundary.

DONTSTARVEINJECTOR_GAME_API inline bool DS_LUAJIT_enable_framegc(bool enable) {
    if (auto *ctx = ds::core_vm::TryGetGameLuaContext()) {
        if (ctx->luaType == GameLuaType::jit_gen) {
            enable_frame_gc.store(false, std::memory_order_release);
            frame_gc_time_ns.store(0, std::memory_order_release);
            return false;
        }
    }
    if (enable) {
        using Fn = float (*)(void);
        auto *fn = ds::native_host::get_service<Fn>("DS_LUAJIT_get_frame_time_s");
        float ft = fn ? fn() : (1.0f / 30.0f);
        frame_gc_time_ns.store(static_cast<int>(ft * 1e9f), std::memory_order_release);
        enable_frame_gc.store(true, std::memory_order_release);
    } else {
        enable_frame_gc.store(false, std::memory_order_release);
        frame_gc_time_ns.store(0, std::memory_order_release);
    }
    int budget_ns = frame_gc_time_ns.load(std::memory_order_acquire);
    bool enabled = enable_frame_gc.load(std::memory_order_acquire);
    spdlog::info("[debug.profiler] framegc={} frame_time_ns={}", enabled, budget_ns);
    return enabled;
}

inline thread_local std::string thread_name;
static void set_thread_name(uint32_t /*thread_id*/, const char *name) {
    thread_name = name;
#ifdef _WIN32
    SetThreadDescription(GetCurrentThread(), std::filesystem::path{thread_name}.c_str());
#elif defined(__linux__)
    pthread_setname_np(pthread_self(), thread_name.c_str());
#else
    pthread_setname_np(thread_name.c_str());
#endif
}

static int64_t hook_profiler_push(void * /*self*/, const char *zone, const char *source, int line) {
    using namespace std::literals;
    bool is_connected = tracy_active;
    auto &p = profiler;
    if ("Update"sv == zone) {
        int frame_budget_ns = enable_frame_gc.load(std::memory_order_acquire)
                                  ? frame_gc_time_ns.load(std::memory_order_acquire)
                                  : 0;
        if (frame_budget_ns > 0 || ds::profiler::fullgc_deferred_get()) {
            static struct {
                std::atomic_bool vaild;
                std::mutex mtx;
                std::unordered_map<std::thread::id, int> count_map;
            } thread_id_count;
            if (!thread_id_count.vaild.load(std::memory_order_relaxed)) {
                auto tid = std::this_thread::get_id();
                std::unique_lock<std::mutex> lock(thread_id_count.mtx);
                auto &count = thread_id_count.count_map[tid];
                lock.unlock();
                count++;
                bool except = false;
                if (count >= 600 &&
                    thread_id_count.vaild.compare_exchange_strong(except, true, std::memory_order_relaxed)) {
                    set_thread_name(0, "SimUpdateThread");
                    spdlog::info("[debug.profiler] FrameGC update thread identified after 600 Update calls");
                    thread_id_count.vaild.store(true, std::memory_order_relaxed);
                }
            }

            if (thread_name == "SimUpdateThread"sv) {
                p.start_time_ns = get_time_ns();
            }
        }
        if (is_connected) {
            ___tracy_emit_frame_mark(0);
        }
    }
    p.stack++;
    if (!is_connected) {
        return 0;
    }
    auto v = ___tracy_alloc_srcloc_name(line, source, strlen(source), 0, 0, zone, strlen(zone), 0);
    if (v) {
        auto k = ___tracy_emit_zone_begin_alloc(v, tracy_active);
        p.ctx.emplace_back(k);
    }
    return 0;
}

struct ProfilerHooker {

    static int64_t hook_profiler_pop(void * /*self*/) {
        auto &p = profiler;
        --p.stack;
        if (p.stack < 0) {
            p.stack = 0;
        } else if (p.stack == 0 && p.start_time_ns && thread_name == "SimUpdateThread") {
            lua_State *gc_lua = p.L;
            auto *gctx = ds::core_vm::TryGetGameLuaContext();
            if (!gc_lua && gctx) {
                gc_lua = gctx->luaState;
            }
            if (gc_lua) {
                /*
                    Performce one update time range
                    < 20ms: good
                    < 33ms: normal
                    >= 33ms: bad
                */
                constexpr int frame_max_time_ns = 33 * 1e6;
                constexpr int frame_good_max_time_ns = 20 * 1e6;
                auto now = get_time_ns();
                auto used_time = int(now - p.start_time_ns);
                int frame_budget_ns = enable_frame_gc.load(std::memory_order_acquire)
                                          ? frame_gc_time_ns.load(std::memory_order_acquire)
                                          : 0;
                int left_time_ns = frame_budget_ns - used_time;
                if (used_time > frame_max_time_ns) {
                    left_time_ns = 0;
                } else if (left_time_ns > frame_good_max_time_ns && ds::profiler::fullgc_deferred_get() == 0) {
                    left_time_ns = 0;
                }
                p.start_time_ns = 0;
                if (left_time_ns > 0) {
                    TryDoGC(gc_lua, left_time_ns, now);
                }
            } else {
                p.start_time_ns = 0;
            }
        } else if (p.stack == 0 && p.start_time_ns) {
            p.start_time_ns = 0;
        }
        if (!tracy_active) {
            return 0;
        }
        if (!profiler.ctx.empty()) {
            auto k = p.ctx.back();
            p.ctx.pop_back();
            ___tracy_emit_zone_end(k);
        }
        return 0;
    }

    static void TryDoGC(void *L, int left_time, uint64_t now) {
        auto *gctx = ds::core_vm::TryGetGameLuaContext();
        if (!gctx) {
            return;
        }
        auto luatype = gctx->luaType;
        if (luatype == GameLuaType::jit_gen) {
            return;
        }
        ZoneScopedN("frame gc");
        static std::atomic_bool s_gc_exec_logged{false};
        switch (luatype) {
        case GameLuaType::jit: {
            auto *gc = ResolveLuaGcFunc();
            if (!gc) {
                return;
            }
            int r_step = gc(L, LUA_GCSTEPTIME, int(left_time * 0.8f));
            int r_step2 = gc(L, LUA_GCSTEP2, 0);
            static int lua_gccycle_count = 0;
            int lua_gccycle = gc(L, LUA_GCCYCLE, 0);
            if (!s_gc_exec_logged.exchange(true, std::memory_order_relaxed)) {
                spdlog::info("[debug.profiler] FrameGC step executed luatype={} left_ns={} lua_gc=1 r_step={} r_step2={} cycle={}",
                             static_cast<int>(luatype), left_time, r_step, r_step2, lua_gccycle);
            }
            if (lua_gccycle_count != lua_gccycle) {
                lua_gccycle_count = lua_gccycle;
                ds::profiler::fullgc_deferred_inc();
                if (ds::profiler::fullgc_deferred_get() > 2) {
                    ds::profiler::fullgc_deferred_set(0); /* 两个周期完成，退出延迟模式 */
                }
            }
            break;
        }
        case GameLuaType::game:
            // nothing to do
            break;
        default: {
            auto *gc = ResolveLuaGcFunc();
            if (!gc) {
                return;
            }
            now += left_time;
            int gc_calls = 0;
            do {
                gc(L, LUA_GCSTEP, 0);
                ++gc_calls;
            } while (get_time_ns() < now);
            if (!s_gc_exec_logged.exchange(true, std::memory_order_relaxed)) {
                spdlog::info("[debug.profiler] FrameGC step executed luatype={} left_ns={} lua_gc=1 gc_calls={}",
                             static_cast<int>(luatype), left_time, gc_calls);
            }
            break;
        }
        }
    }
};

// LUA_EVENT fan-out lives in plugin_core_vm; this is the profiler listener body.
DONTSTARVEINJECTOR_GAME_API inline void DS_LUAJIT_profiler_lua_event_notifyer(int ev, lua_State *L) {
    switch (static_cast<LUA_EVENT>(ev)) {
    case LUA_EVENT::new_state:
        profiler.L = nullptr;
        break;
    case LUA_EVENT::close_state:
        profiler.L = nullptr;
        return;
    case LUA_EVENT::call_lua_gc:
        profiler.L = profiler.start_time_ns ? L : nullptr;
        break;
    }
}

// Defined in ProfilerApi.cpp
DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_replace_profiler_api();
DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_enable_tracy(int en);

