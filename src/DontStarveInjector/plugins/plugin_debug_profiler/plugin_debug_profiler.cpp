// plugin_debug_profiler — dynamic EarlyNative face of debug.profiler
// Lua face: plugins/plugin_debug_profiler/ (modinfo + modmain; profiler + GC policy).
// Native: GameProfilerHook / Tracy / FrameGC / FullGC ownership.
// AlwaysOn native so trampolines find exports when DLL is staged; Lua gates work.
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"
#include "core/GameInjectorLuaBind.hpp"
#include "core/PluginTypes.hpp"
#include "core/PluginServices.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"
#include "plugins/plugin_core_vm/LuaEvent.hpp"
#include "config/ConfigSchema.hpp"
#include "GameProfilerHook.hpp"
#include "FullGcPolicy.hpp"
#include "ProfilerSignatures.hpp"
#include "core/SignatureProviderRegistration.hpp"

#include <cstdio>

namespace {

using namespace ds::plugin;

void profiler_lua_listener(LUA_EVENT ev, lua_State *L);

struct DebugProfilerPlugin final : IPlugin {

    void load(PluginContext &ctx) override {
        // Soft DI: cache GameLuaContext when core.vm present; hot paths use cache/lookup.
        if (ds::core_vm::BindGameLuaContextService(&ctx)) {
            std::fprintf(stderr, "[plugin_debug_profiler] load debug.profiler (GameLuaContext bound)\n");
        } else {
            std::fprintf(stderr, "[plugin_debug_profiler] load debug.profiler (no core.vm service)\n");
        }
        using RegFn = bool (*)(void (*)(LUA_EVENT, lua_State *));
        auto it = ctx.services.find("ds_register_lua_event_listener");
        if (it != ctx.services.end() && it->second) {
            auto *reg = reinterpret_cast<RegFn>(it->second);
            if (reg(&profiler_lua_listener)) {
                std::fprintf(stderr, "[plugin_debug_profiler] lua_event listener registered\n");
            }
        }
    }

    void unload(PluginContext &) override {
        // Sticky for process lifetime.
    }
};

DebugProfilerPlugin g_plugin;

// Bridge typed LUA_EVENT bus → existing profiler notifyer export.
void profiler_lua_listener(LUA_EVENT ev, lua_State *L) {
    DS_LUAJIT_profiler_lua_event_notifyer(static_cast<int>(ev), L);
}

} // namespace

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION;
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host) {
    if (!host) {
        return false;
    }
    // Host service table + lua_event bus — no L0 hardcode of this DLL.
    // Declarations come from FullGcPolicy.hpp / GameProfilerHook.hpp / ProfilerApi.cpp.
        // core.vm gameio forwards fullgc here (typed service). The service *key* keeps the
        // "lj_gc_fullgc_external" name; the C symbol must not, or it interposes LuaJIT's
        // same-named data variable and crashes every full GC (see FullGcPolicy.hpp).
    (void) host->register_service("lj_gc_fullgc_external", &ds_profiler_lj_gc_fullgc_cb);
    (void) host->register_game_injector_export("DS_LUAJIT_disable_fullgc", &DS_LUAJIT_disable_fullgc);
    (void) host->register_game_injector_export("DS_LUAJIT_replace_profiler_api", &DS_LUAJIT_replace_profiler_api);
    (void) host->register_game_injector_export("DS_LUAJIT_enable_tracy", &DS_LUAJIT_enable_tracy);
    (void) host->register_game_injector_export("DS_LUAJIT_enable_framegc", &DS_LUAJIT_enable_framegc);
    // Fixed signatures (FrameProfiler::Push/Pop + Linux singleton wrapper).
    // Registration is staged and published only because this init returns true.
#if defined(DS_SIG_HAVE_DEBUG_PROFILER)
    (void) ds::sig::register_provider_with_host(host, ds::debug_profiler::signature_provider(),
                                               "plugin_debug_profiler");
#endif
    host->register_plugin(&g_plugin);
    std::fprintf(stderr, "[plugin_debug_profiler] module init registered debug.profiler\n");
    return true;
}
