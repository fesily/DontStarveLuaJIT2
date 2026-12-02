#include "core/PluginSdkBindings.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"
#include "plugins/plugin_core_vm/LuaEvent.hpp"
#include "GameProfilerHook.hpp"
#include "FullGcPolicy.hpp"
#include "ProfilerSignatures.hpp"

namespace {
void profiler_lua_listener(LUA_EVENT ev, lua_State *L) {
    DS_LUAJIT_profiler_lua_event_notifyer(static_cast<int>(ev), L);
}

int start(const ds_plugin_start_context_v1 *ctx, void *, const char **detail) {
    using namespace ds::core_vm;
    using ds::plugin::sdk::get;
    const auto get_context = get<GetGameLuaContextFn>(*ctx, kGetGameLuaContextService);
    const auto subscribe = get<decltype(&ds_register_lua_event_listener)>(
        *ctx, "ds_register_lua_event_listener");
    if (!get_context || !subscribe || !subscribe(&profiler_lua_listener)) {
        *detail = "debug.profiler: VM context or Lua event registration failed";
        return DS_PLUGIN_FAILED;
    }
    game_lua_context_fn_cache().store(get_context, std::memory_order_release);
    return DS_PLUGIN_STARTED;
}
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_DEBUG_PROFILER)
    if (!add_signatures(*sdk, ds::debug_profiler::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "lj_gc_fullgc_external", &ds_profiler_lj_gc_fullgc_cb) &&
           provide(*sdk, "DS_LUAJIT_disable_fullgc", &DS_LUAJIT_disable_fullgc) &&
           provide(*sdk, "DS_LUAJIT_replace_profiler_api", &DS_LUAJIT_replace_profiler_api) &&
           provide(*sdk, "DS_LUAJIT_enable_tracy", &DS_LUAJIT_enable_tracy) &&
           provide(*sdk, "DS_LUAJIT_enable_framegc", &DS_LUAJIT_enable_framegc) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
