#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"
#include "plugins/plugin_core_vm/LuaEvent.hpp"
#include "GameProfilerHook.hpp"
#include "FullGcPolicy.hpp"

namespace {
void profiler_lua_listener(LUA_EVENT ev, lua_State *L) {
    DS_LUAJIT_profiler_lua_event_notifyer(static_cast<int>(ev), L);
}
} // namespace

DS_NATIVE_MODULE_DESCRIPTOR_2("debug.profiler", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using namespace ds::native_host;
    using namespace ds::core_vm;
    const auto get_context = get_service<GetGameLuaContextFn>(kGetGameLuaContextService);
    const auto subscribe = get_service<decltype(&ds_register_lua_event_listener)>(
        "ds_register_lua_event_listener");
    if (!get_context || !subscribe || !subscribe(&profiler_lua_listener)) return false;
    game_lua_context_fn_cache().store(get_context, std::memory_order_release);
    return provide("lj_gc_fullgc_external", &ds_profiler_lj_gc_fullgc_cb) &&
           provide("DS_LUAJIT_disable_fullgc", &DS_LUAJIT_disable_fullgc) &&
           provide("DS_LUAJIT_replace_profiler_api", &DS_LUAJIT_replace_profiler_api) &&
           provide("DS_LUAJIT_enable_tracy", &DS_LUAJIT_enable_tracy) &&
           provide("DS_LUAJIT_enable_framegc", &DS_LUAJIT_enable_framegc);
}

NATIVE_MODULE_SHUTDOWN {
    ds::core_vm::game_lua_context_fn_cache().store(nullptr, std::memory_order_release);
    ds::native_host::clear_host();
}
