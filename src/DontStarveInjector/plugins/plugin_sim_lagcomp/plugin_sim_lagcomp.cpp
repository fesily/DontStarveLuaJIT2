#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "SimLagCompSdk.hpp"
#include "SimLagCompSdkQuery.hpp"
#include "DstSdkDigest.hpp"
#include "SimLagCompSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"

extern "C" int DS_LUAJIT_entity_get_raw_ptr(lua_State *L);
extern "C" void DS_LUAJIT_lag_comp_init(int max_slots);
extern "C" void DS_LUAJIT_lag_comp_update_snapshot(void *entity, int slot, float half_rtt);
extern "C" void DS_LUAJIT_lag_comp_apply_all();
extern "C" void DS_LUAJIT_lag_comp_restore_all();
extern "C" void DS_LUAJIT_lag_comp_clear_slot(int slot);

DS_NATIVE_MODULE_DESCRIPTOR_3("sim.lagcomp", "1.0.0",
                              "SimLagCompSdk", DS_SIM_LAG_COMP_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using namespace ds::native_host;
    using namespace ds::core_vm;
    const auto get_context = get_service<GetGameLuaContextFn>(kGetGameLuaContextService);
    if (!get_context) return false;
    game_lua_context_fn_cache().store(get_context, std::memory_order_release);
    return provide("DS_LUAJIT_entity_get_raw_ptr", &DS_LUAJIT_entity_get_raw_ptr) &&
           provide("DS_LUAJIT_lag_comp_init", &DS_LUAJIT_lag_comp_init) &&
           provide("DS_LUAJIT_lag_comp_update_snapshot", &DS_LUAJIT_lag_comp_update_snapshot) &&
           provide("DS_LUAJIT_lag_comp_apply_all", &DS_LUAJIT_lag_comp_apply_all) &&
           provide("DS_LUAJIT_lag_comp_restore_all", &DS_LUAJIT_lag_comp_restore_all) &&
           provide("DS_LUAJIT_lag_comp_clear_slot", &DS_LUAJIT_lag_comp_clear_slot);
}

NATIVE_MODULE_SHUTDOWN {
    ds::core_vm::game_lua_context_fn_cache().store(nullptr, std::memory_order_release);
    ds::native_host::clear_host();
}
