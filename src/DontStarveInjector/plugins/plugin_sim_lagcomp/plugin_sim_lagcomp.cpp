#include "core/PluginSdkBindings.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"

extern "C" int DS_LUAJIT_entity_get_raw_ptr(lua_State *L);
extern "C" void DS_LUAJIT_lag_comp_init(int max_slots);
extern "C" void DS_LUAJIT_lag_comp_update_snapshot(void *entity, int slot, float half_rtt);
extern "C" void DS_LUAJIT_lag_comp_apply_all();
extern "C" void DS_LUAJIT_lag_comp_restore_all();
extern "C" void DS_LUAJIT_lag_comp_clear_slot(int slot);

namespace {
int start(const ds_plugin_start_context_v1 *ctx, void *, const char **detail) {
    using namespace ds::core_vm;
    const auto get_context = ds::plugin::sdk::get<GetGameLuaContextFn>(*ctx, kGetGameLuaContextService);
    if (!get_context) {
        *detail = "sim.lagcomp: missing VM context service";
        return DS_PLUGIN_FAILED;
    }
    game_lua_context_fn_cache().store(get_context, std::memory_order_release);
    return DS_PLUGIN_STARTED;
}
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
    return provide(*sdk, "DS_LUAJIT_entity_get_raw_ptr", &DS_LUAJIT_entity_get_raw_ptr) &&
           provide(*sdk, "DS_LUAJIT_lag_comp_init", &DS_LUAJIT_lag_comp_init) &&
           provide(*sdk, "DS_LUAJIT_lag_comp_update_snapshot", &DS_LUAJIT_lag_comp_update_snapshot) &&
           provide(*sdk, "DS_LUAJIT_lag_comp_apply_all", &DS_LUAJIT_lag_comp_apply_all) &&
           provide(*sdk, "DS_LUAJIT_lag_comp_restore_all", &DS_LUAJIT_lag_comp_restore_all) &&
           provide(*sdk, "DS_LUAJIT_lag_comp_clear_slot", &DS_LUAJIT_lag_comp_clear_slot) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
