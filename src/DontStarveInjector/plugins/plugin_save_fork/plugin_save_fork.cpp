#include "core/PluginSdkBindings.hpp"

extern "C" const char *DS_LUAJIT_fork_save();
extern "C" void DS_LUAJIT_fork_save_exit();
extern "C" void DS_LUAJIT_fork_save_cleanup();
extern "C" void DS_LUAJIT_fork_save_wait();
extern "C" const char *DS_LUAJIT_fork_save_poll();

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
    return provide(*sdk, "DS_LUAJIT_fork_save", &DS_LUAJIT_fork_save) &&
           provide(*sdk, "DS_LUAJIT_fork_save_exit", &DS_LUAJIT_fork_save_exit) &&
           provide(*sdk, "DS_LUAJIT_fork_save_cleanup", &DS_LUAJIT_fork_save_cleanup) &&
           provide(*sdk, "DS_LUAJIT_fork_save_wait", &DS_LUAJIT_fork_save_wait) &&
           provide(*sdk, "DS_LUAJIT_fork_save_poll", &DS_LUAJIT_fork_save_poll) &&
           sdk->set_start(sdk->context, &start_ready, nullptr);
}
