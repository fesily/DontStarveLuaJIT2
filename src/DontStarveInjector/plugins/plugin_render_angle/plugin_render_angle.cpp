#include "core/PluginSdkBindings.hpp"
#include "GameOpenGl.hpp"

namespace {
int start(const ds_plugin_start_context_v1 *ctx, void *, const char **) {
    if (ctx->is_client) {
        InitGameOpenGl();
    }
    return DS_PLUGIN_STARTED;
}
}

extern "C" const char *DS_LUAJIT_get_render_backend_name();

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    return ds::plugin::sdk::provide(*sdk, "DS_LUAJIT_get_render_backend_name",
                                   &DS_LUAJIT_get_render_backend_name) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
