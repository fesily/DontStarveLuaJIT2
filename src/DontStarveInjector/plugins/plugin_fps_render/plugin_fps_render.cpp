#include "core/PluginSdkBindings.hpp"
#include "FpsSignatures.hpp"

extern "C" int DS_LUAJIT_set_target_fps(int fps, int tt);
extern "C" float DS_LUAJIT_get_frame_time_s();

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_FPS_RENDER)
    if (!add_signatures(*sdk, ds::fps_render::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_get_frame_time_s", &DS_LUAJIT_get_frame_time_s) &&
           provide(*sdk, "DS_LUAJIT_set_target_fps", &DS_LUAJIT_set_target_fps) &&
           sdk->set_start(sdk->context, &start_ready, nullptr);
}
