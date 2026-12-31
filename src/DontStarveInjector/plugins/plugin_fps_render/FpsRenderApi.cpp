// plugin_fps_render — thin business facade over the FpsRenderSdk provider.
#include "FpsRenderSdk.hpp"
#include "config/InjectorHostConfig.hpp"
#include "InjectorHostSupport.hpp"

DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_set_target_fps(int fps, int tt) {
    auto *sdk = FpsRenderSdk::GetFpsRender();
    if (!sdk) return -1;
    return sdk->SetTargetFps(fps, tt, ds::native_host::is_client());
}

DONTSTARVEINJECTOR_GAME_API float DS_LUAJIT_get_frame_time_s() {
    auto *sdk = FpsRenderSdk::GetFpsRender();
    return sdk ? sdk->GetFrameTimeSeconds() : (1.0f / 30.0f);
}
