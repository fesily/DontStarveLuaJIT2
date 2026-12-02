// plugin_render_shadow — dynamic EarlyNative face of render.shadow
#include "gum_plugin_export.hpp"
#include "ShadowSignatures.hpp"
#include "core/PluginSdkBindings.hpp"
#include "config/ConfigSource.hpp"
#include "ShadowOptionKeys.hpp"
#include "GenerateVBHook.hpp"
#include "SunModel.hpp"
#include "SilhouetteBatch.hpp"
#include "AnimDrawHook.hpp"

#include "core/PluginServices.hpp"
#include "ctx.hpp"

#ifdef _WIN32
#include "util/engine_gles.hpp"
#endif

#include <cstdio>

#include <spdlog/spdlog.h>

extern "C" void DS_LUAJIT_shadow_set_enabled(bool enable);
extern "C" void DS_LUAJIT_shadow_set_ellipse(int on);
extern "C" void DS_LUAJIT_shadow_set_world(int phase_id, int timeinphase_centi, int time_centi,
                                           int flags);
extern "C" void DS_LUAJIT_shadow_set_length_boost(double boost);
extern "C" void DS_LUAJIT_shadow_set_hemisphere(int northern);
extern "C" void DS_LUAJIT_shadow_set_silhouette(int on);

namespace {

int start(const ds_plugin_start_context_v1 *, void *, const char **detail) {
    if (!function_relocation::init_ctx()) {
        *detail = "render.shadow: function relocation setup failed";
        return DS_PLUGIN_FAILED;
    }
    return DS_PLUGIN_STARTED;
}

} // namespace

extern "C" void DS_LUAJIT_shadow_set_enabled(bool enable) {
    ds::shadow::SetSunDriveEnabled(enable);
    std::fprintf(stderr, "[plugin_render_shadow] set_enabled=%d installed=%d\n", enable ? 1 : 0,
                 ds::shadow::IsHookInstalled() ? 1 : 0);
}

extern "C" void DS_LUAJIT_shadow_set_ellipse(int on) {
    ds::shadow::SetEllipseEnabled(on != 0);
    std::fprintf(stderr, "[plugin_render_shadow] set_ellipse=%d\n", on != 0 ? 1 : 0);
}

extern "C" void DS_LUAJIT_shadow_set_world(int phase_id, int timeinphase_centi, int time_centi,
                                           int flags) {
    auto clamp_centi = [](int v) {
        if (v < 0) {
            return 0;
        }
        if (v > 10000) {
            return 10000;
        }
        return v;
    };
    ds::shadow::SunInput in{};
    if (phase_id == 0) {
        in.phase = ds::shadow::Phase::Day;
    } else if (phase_id == 1) {
        in.phase = ds::shadow::Phase::Dusk;
    } else {
        in.phase = ds::shadow::Phase::Night;
    }
    in.timeinphase = static_cast<float>(clamp_centi(timeinphase_centi)) / 10000.f;
    in.time = static_cast<float>(clamp_centi(time_centi)) / 10000.f;
    in.moonlit = (flags & 1) != 0;
    if (flags & 2) {
        in.season = ds::shadow::Season::Winter;
    } else if (flags & 4) {
        in.season = ds::shadow::Season::Summer;
    }
    in.wet = (flags & 8) != 0;
    in.length_boost = ds::shadow::LengthBoost();
    in.northern = ds::shadow::IsNorthernHemisphere();
    ds::shadow::Publish(ds::shadow::Evaluate(in));
}

extern "C" void DS_LUAJIT_shadow_set_length_boost(double boost) {
    ds::shadow::SetLengthBoost(static_cast<float>(boost));
}

extern "C" void DS_LUAJIT_shadow_set_hemisphere(int northern) {
    ds::shadow::SetNorthernHemisphere(northern != 0);
}

extern "C" void DS_LUAJIT_shadow_set_silhouette(int on) {
  ds::shadow::SetSilhouetteEnabled(on != 0);
  if (on != 0) {
    // Collect/flush only. Ellipse off is DS_LUAJIT_shadow_set_ellipse(0).
    if (!ds::shadow::InstallGenerateVBHook() || !ds::shadow::IsHookInstalled()) {
      ds::shadow::SetSilhouetteHealthy(false);
    } else {
      (void) ds::shadow::InstallSilhouetteHooks();
    }
#ifdef _WIN32
    // Silhouette GL entry points resolve against the engine's own IAT slots;
    // log which module currently owns them (ds_* sideload vs game-resident).
    const engine_gles::LiveModuleInfo live = engine_gles::LiveModule();
    spdlog::info("[render.shadow] silhouette live GL module={}", live.owner);
#endif
  } else {
    ds::shadow::ClearSilhouetted();
  }
  std::fprintf(stderr, "[plugin_render_shadow] set_silhouette=%d healthy=%d gvb=%d\n",
               on != 0, ds::shadow::IsSilhouetteHealthy() ? 1 : 0,
               ds::shadow::IsHookInstalled() ? 1 : 0);
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_RENDER_SHADOW)
    if (!add_signatures(*sdk, ds::shadow::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_shadow_set_enabled", &DS_LUAJIT_shadow_set_enabled) &&
           provide(*sdk, "DS_LUAJIT_shadow_set_ellipse", &DS_LUAJIT_shadow_set_ellipse) &&
           provide(*sdk, "DS_LUAJIT_shadow_set_world", &DS_LUAJIT_shadow_set_world) &&
           provide(*sdk, "DS_LUAJIT_shadow_set_length_boost", &DS_LUAJIT_shadow_set_length_boost) &&
           provide(*sdk, "DS_LUAJIT_shadow_set_hemisphere", &DS_LUAJIT_shadow_set_hemisphere) &&
           provide(*sdk, "DS_LUAJIT_shadow_set_silhouette", &DS_LUAJIT_shadow_set_silhouette) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
