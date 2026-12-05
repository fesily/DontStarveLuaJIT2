#include "core/PluginSdkBindings.hpp"
#include "VbpoolSignatures.hpp"
#include "ctx.hpp"

extern "C" void DS_LUAJIT_set_vbpool_enabled(bool enable);

namespace {
int start(const ds_plugin_start_context_v1 *ctx, void *, const char **detail) {
    if (ctx->is_client) {
        if (!function_relocation::init_ctx()) {
            *detail = "render.vbpool: function relocation setup failed";
            return DS_PLUGIN_FAILED;
        }
        DS_LUAJIT_set_vbpool_enabled(true);
    }
    return DS_PLUGIN_STARTED;
}
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
#if defined(DS_SIG_HAVE_RENDER_VBPOOL)
    if (!add_signatures(*sdk, ds::render_vbpool::signature_provider())) {
        return 0;
    }
#endif
    return provide(*sdk, "DS_LUAJIT_set_vbpool_enabled", &DS_LUAJIT_set_vbpool_enabled) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
