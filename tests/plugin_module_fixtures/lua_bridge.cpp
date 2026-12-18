#include "core/PluginSdkBindings.hpp"

#include <cstdio>

namespace {

double mix(const char *text, int32_t offset, float scale, double base, bool enabled) {
    return enabled ? base + (text[0] + offset) * scale : -1;
}

int start(const ds_plugin_start_context_v1 *ctx, void *, const char **detail) {
    double value = 0;
    if (!ctx->get_number(ctx->context, "ProbeValue", &value) || value != 42) {
        *detail = "expected owner-specific ProbeValue=42";
        return DS_PLUGIN_FAILED;
    }
    std::fprintf(stderr, "[probe] external native started\n");
    return DS_PLUGIN_STARTED;
}

} // namespace

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
    return provide(*sdk, "probe.native.mix", &mix) &&
           sdk->set_start(sdk->context, &start, nullptr);
}
