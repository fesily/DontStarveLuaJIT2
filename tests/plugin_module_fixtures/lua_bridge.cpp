#include "core/PluginSdkBindings.hpp"

namespace {

double mix(const char *text, int32_t offset, float scale, double base, bool enabled) {
    return enabled ? base + (text[0] + offset) * scale : -1;
}

} // namespace

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    using namespace ds::plugin::sdk;
    return provide(*sdk, "probe.native.mix", &mix) &&
           sdk->set_start(sdk->context, &start_ready, nullptr);
}
