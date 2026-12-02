#include "core/PluginSdkBindings.hpp"

#include <cstdio>

namespace {
int start(const ds_plugin_start_context_v1 *, void *, const char **) {
    std::fprintf(stderr, "[plugin_dummy] dynamic plugin dummy load\n");
    return DS_PLUGIN_STARTED;
}
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    return sdk->set_start(sdk->context, &start, nullptr);
}
