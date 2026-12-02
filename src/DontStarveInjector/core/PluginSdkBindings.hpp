#pragma once

#include "PluginSdkInvoke.hpp"
#include "PluginSdk.h"
#include "ProviderDesc.hpp"

namespace ds::plugin::sdk {

inline bool add_signatures(const ds_plugin_registration_v1 &sdk,
                           const ds::sig::ProviderDesc &description) {
    ds::sig::ProviderV1 provider{};
    return ds::sig::make_provider(&description, &provider) &&
           sdk.add_signature_provider(sdk.context, &provider);
}

inline int start_ready(const ds_plugin_start_context_v1 *, void *, const char **) {
    return DS_PLUGIN_STARTED;
}

} // namespace ds::plugin::sdk

extern "C" DS_PLUGIN_EXPORT uint32_t ds_plugin_sdk_version(void) {
    return DS_PLUGIN_SDK_VERSION;
}
