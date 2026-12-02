#include "GameNetwork.hpp"
#include "NetworkRpcSignatures.hpp"
#include "ProviderDesc.hpp"
#include "ctx.hpp"

namespace {

int start_network_rpc(const ds_plugin_start_context_v1 *, void *, const char **detail) {
    if (!function_relocation::init_ctx()) {
        *detail = "network.rpc: function relocation setup failed";
        return DS_PLUGIN_FAILED;
    }
    switch (GameNetWorkHookRpc4()) {
    case NetworkRpcStart::Started:
        return DS_PLUGIN_STARTED;
    case NetworkRpcStart::FailedPartial:
        *detail = "network.rpc: entity serialization hook failed after RPC4::Signal was installed";
        return DS_PLUGIN_FAILED_PARTIAL;
    case NetworkRpcStart::Failed:
        *detail = "network.rpc: hook preparation or RPC4::Signal installation failed";
        return DS_PLUGIN_FAILED;
    }
    return DS_PLUGIN_FAILED_PARTIAL;
}

} // namespace

extern "C" DS_PLUGIN_EXPORT uint32_t ds_plugin_sdk_version(void) {
    return DS_PLUGIN_SDK_VERSION;
}

extern "C" DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *registration) {
    if (!registration || !RegisterNetworkRpcHostServices(*registration)) {
        return 0;
    }
#if defined(DS_SIG_HAVE_NETWORK_RPC)
    ds::sig::ProviderV1 provider{};
    if (!ds::sig::make_provider(&ds::network_rpc::signature_provider(), &provider) ||
        !registration->add_signature_provider(registration->context, &provider)) {
        return 0;
    }
#endif
    return registration->set_start(registration->context, &start_network_rpc, nullptr);
}
