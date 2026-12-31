#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "NetworkRpcSdk.hpp"
#include "NetworkRpcSdkQuery.hpp"
#include "DstSdkDigest.hpp"
#include "NetworkRpcSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "GameNetwork.hpp"
#include "ctx.hpp"

namespace {
void NetworkRpcDummyShutdownCleanup() {}
} // namespace

extern "C" void DS_LUAJIT_SetNextRpcInfo_C(const int *prio, const int *rel, const int *ch);
extern "C" void *DS_LUAJIT_EntityNetWorkExtension_Register(void *networkComponentLuaProxyPtr,
                                                          int64_t networkid);

DS_NATIVE_MODULE_DESCRIPTOR_3("network.rpc", "1.0.0",
                              "NetworkRpcSdk", DS_NETWORK_RPC_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using namespace ds::native_host;
    if (!function_relocation::init_ctx()) return false;
    switch (GameNetWorkHookRpc4()) {
    case NetworkRpcStart::Started:
        break;
    case NetworkRpcStart::FailedPartial:
        fail_partial("network.rpc: entity serialization hook failed after RPC4::Signal was installed");
        return false;
    case NetworkRpcStart::Failed:
    default:
        set_error("network.rpc: hook preparation or RPC4::Signal installation failed");
        return false;
    }
    return provide("network.rpc.register_entity", &DS_LUAJIT_EntityNetWorkExtension_Register) &&
           provide("network.rpc.set_next_info", &DS_LUAJIT_SetNextRpcInfo_C);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
