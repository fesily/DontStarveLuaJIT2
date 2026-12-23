// Business module consuming DstSDK native symbols and the typed host
// InjectorHost extension through native_sdk::query<IInjectorHost>().
#include "DstSdk.hpp"
#include "InjectorHostQuery.hpp"
#include "NativeModule.hpp"

#include <cstdint>

#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

#include <cstring>

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> records[2];
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("host.consumer", "1.0.0", native_sdk::module::Startup::DEFAULT),
    {native_sdk::module::contract("DstSDK", DST_SDK_CONTRACT_DIGEST),
     native_sdk::module::contract("InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST)}};

static long long g_tick;

static int test_service_fn(int value) { return value + 1; }

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    auto *host = native_sdk::query<InjectorHost::IInjectorHost>();
    if (!host || !host->IsClient()) return false;
    bool flag = false;
    double rate = 0.0;
    if (!host->GetBool("flag", &flag) || !flag) return false;
    if (!host->GetNumber("rate", &rate) || rate != 2.5) return false;
    const char *name = host->GetString("name");
    if (!name || std::strcmp(name, "native-sdk") != 0) return false;
    host->Log(1, "host consumer init");
    const unsigned char types[2] = {3, 3}; // GiType::I32 return, I32 arg
    if (!host->PublishService("test.service", types, 2,
                              reinterpret_cast<void *>(&test_service_fn), nullptr))
        return false;
    const unsigned char query_types[2] = {3, 3};
    auto *service = reinterpret_cast<int (*)(int)>(
        host->GetService("test.service", query_types, 2));
    if (!service || service(41) != 42) return false;
    g_tick = static_cast<long long>(reinterpret_cast<uintptr_t>(&dst::CoreVm::lua_module));
    return true;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() { g_tick = 0; }

extern "C" long long host_consumer_tick() { return g_tick; }
