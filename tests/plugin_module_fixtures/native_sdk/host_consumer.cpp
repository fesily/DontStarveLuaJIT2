// Business module consuming DstSDK native symbols and the typed host
// InjectorHost extension through native_sdk::query<IInjectorHost>().
#include "DstSdk.hpp"
#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"

#include <cstdint>
#include <thread>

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
static void test_service_invoke(void *, const unsigned long long *, unsigned long long *) {}

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    auto *host = ds::native_host::bind_host();
    if (!host || !host->IsClient()) return false;
    bool flag = false;
    double rate = 0.0;
    if (!host->GetBool("flag", &flag) || !flag) return false;
    if (!host->GetNumber("rate", &rate) || rate != 2.5) return false;
    const char *name = host->GetString("name");
    if (!name || std::strcmp(name, "native-sdk") != 0) return false;
    const char *module_path = host->GetModulePath();
    if (!module_path || !*module_path ||
        std::strstr(module_path, "host_consumer") == nullptr)
        return false;
    host->Log(1, "host consumer init");
    const unsigned char types[2] = {3, 3}; // GiType::I32 return, I32 arg
    if (!host->PublishService("test.service", types, 2,
                              reinterpret_cast<void *>(&test_service_fn),
                              reinterpret_cast<void *>(&test_service_invoke)))
        return false;
    const unsigned char query_types[2] = {3, 3};
    auto *service = reinterpret_cast<int (*)(int)>(
        host->GetService("test.service", query_types, 2));
    if (!service || service(41) != 42) return false;
    bool thread_ok = false;
    std::thread worker([&] { thread_ok = ds::native_host::get_bool("flag"); });
    worker.join();
    if (!thread_ok) return false;
    g_tick = static_cast<long long>(reinterpret_cast<uintptr_t>(&dst::CoreVm::lua_module));
    return true;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {
    g_tick = 0;
    ds::native_host::clear_host();
}

extern "C" long long host_consumer_tick() { return g_tick; }
