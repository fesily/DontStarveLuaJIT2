// Full RELRO fixture: imports NativeTarget (DstSDK), HostTarget (InjectorHost)
// and ExportTarget (TestExt provider). The linker script puts a marker object
// in .data.rel.ro so the test can verify RELRO pages are read-only while the
// ordinary .data object remains writable after binding.
#include "DstSdk.hpp"
#include "InjectorHostSupport.hpp"
#include "TestExt.hpp"
#include "NativeModule.hpp"

#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "TestExtDigest.hpp"

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> records[3];
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("full.relro.consumer", "1.0.0", native_sdk::module::Startup::DEFAULT),
    {native_sdk::module::contract("DstSDK", DST_SDK_CONTRACT_DIGEST),
     native_sdk::module::contract("InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST),
     native_sdk::module::contract("TestExt", DS_TEST_EXT_DIGEST)}};

static int g_writable = 5;
__attribute__((section(".data.rel.ro"), used)) const void *const g_relro_marker = nullptr;

extern "C" NATIVE_SDK_ENTRY bool NativeModuleInitialize() {
    auto *host = ds::native_host::bind_host();
    if (!host || !host->IsClient()) return false;
    auto *adder = TestExt::GetAdder();
    if (!adder || TestExt::Multiply(2, 3) != 6 || adder->Add(4, 5) != 9) return false;
    g_writable = 99;
    return true;
}

extern "C" NATIVE_SDK_ENTRY void NativeModuleShutdown() {
    g_writable = 0;
    ds::native_host::clear_host();
}

extern "C" void *full_relro_native_address() {
    return const_cast<void *>(dst::address_of(dst::symbols::CoreVm_lua_module));
}
extern "C" int full_relro_data_value() { return g_writable; }
extern "C" void *full_relro_data_address() { return &g_writable; }
extern "C" void *full_relro_relro_address() { return const_cast<void *>(static_cast<const void *>(&g_relro_marker)); }
extern "C" int full_relro_write_data(int value) { g_writable = value; return g_writable; }
