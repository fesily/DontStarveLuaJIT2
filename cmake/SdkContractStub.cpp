// Hard trap for an unbound Windows SDK contract function slot. NativeModuleHost
// pre-binds resolved function targets through ds_sdk_stub_bind() before
// LoadLibraryExW runs CRT constructors; calling any still-unbound function
// export is a hard failure rather than a silent return.
#include "SdkContractStubSupport.hpp"
#if defined(_MSC_VER)
#  include <intrin.h>
#endif

extern "C" void ds_sdk_contract_unbound_trap() {
#if defined(_MSC_VER)
    __debugbreak();
    for (;;) {}
#else
    __builtin_trap();
#endif
}
