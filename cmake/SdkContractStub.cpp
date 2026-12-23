// Hard trap for an unbound Windows SDK contract stub slot. NativeModuleHost
// pre-binds resolved targets before loading consumers; any unresolved call is
// a hard failure rather than a silent undefined-return stub.
#include "SdkContractStubSupport.hpp"
#if defined(_MSC_VER)
#  include <intrin.h>
#endif
 
extern "C" void ds_sdk_contract_unbound_trap() {
#if defined(_MSC_VER)
    __debugbreak();
    std::abort();
#elif defined(__clang__) || defined(__GNUC__)
    __builtin_trap();
#else
    std::abort();
#endif
}
