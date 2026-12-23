#pragma once
#include <cstddef>
#include <cstdlib>
#include <cstring>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#endif

// Shared by every generated per-contract trap stub. Each exported contract
// symbol points at its own indirect-jump thunk whose target starts at the hard
// trap below. NativeModuleHost pre-binds resolved targets with
// ds_sdk_stub_bind() before LoadLibraryExW runs any CRT constructor.
extern "C" void ds_sdk_contract_unbound_trap();
 
#if defined(_MSC_VER)
#  define DS_SDK_STUB_CODE __declspec(allocate(".text"))
#elif defined(__GNUC__) || defined(__clang__)
#  define DS_SDK_STUB_CODE __attribute__((section(".text")))
#else
#  define DS_SDK_STUB_CODE
#endif
 
#pragma pack(push, 1)
struct alignas(16) DsSdkStubThunk {
    unsigned char code[6];
    void *target;
};
#pragma pack(pop)

struct DsSdkStubBinding {
    const char *symbol;
    DsSdkStubThunk *thunk;
};

inline bool ds_sdk_bind_symbol(const DsSdkStubBinding *bindings, std::size_t count,
                               const char *symbol, void *target) {
    if (!bindings || !symbol || !target) return false;
    for (std::size_t i = 0; i < count; ++i) {
        if (std::strcmp(bindings[i].symbol, symbol) != 0) continue;
        auto *thunk = bindings[i].thunk;
        if (!thunk) return false;
#if defined(_WIN32)
        DWORD old_protect = 0;
        if (!VirtualProtect(&thunk->target, sizeof(void *), PAGE_READWRITE, &old_protect))
            return false;
        thunk->target = target;
        DWORD ignored = 0;
        VirtualProtect(&thunk->target, sizeof(void *), old_protect, &ignored);
        FlushInstructionCache(GetCurrentProcess(), thunk, sizeof(*thunk));
#endif
        return true;
    }
    return false;
}
