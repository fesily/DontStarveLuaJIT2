#pragma once
#include <stddef.h>

// Windows per-contract stub support (D1/D2 contract):
// - Function exports are .text thunks of the form
//     jmp qword ptr [rip + ds_sdk_stub_targets[i]]
//   whose mutable targets live in writable .data. ds_sdk_stub_bind() writes
//   only that .data slot, so the executing .text page never loses execute
//   permission and no executable-page protection change is needed.
// - DATA exports (address function / global / field / vtable) are sentinel
//   objects in .rdata. PE32+ export RVAs can only point inside the stub DLL;
//   NativeModuleHost::PlatformBackend::link overwrites the consumer's IAT
//   slots with resolved real engine addresses before NativeModuleInitialize().
//   Consumers must read/cache DATA / address_of / vtable / field imports in
//   NativeModuleInitialize() or later, never in CRT global constructors.
extern "C" void ds_sdk_contract_unbound_trap();

#if defined(_MSC_VER)
#pragma section(".rdata", read)
#  define DS_SDK_STUB_RDATA __declspec(allocate(".rdata"))
#else
#  define DS_SDK_STUB_RDATA __attribute__((section(".rdata")))
#endif

struct DsSdkStubBinding {
    const char *symbol;
    void **slot;
};

inline bool ds_sdk_symbol_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

// Writes only writable .data slots for function thunks. DATA exports are
// listed with a null slot because their real address is applied by the host
// link phase to the consumer IAT; matching such a symbol is a valid no-op.
inline bool ds_sdk_bind_symbol(const DsSdkStubBinding *bindings, size_t count,
                               const char *symbol, void *target) {
    if (!bindings || !symbol || !target) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!ds_sdk_symbol_equal(bindings[i].symbol, symbol)) continue;
        if (!bindings[i].slot) return true;
        *bindings[i].slot = target;
        return true;
    }
    return false;
}
