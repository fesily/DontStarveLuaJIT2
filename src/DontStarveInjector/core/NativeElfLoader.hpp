#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "ElfBackend.hpp"
#include "ModuleTypes.hpp"

namespace ds::plugin {

// Resident ELF image mapped by the host instead of the system dynamic loader.
// SDK imports stay deferred until ModuleRuntime links approved needs; all
// non-SDK relocations (libc/libstdc++/relative/TLS) are applied here.
struct LoadedNativeElf {
    native_sdk::elf::ResidentImage resident{};
    std::string soname;
    std::map<std::string, std::uintptr_t> exports;
    std::vector<std::uintptr_t> initializers;
    // Resident modules stay mapped for the process lifetime (NativeModuleHost
    // shutdown stops callbacks but does not unload). When an owner destroys or
    // fails a LoadedNativeElf, reset() runs DT_FINI_ARRAY in reverse then DT_FINI,
    // deregisters .eh_frame/TLS, unmaps the image, and drops DT_NEEDED handles.
    std::vector<std::uintptr_t> finalizers;
    std::uintptr_t fini = 0;
    std::vector<void *> dependency_handles;

    struct SegmentProtection {
        std::size_t begin = 0;
        std::size_t end = 0;
        int prot = 0;
    };
    std::vector<SegmentProtection> segments;
    std::vector<native_sdk::host::ImageRange> relro_pages;
    std::uint8_t *mapped_base = nullptr;
    std::size_t mapped_size = 0;
    std::size_t eh_frame = 0;
    bool eh_frame_registered = false;
    bool protected_pages = false;
    // Constructors/DT_INIT_ARRAY are only run by run_native_elf_initializers();
    // reset() must not invoke finalizers for an image that mapped/linked but
    // never finished initialization.
    bool initialized = false;
    std::size_t tls_modid = 0;
    // Set when NativeModuleHost preserves this image as part of a pinned TLS
    // dependency closure (including custom SDK providers with no PT_TLS).
    bool resident_pinned = false;
 
    LoadedNativeElf() = default;
    ~LoadedNativeElf();
    LoadedNativeElf(const LoadedNativeElf &) = delete;
    LoadedNativeElf &operator=(const LoadedNativeElf &) = delete;
    LoadedNativeElf(LoadedNativeElf &&other) noexcept;
    LoadedNativeElf &operator=(LoadedNativeElf &&other) noexcept;

    void reset();
    bool has_other_thread_tls_users() const;
    void pin_resident();
};

// Linux x86_64 only. `catalog` identifies SDK imports that must remain for the
// link phase; every other undefined symbol is resolved through the process
// dynamic scope (RTLD_DEFAULT) and the module's dependencies.
bool load_native_elf(std::string_view bytes,
                     const native_sdk::ContractSymbols &catalog,
                     LoadedNativeElf &out, std::string &error);

// Apply final PT_LOAD page protections and PT_GNU_RELRO read-only protection,
// then register the module's .eh_frame with the libgcc unwinder. Must run after
// all SDK binding and initialization-array writes are complete, before module
// lifecycle callbacks run.
bool protect_native_elf(LoadedNativeElf &elf, std::string &error);

// Run DT_INIT and DT_INIT_ARRAY once, after all SDK bindings and page
// protections are in place. Sets `initialized` only after every initializer
// returned; failure leaves it false so reset() will not call finalizers.
bool run_native_elf_initializers(LoadedNativeElf &elf, std::string &error);

} // namespace ds::plugin
