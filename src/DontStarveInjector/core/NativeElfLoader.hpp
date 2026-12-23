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
// non-SDK relocations (libc/libstdc++/relative) are applied here.
struct LoadedNativeElf {
    native_sdk::elf::ResidentImage resident{};
    std::string soname;
    std::map<std::string, std::uintptr_t> exports;
    std::vector<std::uintptr_t> initializers;
};

// Linux x86_64 only. `catalog` identifies SDK imports that must remain for the
// link phase; every other undefined symbol is resolved through the process
// dynamic scope (RTLD_DEFAULT).
bool load_native_elf(std::string_view bytes,
                     const native_sdk::ContractSymbols &catalog,
                     LoadedNativeElf &out, std::string &error);

} // namespace ds::plugin
