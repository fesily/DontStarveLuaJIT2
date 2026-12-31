#pragma once

#include "ElfBackend.hpp"

namespace native_sdk::elf {
    struct Section {
        std::string name;
        std::size_t address, offset, size;
    };

    struct ModuleImage {
        std::string bytes;
        ImportSlots slots;
        std::string soname;
        std::vector<Section> identity;
        void *handle = nullptr;
    };

    ModuleInspection inspect(ModuleImage &image, const ContractSymbols &catalog);
}// namespace native_sdk::elf
