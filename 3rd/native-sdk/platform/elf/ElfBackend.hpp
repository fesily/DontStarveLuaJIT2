#pragma once

#include "ModuleLoader.hpp"

namespace native_sdk::elf {
    using Range = native_sdk::host::ImageRange;

    struct ResidentImage {
        std::uint8_t *base = nullptr;
        std::size_t size = 0;
        std::vector<Range> executable, writable, relro, readable;
    };

    using FindResident = ResidentImage (*)(const std::filesystem::path &);
    using LookupSymbol = void *(*)(const char *);
    void configure(native_sdk::host::LoaderConfig &config, const ResidentImage &game, FindResident resident,
                   LookupSymbol lookup = nullptr);

    using ImportSlots = std::map<std::string, std::vector<std::size_t>>;
    void bind_native(ModuleArch arch, const ModuleLinks &links, const ImportSlots &slots,
                     const ResidentImage &consumer, const ResidentImage &game);
}// namespace native_sdk::elf
