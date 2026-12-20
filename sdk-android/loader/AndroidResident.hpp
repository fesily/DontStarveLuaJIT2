#pragma once

#include "ElfBackend.hpp"

namespace android_sdk {
    using native_sdk::elf::ResidentImage;
    using native_sdk::elf::Range;

    ResidentImage resident(const std::filesystem::path &path);
    void *game_symbol(const char *name);
}// namespace android_sdk
