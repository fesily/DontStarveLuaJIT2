#include "AndroidResident.hpp"

#include <algorithm>
#include <dlfcn.h>
#include <link.h>

namespace android_sdk {
    ResidentImage resident(const std::filesystem::path &path) {
        struct Search {
            const std::filesystem::path &path;
            ResidentImage image;
            std::exception_ptr error;
        } search{path, {}, {}};
        dl_iterate_phdr([](dl_phdr_info *info, std::size_t, void *data) {
            auto &search = *static_cast<Search *>(data);
            try {
                if (!info->dlpi_name || !info->dlpi_addr) return 0;
                const std::filesystem::path name(info->dlpi_name);
                if (name.filename() != search.path) return 0;
                auto &image = search.image;
                if (image.base) throw std::runtime_error("ambiguous resident ELF");
                image.base = reinterpret_cast<std::uint8_t *>(info->dlpi_addr);
                for (unsigned i = 0; i < info->dlpi_phnum; ++i) {
                    const auto &ph = info->dlpi_phdr[i];
                    if (ph.p_type != PT_LOAD && ph.p_type != PT_GNU_RELRO) continue;
                    if (ph.p_vaddr > UINTPTR_MAX - info->dlpi_addr ||
                        ph.p_memsz > UINTPTR_MAX - info->dlpi_addr - ph.p_vaddr)
                        throw std::runtime_error("invalid resident ELF range");
                    Range range{ph.p_vaddr, ph.p_vaddr + ph.p_memsz};
                    if (ph.p_type == PT_GNU_RELRO) {
                        // Mac.apk protects whole 16 KiB pages.
                        range.begin &= ~std::size_t(0x3fff);
                        range.end = (range.end + 0x3fff) & ~std::size_t(0x3fff);
                        image.relro.push_back(range);
                    } else {
                        image.size = std::max(image.size, range.end);
                        if (ph.p_flags & PF_R) image.readable.push_back(range);
                        if (ph.p_flags & PF_X) image.executable.push_back(range);
                        else if (ph.p_flags & PF_W) image.writable.push_back(range);
                    }
                }
                return 0;
            } catch (...) {
                search.error = std::current_exception();
                return 1;
            }
        }, &search);
        if (search.error) std::rethrow_exception(search.error);
        return search.image;
    }

    void *game_symbol(const char *name) {
        // The game is already resident when the loader receives its startup event.
        static void *handle = dlopen("libDontStarve.so", RTLD_NOW | RTLD_NOLOAD);
        return handle ? dlsym(handle, name) : nullptr;
    }
}// namespace android_sdk
