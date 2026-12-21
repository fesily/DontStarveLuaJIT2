#include "AndroidResident.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <link.h>

namespace android_sdk {
    namespace {
        struct Elf64Ehdr {
            unsigned char ident[16];
            unsigned short type, machine;
            unsigned int version;
            unsigned long long entry, phoff, shoff;
            unsigned int flags;
            unsigned short ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
        };
        struct Elf64Phdr {
            unsigned int type, flags;
            unsigned long long offset, vaddr, paddr, filesz, memsz, align;
        };
        struct Elf64Dyn {
            long long tag;
            unsigned long long val;
        };
        struct Elf64Sym {
            unsigned int name;
            unsigned char info, other;
            unsigned short shndx;
            unsigned long long value, size;
        };

        constexpr unsigned kPtDynamic = 2;

        bool contains(const std::vector<Range> &ranges, std::size_t offset, std::size_t width) {
            return std::any_of(ranges.begin(), ranges.end(), [&](Range range) {
                return offset >= range.begin && offset < range.end && width <= range.end - offset;
            });
        }

        bool readable(const ResidentImage &image, std::size_t offset, std::size_t width) {
            return offset <= image.size && width <= image.size - offset &&
                   (image.readable.empty() || contains(image.readable, offset, width));
        }

        std::size_t gnu_symbol_count(const ResidentImage &image, std::size_t hash_offset) {
            if (!readable(image, hash_offset, 16)) return 0;
            const auto *hash = reinterpret_cast<const std::uint32_t *>(image.base + hash_offset);
            const auto nbuckets = hash[0], symoffset = hash[1], bloom_size = hash[2];
            const std::size_t bloom_offset = hash_offset + 16;
            const std::size_t bucket_offset = bloom_offset + std::size_t(bloom_size) * 8;
            const std::size_t chain_offset = bucket_offset + std::size_t(nbuckets) * 4;
            if (!readable(image, bloom_offset, bucket_offset - bloom_offset) ||
                !readable(image, bucket_offset, std::size_t(nbuckets) * 4))
                return 0;
            const auto *buckets = reinterpret_cast<const std::uint32_t *>(image.base + bucket_offset);
            unsigned int max_bucket = 0;
            for (unsigned int i = 0; i < nbuckets; ++i)
                max_bucket = std::max(max_bucket, buckets[i]);
            if (max_bucket < symoffset) return symoffset;
            std::size_t index = max_bucket - symoffset;
            for (;; ++index) {
                const std::size_t offset = chain_offset + index * 4;
                if (!readable(image, offset, 4)) return 0;
                if (*reinterpret_cast<const std::uint32_t *>(image.base + offset) & 1u) break;
            }
            return symoffset + index + 1;
        }

        void *image_symbol(const ResidentImage &image, const char *name) {
            if (!image.base || !name || !readable(image, 0, sizeof(Elf64Ehdr))) return nullptr;
            const auto *ehdr = reinterpret_cast<const Elf64Ehdr *>(image.base);
            if (ehdr->ident[0] != 0x7f || ehdr->ident[1] != 'E' || ehdr->ident[2] != 'L' ||
                ehdr->ident[3] != 'F' || ehdr->ident[4] != 2 || ehdr->ident[5] != 1 ||
                ehdr->phentsize != sizeof(Elf64Phdr))
                return nullptr;
            if (!readable(image, ehdr->phoff, std::size_t(ehdr->phnum) * sizeof(Elf64Phdr))) return nullptr;
            const auto *phdr = reinterpret_cast<const Elf64Phdr *>(image.base + ehdr->phoff);
            const Elf64Dyn *dynamic = nullptr;
            for (unsigned short i = 0; i < ehdr->phnum; ++i) {
                if (phdr[i].type != kPtDynamic) continue;
                if (!readable(image, phdr[i].vaddr, phdr[i].memsz)) return nullptr;
                dynamic = reinterpret_cast<const Elf64Dyn *>(image.base + phdr[i].vaddr);
                break;
            }
            if (!dynamic) return nullptr;
            const Elf64Sym *symbols = nullptr;
            const char *names = nullptr;
            std::size_t gnu_hash = 0, sysv_hash = 0;
            for (const Elf64Dyn *entry = dynamic;; ++entry) {
                if (!readable(image, reinterpret_cast<const std::uint8_t *>(entry) - image.base, sizeof(Elf64Dyn)))
                    return nullptr;
                if (entry->tag == 0) break;
                if (entry->val >= image.size) continue;
                if (entry->tag == 5)
                    names = reinterpret_cast<const char *>(image.base + entry->val);
                else if (entry->tag == 6)
                    symbols = reinterpret_cast<const Elf64Sym *>(image.base + entry->val);
                else if (entry->tag == 4)
                    sysv_hash = entry->val;
                else if (entry->tag == 0x6ffffef5)
                    gnu_hash = entry->val;
            }
            if (!symbols || !names) return nullptr;
            const auto symbols_offset = reinterpret_cast<const std::uint8_t *>(symbols) - image.base;
            const auto names_offset = reinterpret_cast<const std::uint8_t *>(names) - image.base;
            std::size_t count = 0;
            if (sysv_hash) {
                if (!readable(image, sysv_hash, 8)) return nullptr;
                count = reinterpret_cast<const std::uint32_t *>(image.base + sysv_hash)[1];
            } else if (gnu_hash) {
                count = gnu_symbol_count(image, gnu_hash);
            }
            for (std::size_t i = 1; i < count; ++i) {
                if (!readable(image, symbols_offset + i * sizeof(Elf64Sym), sizeof(Elf64Sym))) break;
                const auto &symbol = symbols[i];
                if (!symbol.shndx || !symbol.name) continue;
                const std::size_t name_size = std::strlen(name) + 1;
                if (!readable(image, names_offset + symbol.name, name_size)) continue;
                if (std::strcmp(names + symbol.name, name) == 0 && symbol.value < image.size)
                    return image.base + symbol.value;
            }
            return nullptr;
        }
    }// namespace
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
        // Mac.apk exposes translated function trampolines through guest dlsym;
        // resolve from the resident guest ELF so Android keeps returning image addresses.
        static ResidentImage image = resident("libDontStarve.so");
        if (void *address = image_symbol(image, name)) return address;
        static void *handle = dlopen("libDontStarve.so", RTLD_NOW | RTLD_NOLOAD);
        return handle ? dlsym(handle, name) : nullptr;
    }
}// namespace android_sdk
