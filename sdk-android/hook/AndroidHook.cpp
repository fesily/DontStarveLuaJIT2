#include "AndroidHook.hpp"

extern "C" {
extern int mprotect(void *address, unsigned long length, int protection);
}

namespace dst {
namespace sdk {
namespace hook {
    namespace {
        constexpr unsigned long kPageSize = 0x4000;
        constexpr unsigned kProtRead = 1;
        constexpr unsigned kProtWrite = 2;
        constexpr unsigned kImageScanPages = 8192;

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
        struct Elf64Rela {
            unsigned long long offset, info;
            long long addend;
        };

        constexpr unsigned kPtDynamic = 2;
        constexpr unsigned kDtNull = 0;
        constexpr unsigned kDtPltRelSz = 2;
        constexpr unsigned kDtSymTab = 6;
        constexpr unsigned kDtPltRel = 20;
        constexpr unsigned kDtJmpRel = 23;
        constexpr long long kRela = 7;
        constexpr unsigned short kMachineAArch64 = 183;

        bool valid_elf(const void *address) {
            const auto *p = static_cast<const unsigned char *>(address);
            return p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F' && p[4] == 2 && p[5] == 1;
        }

        bool write_pointer(void *slot, void *value, void **previous) {
            if (!slot) return false;
            const unsigned long page = reinterpret_cast<unsigned long>(slot) & ~(kPageSize - 1);
            void **word = static_cast<void **>(slot);
            if (mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead | kProtWrite) != 0)
                return false;
            if (previous) *previous = *word;
            *word = value;
            mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead);
            return true;
        }
    }// namespace

    void *image_base(const void *anchor) {
        if (!anchor) return nullptr;
        unsigned long page = reinterpret_cast<unsigned long>(anchor) & ~(kPageSize - 1);
        for (unsigned i = 0; i < kImageScanPages && page >= kPageSize; ++i, page -= kPageSize) {
            const void *candidate = reinterpret_cast<const void *>(page);
            if (valid_elf(candidate)) return const_cast<void *>(candidate);
        }
        return nullptr;
    }

    void **find_plt_slot(const void *target) {
        if (!target) return nullptr;
        const unsigned long address = reinterpret_cast<unsigned long>(target);
        const unsigned long base = reinterpret_cast<unsigned long>(image_base(target));
        if (!base) return nullptr;
        const auto *ehdr = reinterpret_cast<const Elf64Ehdr *>(base);
        if (ehdr->machine != kMachineAArch64 || ehdr->phentsize != sizeof(Elf64Phdr))
            return nullptr;
        const auto *phdr = reinterpret_cast<const Elf64Phdr *>(base + ehdr->phoff);
        unsigned long symtab = 0, jmprel = 0, pltrelsz = 0;
        long long pltrel = kRela;
        for (unsigned short i = 0; i < ehdr->phnum; ++i) {
            if (phdr[i].type != kPtDynamic) continue;
            const auto *dynamic = reinterpret_cast<const Elf64Dyn *>(base + phdr[i].vaddr);
            for (const Elf64Dyn *dyn = dynamic; dyn->tag != kDtNull; ++dyn) {
                switch (dyn->tag) {
                    case kDtSymTab: symtab = base + dyn->val; break;
                    case kDtJmpRel: jmprel = base + dyn->val; break;
                    case kDtPltRelSz: pltrelsz = dyn->val; break;
                    case kDtPltRel: pltrel = static_cast<long long>(dyn->val); break;
                    default: break;
                }
            }
            break;
        }
        if (!symtab || !jmprel || !pltrelsz || pltrel != kRela) return nullptr;
        const auto *rela = reinterpret_cast<const Elf64Rela *>(jmprel);
        const auto *syms = reinterpret_cast<const Elf64Sym *>(symtab);
        const unsigned long count = pltrelsz / sizeof(Elf64Rela);
        for (unsigned long i = 0; i < count; ++i) {
            const unsigned int index = static_cast<unsigned int>(rela[i].info >> 32);
            if (!index) continue;
            auto **slot = reinterpret_cast<void **>(base + rela[i].offset);
            const unsigned long symbol = base + syms[index].value;
            if ((syms[index].value && symbol == address) || *slot == target)
                return slot;
        }
        return nullptr;
    }

    bool patch_slot(void *slot, void *replacement, Patch &patch) {
        if (!slot || !replacement) return false;
        void *previous = nullptr;
        if (!write_pointer(slot, replacement, &previous)) return false;
        patch.slot = slot;
        patch.previous = previous;
        return true;
    }

    bool restore_slot(Patch &patch) {
        if (!patch.slot) return false;
        if (!write_pointer(patch.slot, patch.previous, nullptr)) return false;
        patch.slot = nullptr;
        patch.previous = nullptr;
        return true;
    }

    bool patch_plt(const void *target, void *replacement, Patch &patch) {
        void **slot = find_plt_slot(target);
        return slot != nullptr && patch_slot(slot, replacement, patch);
    }
}// namespace hook
}// namespace sdk
}// namespace dst
