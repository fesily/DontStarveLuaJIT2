// Generic Android guest ELF image inspection and patch helpers.

#include "AndroidLoader.hpp"

extern "C" {
extern int mprotect(void *address, unsigned long length, int protection);
}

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
    constexpr unsigned kDtStrTab = 5;
    constexpr unsigned kDtSymTab = 6;
    constexpr unsigned kDtPltRel = 20;
    constexpr unsigned kDtJmpRel = 23;
    constexpr long long kRela = 7;

    bool streq(const char *a, const char *b) {
        while (*a && *a == *b) {
            ++a;
            ++b;
        }
        return *a == *b;
    }

    bool valid_elf(const void *address) {
        const auto *p = static_cast<const unsigned char *>(address);
        return p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F' && p[4] == 2 && p[5] == 1;
    }

    int write_pointer(void *slot, void *value, void **previous) {
        if (!slot) return 0;
        const unsigned long address = reinterpret_cast<unsigned long>(slot);
        const unsigned long page = address & ~(kPageSize - 1);
        void **word = static_cast<void **>(slot);
        if (mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead | kProtWrite) != 0)
            return 0;
        if (previous) *previous = *word;
        *word = value;
        mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead);
        return 1;
    }
}

extern "C" void *dst_sdk_android_image_base(const void *anchor) {
    if (!anchor) return nullptr;
    unsigned long page = reinterpret_cast<unsigned long>(anchor) & ~(kPageSize - 1);
    for (unsigned i = 0; i < kImageScanPages && page >= kPageSize; ++i, page -= kPageSize) {
        const void *candidate = reinterpret_cast<const void *>(page);
        if (valid_elf(candidate)) return const_cast<void *>(candidate);
    }
    return nullptr;
}

extern "C" void *dst_sdk_android_image_address(const void *anchor, unsigned long elf_va) {
    void *base = dst_sdk_android_image_base(anchor);
    if (!base) return nullptr;
    return static_cast<unsigned char *>(base) + elf_va;
}

extern "C" int dst_sdk_android_replace_pointer(void *slot, void *replacement, DstSdkAndroidPatch *patch) {
    if (!patch || !slot) return 0;
    void *previous = nullptr;
    if (!write_pointer(slot, replacement, &previous)) return 0;
    patch->slot = slot;
    patch->previous = previous;
    return 1;
}

extern "C" int dst_sdk_android_restore_pointer(DstSdkAndroidPatch *patch) {
    if (!patch || !patch->slot) return 0;
    if (!write_pointer(patch->slot, patch->previous, nullptr)) return 0;
    patch->slot = nullptr;
    patch->previous = nullptr;
    return 1;
}

extern "C" int dst_sdk_android_replace_plt(const void *anchor, const char *symbol,
                                           void *replacement, DstSdkAndroidPatch *patch) {
    if (!symbol || !replacement || !patch) return 0;
    unsigned long base = reinterpret_cast<unsigned long>(dst_sdk_android_image_base(anchor));
    if (!base) return 0;
    const auto *ehdr = reinterpret_cast<const Elf64Ehdr *>(base);
    const auto *phdr = reinterpret_cast<const Elf64Phdr *>(base + ehdr->phoff);

    unsigned long symtab = 0;
    unsigned long strtab = 0;
    unsigned long jmprel = 0;
    unsigned long pltrelsz = 0;
    long long pltrel = kRela;
    for (unsigned short i = 0; i < ehdr->phnum; ++i) {
        if (phdr[i].type != kPtDynamic) continue;
        const auto *dynamic = reinterpret_cast<const Elf64Dyn *>(base + phdr[i].vaddr);
        for (const Elf64Dyn *dyn = dynamic; dyn->tag != kDtNull; ++dyn) {
            switch (dyn->tag) {
            case kDtSymTab: symtab = base + dyn->val; break;
            case kDtStrTab: strtab = base + dyn->val; break;
            case kDtJmpRel: jmprel = base + dyn->val; break;
            case kDtPltRelSz: pltrelsz = dyn->val; break;
            case kDtPltRel: pltrel = static_cast<long long>(dyn->val); break;
            default: break;
            }
        }
        break;
    }
    if (!symtab || !strtab || !jmprel || !pltrelsz || pltrel != kRela) return 0;

    const auto *rela = reinterpret_cast<const Elf64Rela *>(jmprel);
    const auto *syms = reinterpret_cast<const Elf64Sym *>(symtab);
    const char *names = reinterpret_cast<const char *>(strtab);
    const unsigned long count = pltrelsz / sizeof(Elf64Rela);
    for (unsigned long i = 0; i < count; ++i) {
        const unsigned int index = static_cast<unsigned int>(rela[i].info >> 32);
        if (!streq(names + syms[index].name, symbol)) continue;
        void *slot = reinterpret_cast<void *>(base + rela[i].offset);
        return dst_sdk_android_replace_pointer(slot, replacement, patch);
    }
    return 0;
}
