#include "AndroidHook.hpp"

extern "C" {
extern int mprotect(void *address, unsigned long length, int protection);
extern void *calloc(unsigned long count, unsigned long size);
extern void free(void *pointer);
}

namespace dst {
namespace sdk {
namespace hook {
    namespace {
        using u8 = unsigned char;
        using u16 = unsigned short;
        using u32 = unsigned int;
        using u64 = unsigned long long;
        using i64 = long long;

        constexpr unsigned long kPageSize = 0x4000;
        constexpr int kProtRead = 1;
        constexpr int kProtWrite = 2;
        constexpr int kProtExec = 4;
        constexpr unsigned kImageScanPages = 8192;

        struct Elf64Ehdr {
            u8 ident[16];
            u16 type, machine;
            u32 version;
            u64 entry, phoff, shoff;
            u32 flags;
            u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
        };
        struct Elf64Phdr {
            u32 type, flags;
            u64 offset, vaddr, paddr, filesz, memsz, align;
        };
        struct Elf64Dyn {
            i64 tag;
            u64 val;
        };
        struct Elf64Sym {
            u32 name;
            u8 info, other;
            u16 shndx;
            u64 value, size;
        };
        struct Elf64Rela {
            u64 offset, info;
            i64 addend;
        };

        constexpr u32 kPtLoad = 1;
        constexpr u32 kPtDynamic = 2;
        constexpr i64 kDtNull = 0;
        constexpr i64 kDtPltRelSz = 2;
        constexpr i64 kDtStrTab = 5;
        constexpr i64 kDtSymTab = 6;
        constexpr i64 kDtRela = 7;
        constexpr i64 kDtRelaSz = 8;
        constexpr i64 kDtPltRel = 20;
        constexpr i64 kDtJmpRel = 23;
        constexpr i64 kDtGnuHash = 0x6ffffef5;
        constexpr u32 kRelaAbs64 = 257;
        constexpr u32 kRelaGlobDat = 1025;
        constexpr u32 kRelaJumpSlot = 1026;
        constexpr long long kRela = 7;
        constexpr u32 kPfExec = 1;
        constexpr u32 kPfWrite = 2;
        constexpr u32 kPfRead = 4;
        constexpr unsigned short kMachineAArch64 = 183;

        bool same_str(const char *a, const char *b) {
            while (*a && *a == *b) {
                ++a;
                ++b;
            }
            return *a == *b;
        }

        bool valid_elf(const void *address) {
            const auto *p = static_cast<const u8 *>(address);
            return p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F'
                && p[4] == 2 && p[5] == 1;
        }

        struct ImageTables {
            const u8 *base;
            const Elf64Phdr *phdr;
            u16 phnum;
            const Elf64Sym *syms;
            const char *names;
            u64 nsyms;
            u64 rela;
            u64 relasz;
            u64 jmprel;
            u64 pltrelsz;
            long long pltrel;
        };

        u64 count_dynsym(const u32 *gnu_hash, u32 *out_symoffset) {
            if (!gnu_hash) {
                *out_symoffset = 1;
                return 0;
            }
            const u32 nbuckets = gnu_hash[0];
            const u32 symoffset = gnu_hash[1];
            const u32 bloom_size = gnu_hash[2];
            const u8 *p = reinterpret_cast<const u8 *>(gnu_hash + 4);
            p += static_cast<u64>(bloom_size) * 8;
            const u32 *buckets = reinterpret_cast<const u32 *>(p);
            const u32 *chains = buckets + nbuckets;
            *out_symoffset = symoffset;
            u64 max_index = symoffset;
            for (u32 i = 0; i < nbuckets; ++i) {
                u32 index = buckets[i];
                if (index < symoffset) continue;
                const u32 *chain = chains + (index - symoffset);
                while ((*chain & 1u) == 0) {
                    ++index;
                    ++chain;
                }
                if (static_cast<u64>(index) + 1 > max_index)
                    max_index = static_cast<u64>(index) + 1;
            }
            return max_index;
        }

        bool find_tables(const void *anchor, ImageTables &tables) {
            const auto *base = static_cast<const u8 *>(image_base(anchor));
            if (!base) return false;
            const auto *ehdr = reinterpret_cast<const Elf64Ehdr *>(base);
            if (ehdr->machine != kMachineAArch64 || ehdr->phentsize != sizeof(Elf64Phdr))
                return false;
            const auto *phdr =
                reinterpret_cast<const Elf64Phdr *>(base + ehdr->phoff);
            const Elf64Dyn *dynamic = nullptr;
            for (u16 i = 0; i < ehdr->phnum; ++i) {
                if (phdr[i].type == kPtDynamic) {
                    dynamic = reinterpret_cast<const Elf64Dyn *>(base + phdr[i].vaddr);
                    break;
                }
            }
            if (!dynamic) return false;

            const u8 *base_u8 = base;
            u64 symtab = 0, strtab = 0, rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0;
            u64 gnu_hash = 0;
            long long pltrel = kRela;
            for (const Elf64Dyn *d = dynamic; d->tag != kDtNull; ++d) {
                switch (d->tag) {
                    case kDtSymTab: symtab = reinterpret_cast<u64>(base_u8 + d->val); break;
                    case kDtStrTab: strtab = reinterpret_cast<u64>(base_u8 + d->val); break;
                    case kDtRela: rela = reinterpret_cast<u64>(base_u8 + d->val); break;
                    case kDtRelaSz: relasz = d->val; break;
                    case kDtJmpRel: jmprel = reinterpret_cast<u64>(base_u8 + d->val); break;
                    case kDtPltRelSz: pltrelsz = d->val; break;
                    case kDtPltRel: pltrel = static_cast<long long>(d->val); break;
                    case kDtGnuHash: gnu_hash = reinterpret_cast<u64>(base_u8 + d->val); break;
                    default: break;
                }
            }
            if (!symtab || !strtab) return false;
            u32 symoffset = 1;
            const u64 nsyms = count_dynsym(
                reinterpret_cast<const u32 *>(gnu_hash), &symoffset);
            if (nsyms == 0) return false;
            tables.base = base;
            tables.phdr = phdr;
            tables.phnum = ehdr->phnum;
            tables.syms = reinterpret_cast<const Elf64Sym *>(symtab);
            tables.names = reinterpret_cast<const char *>(strtab);
            tables.nsyms = nsyms;
            tables.rela = rela;
            tables.relasz = relasz;
            tables.jmprel = jmprel;
            tables.pltrelsz = pltrelsz;
            tables.pltrel = pltrel;
            return true;
        }

        int segment_prot(const Elf64Phdr *phdr, u16 phnum, u64 base, u64 va) {
            for (u16 i = 0; i < phnum; ++i) {
                if (phdr[i].type != kPtLoad) continue;
                if (va >= phdr[i].vaddr && va < phdr[i].vaddr + phdr[i].memsz) {
                    int prot = 0;
                    if (phdr[i].flags & kPfRead) prot |= kProtRead;
                    if (phdr[i].flags & kPfWrite) prot |= kProtWrite;
                    if (phdr[i].flags & kPfExec) prot |= kProtExec;
                    (void)base;
                    return prot;
                }
            }
            return kProtRead;
        }

        void patch_word(const ImageTables &tables, u64 address, u64 value) {
            const u64 page = address & ~(kPageSize - 1);
            const int prot = segment_prot(tables.phdr, tables.phnum,
                                          reinterpret_cast<u64>(tables.base),
                                          address - reinterpret_cast<u64>(tables.base));
            mprotect(reinterpret_cast<void *>(page), kPageSize, prot | kProtWrite);
            *reinterpret_cast<u64 *>(address) = value;
            mprotect(reinterpret_cast<void *>(page), kPageSize, prot);
        }

        bool is_typeinfo_symbol(const char *name) {
            return name[0] == '_' && name[1] == 'Z' && name[2] == 'T'
                && (name[3] == 'I' || name[3] == 'S');
        }

        struct ValueSlot {
            u64 value;
            const char *name;
        };

        u32 hash_value(u64 value) {
            value ^= value >> 33;
            value *= 0xff51afd7ed558ccdull;
            value ^= value >> 33;
            return static_cast<u32>(value);
        }

        class ValueSymbolTable {
        public:
            bool init(u64 nsyms) {
                u32 cap = 1;
                while (cap < nsyms * 2) cap <<= 1;
                entries_ = static_cast<ValueSlot *>(calloc(cap, sizeof(ValueSlot)));
                capacity_ = entries_ ? cap : 0;
                return entries_ != nullptr;
            }
            ~ValueSymbolTable() { if (entries_) free(entries_); }

            void insert(u64 value, const char *name, ImageSymbolResolver resolver,
                        void *context) {
                const u32 mask = capacity_ - 1;
                u32 slot = hash_value(value) & mask;
                for (;;) {
                    ValueSlot *entry = &entries_[slot];
                    if (entry->value == 0) {
                        entry->value = value;
                        entry->name = name;
                        return;
                    }
                    if (entry->value == value) {
                        if (name[0] && !resolver(context, entry->name)
                            && resolver(context, name))
                            entry->name = name;
                        return;
                    }
                    slot = (slot + 1) & mask;
                }
            }

            const char *find(u64 value) const {
                if (!entries_ || !capacity_) return nullptr;
                const u32 mask = capacity_ - 1;
                u32 slot = hash_value(value) & mask;
                for (;;) {
                    const ValueSlot *entry = &entries_[slot];
                    if (entry->value == 0) return nullptr;
                    if (entry->value == value) return entry->name;
                    slot = (slot + 1) & mask;
                }
            }

        private:
            ValueSlot *entries_ = nullptr;
            u32 capacity_ = 0;
        };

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

    void *resolve_image_symbol(const void *anchor, const char *name) {
        if (!name) return nullptr;
        ImageTables tables{};
        if (!find_tables(anchor, tables)) return nullptr;
        for (u64 i = 1; i < tables.nsyms; ++i) {
            const Elf64Sym &sym = tables.syms[i];
            if (!sym.value || sym.shndx == 0) continue;
            const char *symbol_name = tables.names + sym.name;
            if (same_str(symbol_name, name))
                return const_cast<u8 *>(tables.base + sym.value);
        }
        return nullptr;
    }

    bool patch_image_symbols(const void *anchor, ImageSymbolResolver resolver, void *context,
                             ImagePatchStats &stats) {
        if (!resolver) return false;
        ImageTables tables{};
        if (!find_tables(anchor, tables)) return false;

        ValueSymbolTable values;
        if (!values.init(tables.nsyms)) return false;
        for (u64 i = 1; i < tables.nsyms; ++i) {
            const Elf64Sym &sym = tables.syms[i];
            if (sym.shndx == 0 || sym.value == 0) continue;
            const char *name = tables.names + sym.name;
            if (name[0] == '\0' || is_typeinfo_symbol(name)) continue;
            values.insert(sym.value, name, resolver, context);
        }

        const u64 base = reinterpret_cast<u64>(tables.base);
        for (u64 i = 1; i < tables.nsyms; ++i) {
            const Elf64Sym &sym = tables.syms[i];
            if (sym.value == 0 || sym.size == 0) continue;
            const char *name = tables.names + sym.name;
            if (!(name[0] == '_' && name[1] == 'Z' && name[2] == 'T' && name[3] == 'V'))
                continue;
            const u64 vtable = base + sym.value;
            const u64 words = sym.size / 8;
            for (u64 w = 0; w < words; ++w) {
                const u64 current = *reinterpret_cast<const u64 *>(vtable + w * 8);
                if (!current) continue;
                const char *target = values.find(current - base);
                if (!target || is_typeinfo_symbol(target)) continue;
                void *replacement = resolver(context, target);
                if (!replacement) continue;
                patch_word(tables, vtable + w * 8, reinterpret_cast<u64>(replacement));
                ++stats.vtable;
            }
        }

        auto patch_rela = [&](u64 table, u64 size, bool plt_only, unsigned *counter) {
            if (!table || size == 0) return;
            const auto *entries = reinterpret_cast<const Elf64Rela *>(table);
            const u64 count = size / sizeof(Elf64Rela);
            for (u64 i = 0; i < count; ++i) {
                const u32 type = static_cast<u32>(entries[i].info & 0xffffffffu);
                const u32 sym_index = static_cast<u32>(entries[i].info >> 32);
                if (sym_index == 0 || sym_index >= tables.nsyms) continue;
                const bool match = plt_only
                    ? type == kRelaJumpSlot
                    : (type == kRelaGlobDat || type == kRelaAbs64);
                if (!match) continue;
                const char *name = tables.names + tables.syms[sym_index].name;
                if (name[0] == '\0' || is_typeinfo_symbol(name)) continue;
                void *replacement = resolver(context, name);
                if (!replacement) continue;
                const u64 location = base + entries[i].offset;
                const u64 old = *reinterpret_cast<const u64 *>(location);
                if (old == reinterpret_cast<u64>(replacement)) continue;
                patch_word(tables, location, reinterpret_cast<u64>(replacement));
                ++(*counter);
            }
        };
        patch_rela(tables.jmprel, tables.pltrelsz, true, &stats.plt);
        patch_rela(tables.rela, tables.relasz, false, &stats.dyn);
        return true;
    }

    void **find_plt_slot(const void *target) {
        if (!target) return nullptr;
        const unsigned long address = reinterpret_cast<unsigned long>(target);
        ImageTables tables{};
        if (!find_tables(target, tables)) return nullptr;
        if (!tables.jmprel || !tables.pltrelsz || tables.pltrel != kRela) return nullptr;
        const auto *rela = reinterpret_cast<const Elf64Rela *>(tables.jmprel);
        const u64 base = reinterpret_cast<u64>(tables.base);
        const unsigned long count = tables.pltrelsz / sizeof(Elf64Rela);
        for (unsigned long i = 0; i < count; ++i) {
            const unsigned int index = static_cast<unsigned int>(rela[i].info >> 32);
            if (!index || index >= tables.nsyms) continue;
            auto **slot = reinterpret_cast<void **>(base + rela[i].offset);
            const unsigned long symbol = base + tables.syms[index].value;
            if ((tables.syms[index].value && symbol == address) || *slot == target)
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
