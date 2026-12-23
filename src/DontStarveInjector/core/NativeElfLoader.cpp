#include "NativeElfLoader.hpp"

#if defined(__linux__)

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <limits>
#include <set>

namespace ds::plugin {
namespace {

constexpr std::size_t kPage = 4096;

std::size_t align_up(std::size_t value, std::size_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

template<class T>
bool read_struct(std::string_view bytes, std::size_t offset, T &out) {
    if (offset > bytes.size() || sizeof(T) > bytes.size() - offset) return false;
    std::memcpy(&out, bytes.data() + offset, sizeof(T));
    return true;
}

struct MappedGuard {
    void *base = nullptr;
    std::size_t size = 0;
    ~MappedGuard() {
        if (base && base != MAP_FAILED) munmap(base, size);
    }
    void release() { base = nullptr; }
};

} // namespace

bool load_native_elf(std::string_view bytes,
                     const native_sdk::ContractSymbols &catalog,
                     LoadedNativeElf &out, std::string &error) {
    out = {};
    if (bytes.size() < sizeof(Elf64_Ehdr)) {
        error = "truncated ELF64 header";
        return false;
    }
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 || ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_type != ET_DYN || ehdr.e_machine != EM_X86_64 ||
        ehdr.e_phentsize != sizeof(Elf64_Phdr) || ehdr.e_phnum == 0) {
        error = "expected a little-endian x86_64 ELF64 shared object";
        return false;
    }
    std::vector<Elf64_Phdr> phdrs;
    phdrs.reserve(ehdr.e_phnum);
    for (std::uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr phdr{};
        const std::size_t offset = static_cast<std::size_t>(ehdr.e_phoff) +
                                   static_cast<std::size_t>(i) * sizeof(Elf64_Phdr);
        if (!read_struct(bytes, offset, phdr)) {
            error = "truncated ELF program headers";
            return false;
        }
        phdrs.push_back(phdr);
    }
    std::uintptr_t dynsym_size = 0, dynstr_size = 0;
    if (ehdr.e_shoff && ehdr.e_shentsize == sizeof(Elf64_Shdr) && ehdr.e_shnum) {
        for (std::uint16_t i = 0; i < ehdr.e_shnum; ++i) {
            Elf64_Shdr shdr{};
            const std::size_t offset = static_cast<std::size_t>(ehdr.e_shoff) +
                                       static_cast<std::size_t>(i) * sizeof(Elf64_Shdr);
            if (!read_struct(bytes, offset, shdr)) break;
            if (shdr.sh_type == SHT_DYNSYM) dynsym_size = shdr.sh_size;
            if (shdr.sh_type == SHT_STRTAB && shdr.sh_size > dynstr_size) dynstr_size = shdr.sh_size;
        }
    }
    std::uintptr_t min_vaddr = std::numeric_limits<std::uintptr_t>::max();
    std::uintptr_t max_vaddr = 0;
    for (const auto &phdr : phdrs) {
        if (phdr.p_type != PT_LOAD || phdr.p_memsz == 0) continue;
        if (phdr.p_filesz > phdr.p_memsz || phdr.p_offset > bytes.size() ||
            phdr.p_filesz > bytes.size() - phdr.p_offset) {
            error = "invalid ELF PT_LOAD bounds";
            return false;
        }
        const auto page = static_cast<std::uintptr_t>(phdr.p_vaddr & ~(kPage - 1));
        min_vaddr = std::min(min_vaddr, page);
        max_vaddr = std::max(max_vaddr, align_up(static_cast<std::size_t>(phdr.p_vaddr + phdr.p_memsz), kPage));
    }
    if (min_vaddr == std::numeric_limits<std::uintptr_t>::max() || max_vaddr == 0) {
        error = "ELF object has no loadable segments";
        return false;
    }
    // Shared objects in this product start at virtual address 0; keep the
    // resident base offset transparent to the SDK slot offsets.
    if (min_vaddr != 0) {
        error = "ELF load base is not zero";
        return false;
    }
    const std::size_t span = max_vaddr;
    void *mapping = mmap(nullptr, span, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        error = "mmap failed";
        return false;
    }
    MappedGuard guard{mapping, span};
    auto *base = static_cast<std::uint8_t *>(mapping);
    for (const auto &phdr : phdrs) {
        if (phdr.p_type != PT_LOAD || phdr.p_memsz == 0) continue;
        if (phdr.p_filesz != 0) {
            std::memcpy(base + phdr.p_vaddr, bytes.data() + phdr.p_offset, phdr.p_filesz);
        }
        if (phdr.p_memsz > phdr.p_filesz) {
            std::memset(base + phdr.p_vaddr + phdr.p_filesz, 0,
                        static_cast<std::size_t>(phdr.p_memsz - phdr.p_filesz));
        }
        native_sdk::host::ImageRange range{
            static_cast<std::size_t>(phdr.p_vaddr),
            static_cast<std::size_t>(phdr.p_vaddr + phdr.p_memsz)};
        if (phdr.p_flags & PF_R) out.resident.readable.push_back(range);
        if (phdr.p_flags & PF_W) out.resident.writable.push_back(range);
        if (phdr.p_flags & PF_X) out.resident.executable.push_back(range);
    }
    out.resident.base = base;
    out.resident.size = span;
    // Bind slots after mapping; keep RELRO writable until the runtime binds, so
    // the SDK binder's own protected-range check stays empty here.

    const Elf64_Phdr *dynamic = nullptr;
    for (const auto &phdr : phdrs) {
        if (phdr.p_type == PT_DYNAMIC) {
            dynamic = &phdr;
            break;
        }
    }
    if (!dynamic) {
        error = "missing PT_DYNAMIC";
        return false;
    }

    std::uintptr_t symtab_addr = 0, strtab_addr = 0, rela_addr = 0, jmprel_addr = 0;
    std::size_t rela_size = 0, jmprel_size = 0, strsz = 0;
    std::uintptr_t init_addr = 0, init_array_addr = 0;
    std::size_t init_array_size = 0;
    std::vector<std::uintptr_t> needed_offsets;
    for (std::size_t pos = dynamic->p_vaddr; pos + sizeof(Elf64_Dyn) <= dynamic->p_vaddr + dynamic->p_memsz;
         pos += sizeof(Elf64_Dyn)) {
        Elf64_Dyn dyn{};
        std::memcpy(&dyn, base + pos, sizeof(dyn));
        if (dyn.d_tag == DT_NULL) break;
        switch (dyn.d_tag) {
            case DT_SYMTAB: symtab_addr = dyn.d_un.d_ptr; break;
            case DT_STRTAB: strtab_addr = dyn.d_un.d_ptr; break;
            case DT_STRSZ: strsz = dyn.d_un.d_val; break;
            case DT_RELA: rela_addr = dyn.d_un.d_ptr; break;
            case DT_RELASZ: rela_size = dyn.d_un.d_val; break;
            case DT_JMPREL: jmprel_addr = dyn.d_un.d_ptr; break;
            case DT_PLTRELSZ: jmprel_size = dyn.d_un.d_val; break;
            case DT_INIT: init_addr = dyn.d_un.d_ptr; break;
            case DT_INIT_ARRAY: init_array_addr = dyn.d_un.d_ptr; break;
            case DT_INIT_ARRAYSZ: init_array_size = dyn.d_un.d_val; break;
            case DT_NEEDED: needed_offsets.push_back(dyn.d_un.d_val); break;
            default: break;
        }
    }
    if (!symtab_addr || !strtab_addr || strsz == 0) {
        error = "missing dynamic symbol table";
        return false;
    }
    const auto *symtab = reinterpret_cast<const Elf64_Sym *>(base + symtab_addr);
    const char *strtab = reinterpret_cast<const char *>(base + strtab_addr);
    auto sym_name = [&](Elf64_Xword index) -> const char * {
        const Elf64_Sym &sym = symtab[index];
        if (sym.st_name >= strsz) return nullptr;
        return strtab + sym.st_name;
    };
    // Locate resident dependencies without forcing them into the global symbol
    // scope: the real Injector and its deps are commonly loaded RTLD_LOCAL.
    // Resolve symbols against each dependency's own handle instead of promoting
    // process-wide visibility.
    struct ResidentLib {
        std::string base;
        std::string path;
    };
    std::vector<ResidentLib> resident;
    {
        static const auto collect = [](struct dl_phdr_info *info, std::size_t, void *data) {
            auto &out = *static_cast<std::vector<ResidentLib> *>(data);
            if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
            const std::string path(info->dlpi_name);
            const auto slash = path.find_last_of('/');
            out.push_back({slash == std::string::npos ? path : path.substr(slash + 1), path});
            return 0;
        };
        dl_iterate_phdr(collect, &resident);
    }
    std::vector<void *> dependency_handles;
    for (auto offset : needed_offsets) {
        if (offset >= strsz) continue;
        const char *name = strtab + offset;
        if (!name[0]) continue;
        void *handle = nullptr;
        for (const auto &lib : resident) {
            if (lib.base == name) {
                handle = dlopen(lib.path.c_str(), RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL);
                if (handle) break;
            }
        }
        if (!handle) handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);
        if (handle) dependency_handles.push_back(handle);
    }

    const auto resolve_external = [&](const char *name) -> std::uintptr_t {
        if (!name || !name[0]) return 0;
        if (void *address = dlsym(RTLD_DEFAULT, name)) {
            return reinterpret_cast<std::uintptr_t>(address);
        }
        for (void *handle : dependency_handles) {
            if (void *address = dlsym(handle, name)) {
                return reinterpret_cast<std::uintptr_t>(address);
            }
        }
        return 0;
    };

    std::set<std::uintptr_t> applied;
    auto apply_rela_table = [&](std::uintptr_t table, std::size_t size) -> bool {
        if (!table || size == 0) return true;
        if (size % sizeof(Elf64_Rela)) {
            error = "invalid ELF RELA table size";
            return false;
        }
        const auto *relas = reinterpret_cast<const Elf64_Rela *>(base + table);
        const std::size_t count = size / sizeof(Elf64_Rela);
        for (std::size_t i = 0; i < count; ++i) {
            const auto &rela = relas[i];
            if (!applied.insert(rela.r_offset).second) continue;
            if (rela.r_offset >= span) {
                error = "relocation outside mapped image";
                return false;
            }
            const auto type = ELF64_R_TYPE(rela.r_info);
            const auto sym_index = ELF64_R_SYM(rela.r_info);
            const char *name = sym_index ? sym_name(sym_index) : nullptr;
            const bool undefined = sym_index != 0 && symtab[sym_index].st_shndx == SHN_UNDEF;
            const bool weak = undefined && ELF64_ST_BIND(symtab[sym_index].st_info) == STB_WEAK;
            const bool deferred = undefined && name && catalog.recognizes(name);
            auto *location = reinterpret_cast<void *>(base + rela.r_offset);
            switch (type) {
                case R_X86_64_NONE: break;
                case R_X86_64_RELATIVE: {
                    const auto value = reinterpret_cast<std::uintptr_t>(base) +
                                       static_cast<std::uintptr_t>(rela.r_addend);
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_GLOB_DAT:
                case R_X86_64_JUMP_SLOT: {
                    if (deferred) break;
                    const auto value = undefined ? resolve_external(name)
                                                 : reinterpret_cast<std::uintptr_t>(base) + symtab[sym_index].st_value;
                    if (!value && undefined && !weak) {
                        error = std::string("unresolved ELF import: ") + (name ? name : "?");
                        return false;
                    }
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_64: {
                    if (deferred) break;
                    const auto base_value = undefined
                        ? resolve_external(name)
                        : reinterpret_cast<std::uintptr_t>(base) + symtab[sym_index].st_value;
                    if (!base_value && undefined && !weak) {
                        error = std::string("unresolved ELF import: ") + (name ? name : "?");
                        return false;
                    }
                    const auto value = base_value + static_cast<std::uintptr_t>(rela.r_addend);
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_IRELATIVE: {
                    const auto resolver = reinterpret_cast<std::uintptr_t (*)()>(
                        reinterpret_cast<std::uintptr_t>(base) +
                        static_cast<std::uintptr_t>(rela.r_addend));
                    const auto value = resolver();
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                default:
                    error = "unsupported ELF relocation type " + std::to_string(type);
                    return false;
            }
        }
        return true;
    };
    if (!apply_rela_table(rela_addr, rela_size)) return false;
    if (!apply_rela_table(jmprel_addr, jmprel_size)) return false;

    // Export table for providers and lifecycle entrypoints.
    const auto *dynsym = reinterpret_cast<const Elf64_Sym *>(base + symtab_addr);
    std::size_t sym_count = dynsym_size / sizeof(Elf64_Sym);
    if (!sym_count && strtab_addr > symtab_addr) sym_count = (strtab_addr - symtab_addr) / sizeof(Elf64_Sym);
    (void)dynstr_size;
    for (std::size_t i = 1; i < sym_count; ++i) {
        const Elf64_Sym &sym = dynsym[i];
        if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) continue;
        const unsigned bind = ELF64_ST_BIND(sym.st_info);
        if (bind != STB_GLOBAL && bind != STB_WEAK) continue;
        const unsigned visibility = ELF64_ST_VISIBILITY(sym.st_other);
        if (visibility != STV_DEFAULT && visibility != STV_PROTECTED) continue;
        if (sym.st_name >= strsz) continue;
        const char *name = strtab + sym.st_name;
        if (!name[0]) continue;
        out.exports.emplace(name, reinterpret_cast<std::uintptr_t>(base) + sym.st_value);
    }
    if (init_addr) out.initializers.push_back(reinterpret_cast<std::uintptr_t>(base) + init_addr);
    if (init_array_addr && init_array_size) {
        if (init_array_size % sizeof(std::uintptr_t)) {
            error = "invalid DT_INIT_ARRAY size";
            return false;
        }
        const auto *array = reinterpret_cast<const std::uintptr_t *>(base + init_array_addr);
        for (std::size_t i = 0; i < init_array_size / sizeof(std::uintptr_t); ++i) {
            if (array[i] && array[i] != static_cast<std::uintptr_t>(-1)) {
                out.initializers.push_back(array[i]);
            }
        }
    }
    guard.release();
    return true;
}

} // namespace ds::plugin

#else

namespace ds::plugin {
bool load_native_elf(std::string_view, const native_sdk::ContractSymbols &,
                     LoadedNativeElf &, std::string &error) {
    error = "native ELF loader is only implemented on Linux";
    return false;
}
} // namespace ds::plugin

#endif
