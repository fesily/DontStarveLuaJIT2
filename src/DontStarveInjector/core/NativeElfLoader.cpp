#include "NativeElfLoader.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
#  include <dlfcn.h>
#  include <elf.h>
#  include <link.h>
#  include <sys/mman.h>
#  include <unistd.h>
#endif

namespace ds::plugin {

namespace {

#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)

constexpr std::size_t kPage = 4096;
constexpr std::size_t kFirstSyntheticTlsModule = 0x40000000ull;

std::size_t align_up(std::size_t value, std::size_t alignment) {
    if (alignment == 0) alignment = 1;
    return (value + alignment - 1) & ~(alignment - 1);
}

std::size_t align_down(std::size_t value, std::size_t alignment) {
    if (alignment == 0) alignment = 1;
    return value & ~(alignment - 1);
}

bool checked_add(std::uintptr_t a, std::uintptr_t b, std::uintptr_t &out) {
    if (b > std::numeric_limits<std::uintptr_t>::max() - a) return false;
    out = a + b;
    return true;
}

bool range_contains(const std::vector<native_sdk::host::ImageRange> &ranges,
                    std::size_t offset, std::size_t width) {
    return std::any_of(ranges.begin(), ranges.end(), [&](auto range) {
        return range.end <= std::numeric_limits<std::size_t>::max() &&
               range.begin <= offset && offset < range.end &&
               width <= range.end - offset;
    });
}

struct Section {
    std::string name;
    std::size_t address = 0;
    std::size_t offset = 0;
    std::size_t size = 0;
};

struct FrameApi {
    void (*reg)(const void *) = nullptr;
    void (*dereg)(const void *) = nullptr;
};

FrameApi frame_api() {
    static FrameApi api{};
    static std::once_flag once;
    std::call_once(once, [] {
        void *handle = dlopen("libgcc_s.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!handle) return;
        api.reg = reinterpret_cast<void (*)(const void *)>(dlsym(handle, "__register_frame"));
        api.dereg = reinterpret_cast<void (*)(const void *)>(dlsym(handle, "__deregister_frame"));
        if (!api.reg || !api.dereg) {
            api = {};
            dlclose(handle);
        }
    });
    return api;
}

struct TlsIndex {
    std::size_t module = 0;
    std::size_t offset = 0;
};

using RealTlsGetAddr = void *(*)(TlsIndex *);

RealTlsGetAddr real_tls_get_addr() {
    static RealTlsGetAddr fn = [] () -> RealTlsGetAddr {
        void *handle = dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL);
        if (!handle) handle = dlopen("libc.so.6", RTLD_NOW | RTLD_LOCAL);
        if (!handle) return nullptr;
        return reinterpret_cast<RealTlsGetAddr>(dlsym(handle, "__tls_get_addr"));
    }();
    return fn;
}

struct TlsModule {
    std::size_t id = 0;
    std::size_t size = 0;
    std::size_t align = 1;
    std::vector<std::uint8_t> init;
    // Thread ids that currently own a synthetic TLS block for this module.
    // Cleared by each thread's ThreadTlsState destructor and by
    // forget_thread_tls_module(). Immortal registry storage keeps thread-exit
    // cleanup safe during process shutdown.
    std::set<std::thread::id> users;
};

std::mutex &tls_registry_mutex() {
    static auto *mutex = new std::mutex();
    return *mutex;
}

std::map<std::size_t, TlsModule> &tls_registry() {
    static auto *registry = new std::map<std::size_t, TlsModule>();
    return *registry;
}

std::size_t next_tls_module_id() {
    static std::size_t next = kFirstSyntheticTlsModule;
    return next++;
}

std::size_t register_tls_module(std::size_t size, std::size_t align,
                                const std::uint8_t *init, std::size_t init_size,
                                std::string &error) {
    if (align == 0) align = 1;
    if ((align & (align - 1)) != 0 || align > 4096 || size == 0 ||
        init_size > size || size > (1u << 20)) {
        error = "invalid PT_TLS size or alignment";
        return 0;
    }
    std::lock_guard lock(tls_registry_mutex());
    const auto id = next_tls_module_id();
    TlsModule module;
    module.id = id;
    module.size = size;
    module.align = align;
    module.init.assign(init, init + init_size);
    module.init.resize(size, 0);
    tls_registry().emplace(id, std::move(module));
    return id;
}

void unregister_tls_module(std::size_t id) {
    if (!id) return;
    std::lock_guard lock(tls_registry_mutex());
    tls_registry().erase(id);
}

struct TlsAllocation {
    struct Free {
        void operator()(void *ptr) const noexcept { std::free(ptr); }
    };
    std::unique_ptr<void, Free> block;
};

// Per-thread synthetic TLS blocks are allocated lazily. The map itself is
// template-owned by the host, not by the custom-mapped plugin.
struct ThreadTlsState {
    std::map<std::size_t, TlsAllocation> blocks;
    ~ThreadTlsState() {
        if (blocks.empty()) return;
        const auto self = std::this_thread::get_id();
        std::lock_guard lock(tls_registry_mutex());
        for (const auto &[id, allocation] : blocks) {
            (void) allocation;
            auto module = tls_registry().find(id);
            if (module != tls_registry().end()) module->second.users.erase(self);
        }
    }
};

ThreadTlsState &thread_tls_state() {
    thread_local ThreadTlsState state;
    return state;
}

std::map<std::size_t, TlsAllocation> &thread_tls_blocks() {
    return thread_tls_state().blocks;
}

void forget_thread_tls_module(std::size_t id) {
    if (!id) return;
    const auto erased = thread_tls_blocks().erase(id);
    (void) erased;
    std::lock_guard lock(tls_registry_mutex());
    auto module = tls_registry().find(id);
    if (module != tls_registry().end()) module->second.users.erase(std::this_thread::get_id());
}

bool tls_module_has_other_thread_users(std::size_t id, std::thread::id self) {
    std::lock_guard lock(tls_registry_mutex());
    const auto module = tls_registry().find(id);
    if (module == tls_registry().end()) return false;
    for (const auto &user : module->second.users) {
        if (user != self) return true;
    }
    return false;
}

void *host_tls_get_addr(void *raw_index) {
    if (!raw_index) return nullptr;
    const auto &index = *static_cast<const TlsIndex *>(raw_index);
    {
        TlsModule module;
        {
            std::lock_guard lock(tls_registry_mutex());
            const auto it = tls_registry().find(index.module);
            if (it != tls_registry().end()) module = it->second;
        }
        if (!module.id) {
            const auto real = real_tls_get_addr();
            return real ? real(const_cast<TlsIndex *>(&index)) : nullptr;
        }
        auto &blocks = thread_tls_blocks();
        auto &slot = blocks[index.module];
        if (!slot.block) {
            void *memory = nullptr;
            const std::size_t alloc_align = std::max<std::size_t>(module.align, alignof(void *));
            if (posix_memalign(&memory, alloc_align, module.size) != 0 || !memory) return nullptr;
            std::memcpy(memory, module.init.data(), module.size);
            slot.block.reset(memory);
            std::lock_guard lock(tls_registry_mutex());
            auto registered = tls_registry().find(index.module);
            if (registered != tls_registry().end())
                registered->second.users.insert(std::this_thread::get_id());
        }
        return static_cast<std::uint8_t *>(slot.block.get()) + index.offset;
    }
}

struct ResidentTlsModule {
    std::size_t modid = 0;
    std::size_t size = 0;
    void *data = nullptr;
};

int collect_resident_tls(dl_phdr_info *info, std::size_t, void *opaque) {
    auto &out = *static_cast<std::vector<ResidentTlsModule> *>(opaque);
    if (!info || !info->dlpi_tls_modid || !info->dlpi_phdr) return 0;
    std::size_t tls_size = 0;
    for (std::uint16_t i = 0; i < info->dlpi_phnum; ++i) {
        const auto &phdr = info->dlpi_phdr[i];
        if (phdr.p_type == PT_TLS && phdr.p_memsz != 0) {
            tls_size = static_cast<std::size_t>(phdr.p_memsz);
            break;
        }
    }
    if (tls_size) {
        out.push_back({info->dlpi_tls_modid, tls_size, info->dlpi_tls_data});
    }
    return 0;
}

struct TlsRef {
    std::size_t modid = 0;
    std::size_t offset = 0;
    std::size_t size = 0;
};

bool find_external_tls_ref(std::uintptr_t address, TlsRef &out, std::string &error) {
    std::vector<ResidentTlsModule> modules;
    dl_iterate_phdr(collect_resident_tls, &modules);
    const auto real = real_tls_get_addr();
    for (const auto &module : modules) {
        void *base = module.data;
        if (!base && real) {
            TlsIndex index{module.modid, 0};
            base = real(&index);
        }
        if (!base) continue;
        const auto begin = reinterpret_cast<std::uintptr_t>(base);
        const auto end = begin + module.size;
        if (address >= begin && address < end) {
            out.modid = module.modid;
            out.offset = static_cast<std::size_t>(address - begin);
            out.size = module.size;
            return true;
        }
    }
    (void)error;
    error = "TLS symbol does not belong to a resident dynamic TLS module";
    return false;
}

struct MappedGuard {
    void *base = nullptr;
    std::size_t size = 0;
    ~MappedGuard() {
        if (base && base != MAP_FAILED) munmap(base, size);
    }
    void release() { base = nullptr; }
};

struct ElfSections {
    std::vector<Section> items;
    bool present = false;
};

bool read_sections(std::string_view bytes, const Elf64_Ehdr &ehdr, ElfSections &out,
                   std::string &error) {
    if (ehdr.e_shoff == 0) return true;
    if (ehdr.e_shentsize != sizeof(Elf64_Shdr) || ehdr.e_shnum == 0 ||
        ehdr.e_shstrndx >= ehdr.e_shnum) {
        error = "invalid ELF section header table";
        return false;
    }
    std::uintptr_t table_end = 0;
    if (!checked_add(static_cast<std::uintptr_t>(ehdr.e_shoff),
                     static_cast<std::uintptr_t>(ehdr.e_shnum) * sizeof(Elf64_Shdr), table_end) ||
        table_end > bytes.size()) {
        error = "truncated ELF section header table";
        return false;
    }
    std::vector<Elf64_Shdr> headers;
    headers.reserve(ehdr.e_shnum);
    for (std::uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr shdr{};
        const std::size_t offset = static_cast<std::size_t>(ehdr.e_shoff) +
                                   static_cast<std::size_t>(i) * sizeof(Elf64_Shdr);
        if (offset > bytes.size() || sizeof(shdr) > bytes.size() - offset) {
            error = "truncated ELF section header";
            return false;
        }
        std::memcpy(&shdr, bytes.data() + offset, sizeof(shdr));
        headers.push_back(shdr);
    }
    const auto &str_header = headers[ehdr.e_shstrndx];
    if (str_header.sh_offset > bytes.size() || str_header.sh_size > bytes.size() - str_header.sh_offset) {
        error = "invalid ELF section name string table";
        return false;
    }
    const char *str_table = bytes.data() + str_header.sh_offset;
    out.items.reserve(headers.size());
    for (const auto &shdr : headers) {
        std::string name;
        if (shdr.sh_name < str_header.sh_size) {
            const std::size_t limit = str_header.sh_size - shdr.sh_name;
            const char *start = str_table + shdr.sh_name;
            const std::size_t len = strnlen(start, limit);
            if (len < limit) name.assign(start, len);
        }
        out.items.push_back(Section{std::move(name), static_cast<std::size_t>(shdr.sh_addr),
                                    static_cast<std::size_t>(shdr.sh_offset),
                                    static_cast<std::size_t>(shdr.sh_size)});
    }
    out.present = true;
    return true;
}

const Section *find_section(const ElfSections &sections, std::string_view name) {
    for (const auto &section : sections.items) {
        if (section.name == name) return &section;
    }
    return nullptr;
}

bool validate_eh_frame(const std::uint8_t *base, std::size_t address, std::size_t size,
                       std::string &error) {
    if (!size) return true;
    if (address > std::numeric_limits<std::size_t>::max() - size) {
        error = ".eh_frame range overflow";
        return false;
    }
    const std::uint8_t *frame = base + address;
    struct Record {
        std::size_t offset = 0;
        std::size_t body = 0;
        std::size_t end = 0;
        std::uint32_t cie_pointer = 0;
    };
    std::vector<Record> records;
    std::size_t pos = 0;
    bool terminated = false;
    while (pos < size) {
        if (size - pos < 4) {
            error = "truncated .eh_frame length";
            return false;
        }
        std::uint32_t length = 0;
        std::memcpy(&length, frame + pos, sizeof(length));
        if (length == 0) {
            terminated = true;
            for (std::size_t rest = pos + 4; rest < size; ++rest) {
                if (frame[rest] != 0) {
                    error = ".eh_frame has non-zero bytes after terminator";
                    return false;
                }
            }
            break;
        }
        std::size_t header = 4;
        std::size_t body_length = length;
        if (length == 0xffffffffu) {
            if (size - pos < 12) {
                error = "truncated .eh_frame extended length";
                return false;
            }
            std::uint64_t extended = 0;
            std::memcpy(&extended, frame + pos + 4, sizeof(extended));
            if (extended > std::numeric_limits<std::size_t>::max() ||
                extended > std::numeric_limits<std::size_t>::max() - 12) {
                error = ".eh_frame extended length overflow";
                return false;
            }
            if (extended > size - pos - 12) {
                error = ".eh_frame record extends past section";
                return false;
            }
            header = 12;
            body_length = static_cast<std::size_t>(extended);
        } else if (length > size - pos - 4) {
            error = ".eh_frame record extends past section";
            return false;
        }
        const std::size_t body = pos + header;
        if (body_length < 4 || body_length > size - body) {
            error = "truncated .eh_frame record";
            return false;
        }
        Record record{pos, body, body + body_length, 0};
        std::memcpy(&record.cie_pointer, frame + body, sizeof(record.cie_pointer));
        records.push_back(record);
        pos = record.end;
    }
    if (!terminated) {
        error = "unterminated .eh_frame section";
        return false;
    }
    std::map<std::size_t, bool> starts;
    for (const auto &record : records) starts.emplace(record.offset, record.cie_pointer == 0);
    for (const auto &record : records) {
        if (record.cie_pointer == 0) continue;
        if (record.cie_pointer > record.body ||
            !starts.contains(record.body - record.cie_pointer) ||
            !starts.at(record.body - record.cie_pointer)) {
            error = ".eh_frame FDE CIE pointer is outside a CIE";
            return false;
        }
    }
    return true;
}

bool register_eh_frame(LoadedNativeElf &elf, std::string &error) {
    if (elf.eh_frame_registered) return true;
    if (!elf.eh_frame) return true;
    const auto api = frame_api();
    if (!api.reg) {
        error = "libgcc __register_frame is unavailable for .eh_frame registration";
        return false;
    }
    api.reg(elf.mapped_base + elf.eh_frame);
    elf.eh_frame_registered = true;
    return true;
}

#endif // __linux__

} // namespace

bool LoadedNativeElf::has_other_thread_tls_users() const {
#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
    return tls_modid != 0 &&
           tls_module_has_other_thread_users(tls_modid, std::this_thread::get_id());
#else
    return false;
#endif
}

void LoadedNativeElf::pin_resident() {
    resident_pinned = true;
}

void LoadedNativeElf::reset() {
    bool pinned_tls = resident_pinned;
#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
    // Custom-mapped ELF TLS is single-thread synthetic TLS. If another live
    // thread has already materialized a block for this module, production
    // modules stay resident (pinned): only the calling thread's slot is
    // forgotten, and the image/registry are intentionally not reclaimed.
    // Callers pinning a module must also pin its custom SDK dependency closure
    // (see NativeModuleHost::Impl::~Impl) so strong imports stay resident.
    if (tls_modid) {
        if (!pinned_tls)
            pinned_tls = tls_module_has_other_thread_users(tls_modid, std::this_thread::get_id());
        if (pinned_tls) forget_thread_tls_module(tls_modid);
    }
#endif
    if (pinned_tls) {
        // Pinned resident module: skip finalization/unmap/dlclose and leave the
        // synthetic TLS registry entry for the other live threads. The object
        // drops its bookkeeping; the mapping deliberately remains owned by the
        // process until exit. Only the current thread's synthetic slot was
        // released; arbitrary cross-live-thread thread_local unload is not
        // supported and is never claimed here.
        tls_modid = 0;
        resident_pinned = false;
        dependency_handles.clear();
        mapped_base = nullptr;
        mapped_size = 0;
        eh_frame = 0;
        eh_frame_registered = false;
        protected_pages = false;
        initialized = false;
        resident = {};
        soname.clear();
        exports.clear();
        initializers.clear();
        finalizers.clear();
        fini = 0;
        segments.clear();
        relro_pages.clear();
        return;
    }
    // Only images that completed run_native_elf_initializers() may run
    // DT_FINI_ARRAY/DT_FINI. A module that mapped but failed linking before
    // constructors ran must not execute destructors on uninitialized state.
    // Finalizers run while the module's TLS, image, .eh_frame and dependencies
    // are still live.
    if (mapped_base && initialized) {
        for (auto it = finalizers.rbegin(); it != finalizers.rend(); ++it) {
            if (*it) reinterpret_cast<void (*)()>(*it)();
        }
        if (fini) reinterpret_cast<void (*)()>(fini)();
    }
#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
    if (tls_modid) {
        forget_thread_tls_module(tls_modid);
        unregister_tls_module(tls_modid);
        tls_modid = 0;
    }
    if (eh_frame_registered && eh_frame && mapped_base) {
        const auto api = frame_api();
        if (api.dereg) api.dereg(mapped_base + eh_frame);
    }
#endif
    eh_frame_registered = false;
    tls_modid = 0;
#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
    if (mapped_base && mapped_size) munmap(mapped_base, mapped_size);
    for (auto it = dependency_handles.rbegin(); it != dependency_handles.rend(); ++it) {
        if (*it) dlclose(*it);
    }
#endif
    dependency_handles.clear();
    mapped_base = nullptr;
    mapped_size = 0;
    eh_frame = 0;
    protected_pages = false;
    initialized = false;
    resident_pinned = false;
    resident = {};
    soname.clear();
    exports.clear();
    initializers.clear();
    finalizers.clear();
    fini = 0;
    segments.clear();
    relro_pages.clear();
}

LoadedNativeElf::~LoadedNativeElf() {
    reset();
}

LoadedNativeElf::LoadedNativeElf(LoadedNativeElf &&other) noexcept {
    *this = std::move(other);
}

LoadedNativeElf &LoadedNativeElf::operator=(LoadedNativeElf &&other) noexcept {
    if (this == &other) return *this;
    reset();
    resident = std::move(other.resident);
    soname = std::move(other.soname);
    exports = std::move(other.exports);
    initializers = std::move(other.initializers);
    finalizers = std::move(other.finalizers);
    fini = other.fini;
    dependency_handles = std::move(other.dependency_handles);
    segments = std::move(other.segments);
    relro_pages = std::move(other.relro_pages);
    mapped_base = other.mapped_base;
    mapped_size = other.mapped_size;
    eh_frame = other.eh_frame;
    eh_frame_registered = other.eh_frame_registered;
    protected_pages = other.protected_pages;
    initialized = other.initialized;
    tls_modid = other.tls_modid;
    resident_pinned = other.resident_pinned;
    other.mapped_base = nullptr;
    other.mapped_size = 0;
    other.eh_frame = 0;
    other.eh_frame_registered = false;
    other.protected_pages = false;
    other.initialized = false;
    other.tls_modid = 0;
    other.resident_pinned = false;
    other.resident = {};
    other.soname.clear();
    other.exports.clear();
    other.initializers.clear();
    other.finalizers.clear();
    other.fini = 0;
    other.dependency_handles.clear();
    other.segments.clear();
    other.relro_pages.clear();
    return *this;
}

#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)

bool load_native_elf(std::string_view bytes,
                     const native_sdk::ContractSymbols &catalog,
                     LoadedNativeElf &out, std::string &error) {
    out.reset();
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
    std::uintptr_t phdr_end = 0;
    if (!checked_add(static_cast<std::uintptr_t>(ehdr.e_phoff),
                     static_cast<std::uintptr_t>(ehdr.e_phnum) * sizeof(Elf64_Phdr), phdr_end) ||
        phdr_end > bytes.size()) {
        error = "truncated ELF program headers";
        return false;
    }
    std::vector<Elf64_Phdr> phdrs;
    phdrs.reserve(ehdr.e_phnum);
    for (std::uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr phdr{};
        const std::size_t offset = static_cast<std::size_t>(ehdr.e_phoff) +
                                   static_cast<std::size_t>(i) * sizeof(Elf64_Phdr);
        if (offset > bytes.size() || sizeof(phdr) > bytes.size() - offset) {
            error = "truncated ELF program header";
            return false;
        }
        std::memcpy(&phdr, bytes.data() + offset, sizeof(phdr));
        phdrs.push_back(phdr);
    }

    ElfSections sections;
    if (!read_sections(bytes, ehdr, sections, error)) return false;

    const Elf64_Phdr *tls_phdr = nullptr;
    const Elf64_Phdr *relro_phdr = nullptr;
    const Elf64_Phdr *dynamic = nullptr;
    std::uintptr_t min_vaddr = std::numeric_limits<std::uintptr_t>::max();
    std::uintptr_t max_vaddr = 0;
    for (const auto &phdr : phdrs) {
        if (phdr.p_type == PT_TLS) {
            if (tls_phdr) {
                error = "multiple PT_TLS segments";
                return false;
            }
            tls_phdr = &phdr;
        }
        if (phdr.p_type == PT_GNU_RELRO) {
            if (relro_phdr) {
                error = "multiple PT_GNU_RELRO segments";
                return false;
            }
            relro_phdr = &phdr;
        }
        if (phdr.p_type == PT_DYNAMIC) {
            if (dynamic) {
                error = "multiple PT_DYNAMIC segments";
                return false;
            }
            dynamic = &phdr;
        }
        if (phdr.p_type != PT_LOAD || phdr.p_memsz == 0) continue;
        if (phdr.p_filesz > phdr.p_memsz || phdr.p_offset > bytes.size() ||
            phdr.p_filesz > bytes.size() - phdr.p_offset ||
            phdr.p_vaddr > std::numeric_limits<std::uintptr_t>::max() - phdr.p_memsz) {
            error = "invalid ELF PT_LOAD bounds";
            return false;
        }
        const auto page = static_cast<std::uintptr_t>(phdr.p_vaddr & ~(kPage - 1));
        const auto end = static_cast<std::uintptr_t>(phdr.p_vaddr + phdr.p_memsz);
        if (end > std::numeric_limits<std::uintptr_t>::max() - (kPage - 1)) {
            error = "ELF PT_LOAD range overflow";
            return false;
        }
        min_vaddr = std::min(min_vaddr, page);
        max_vaddr = std::max(max_vaddr, static_cast<std::uintptr_t>(align_up(end, kPage)));
    }
    if (min_vaddr == std::numeric_limits<std::uintptr_t>::max() || max_vaddr == 0) {
        error = "ELF object has no loadable segments";
        return false;
    }
    if (min_vaddr != 0) {
        error = "ELF load base is not zero";
        return false;
    }
    if (!dynamic) {
        error = "missing PT_DYNAMIC";
        return false;
    }
    if (dynamic->p_vaddr > max_vaddr || dynamic->p_memsz > max_vaddr - dynamic->p_vaddr ||
        dynamic->p_vaddr + dynamic->p_memsz > max_vaddr) {
        error = "PT_DYNAMIC outside mapped image";
        return false;
    }
    if (dynamic->p_filesz > dynamic->p_memsz ||
        dynamic->p_offset > bytes.size() || dynamic->p_filesz > bytes.size() - dynamic->p_offset) {
        error = "invalid PT_DYNAMIC bounds";
        return false;
    }
    if (tls_phdr) {
        if (tls_phdr->p_filesz > tls_phdr->p_memsz || tls_phdr->p_offset > bytes.size() ||
            tls_phdr->p_filesz > bytes.size() - tls_phdr->p_offset ||
            tls_phdr->p_vaddr > max_vaddr || tls_phdr->p_memsz > max_vaddr - tls_phdr->p_vaddr) {
            error = "invalid PT_TLS bounds";
            return false;
        }
        if (tls_phdr->p_align != 0 && (tls_phdr->p_align & (tls_phdr->p_align - 1)) != 0) {
            error = "PT_TLS alignment is not a power of two";
            return false;
        }
    }
    if (relro_phdr) {
        if (relro_phdr->p_vaddr > max_vaddr ||
            relro_phdr->p_memsz > max_vaddr - relro_phdr->p_vaddr) {
            error = "PT_GNU_RELRO outside mapped image";
            return false;
        }
    }

    const std::size_t span = static_cast<std::size_t>(max_vaddr);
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
            std::memcpy(base + phdr.p_vaddr, bytes.data() + phdr.p_offset,
                        static_cast<std::size_t>(phdr.p_filesz));
        }
        if (phdr.p_memsz > phdr.p_filesz) {
            std::memset(base + phdr.p_vaddr + phdr.p_filesz, 0,
                        static_cast<std::size_t>(phdr.p_memsz - phdr.p_filesz));
        }
        const native_sdk::host::ImageRange range{
            static_cast<std::size_t>(phdr.p_vaddr),
            static_cast<std::size_t>(phdr.p_vaddr + phdr.p_memsz)};
        if (phdr.p_flags & PF_R) out.resident.readable.push_back(range);
        if (phdr.p_flags & PF_W) out.resident.writable.push_back(range);
        if (phdr.p_flags & PF_X) out.resident.executable.push_back(range);
        int prot = 0;
        if (phdr.p_flags & PF_R) prot |= PROT_READ;
        if (phdr.p_flags & PF_W) prot |= PROT_WRITE;
        if (phdr.p_flags & PF_X) prot |= PROT_EXEC;
        const auto page_begin = static_cast<std::size_t>(phdr.p_vaddr & ~(kPage - 1));
        const auto page_end = align_up(static_cast<std::size_t>(phdr.p_vaddr + phdr.p_memsz), kPage);
        out.segments.push_back({page_begin, page_end, prot});
    }
    out.resident.base = base;
    out.resident.size = span;
    const auto readable_range = [&](std::size_t offset, std::size_t width) {
        return range_contains(out.resident.readable, offset, width);
    };
    if (!readable_range(static_cast<std::size_t>(dynamic->p_vaddr),
                        static_cast<std::size_t>(dynamic->p_memsz))) {
        error = "PT_DYNAMIC outside readable PT_LOAD segment";
        out.reset();
        return false;
    }

    std::size_t tls_id = 0;
    if (tls_phdr) {
        tls_id = register_tls_module(
            static_cast<std::size_t>(tls_phdr->p_memsz),
            static_cast<std::size_t>(tls_phdr->p_align ? tls_phdr->p_align : 1),
            reinterpret_cast<const std::uint8_t *>(bytes.data() + tls_phdr->p_offset),
            static_cast<std::size_t>(tls_phdr->p_filesz), error);
        if (!tls_id) {
            out.reset();
            return false;
        }
        out.tls_modid = tls_id;
    }
    auto fail_after_map = [&] (const std::string &message) -> bool {
        error = message;
        out.reset();
        return false;
    };

    std::uintptr_t symtab_addr = 0, strtab_addr = 0, rela_addr = 0, jmprel_addr = 0;
    std::uintptr_t hash_addr = 0, hash_size = 0;
    std::uintptr_t init_addr = 0, init_array_addr = 0;
    std::uintptr_t fini_addr = 0, fini_array_addr = 0;
    std::size_t rela_size = 0, jmprel_size = 0, strsz = 0;
    std::size_t init_array_size = 0, fini_array_size = 0;
    std::vector<std::uintptr_t> needed_offsets;
    const auto dynamic_begin = static_cast<std::size_t>(dynamic->p_vaddr);
    const auto dynamic_end = dynamic_begin + static_cast<std::size_t>(dynamic->p_memsz);
    bool saw_null = false;
    for (std::size_t pos = dynamic_begin; pos + sizeof(Elf64_Dyn) <= dynamic_end;
         pos += sizeof(Elf64_Dyn)) {
        Elf64_Dyn dyn{};
        std::memcpy(&dyn, base + pos, sizeof(dyn));
        if (dyn.d_tag == DT_NULL) {
            saw_null = true;
            break;
        }
        switch (dyn.d_tag) {
            case DT_SYMTAB: symtab_addr = dyn.d_un.d_ptr; break;
            case DT_STRTAB: strtab_addr = dyn.d_un.d_ptr; break;
            case DT_STRSZ: strsz = static_cast<std::size_t>(dyn.d_un.d_val); break;
            case DT_RELA: rela_addr = dyn.d_un.d_ptr; break;
            case DT_RELASZ: rela_size = static_cast<std::size_t>(dyn.d_un.d_val); break;
            case DT_JMPREL: jmprel_addr = dyn.d_un.d_ptr; break;
            case DT_PLTRELSZ: jmprel_size = static_cast<std::size_t>(dyn.d_un.d_val); break;
            case DT_HASH:
                hash_addr = dyn.d_un.d_ptr;
                break;
            case DT_INIT: init_addr = dyn.d_un.d_ptr; break;
            case DT_INIT_ARRAY: init_array_addr = dyn.d_un.d_ptr; break;
            case DT_INIT_ARRAYSZ: init_array_size = static_cast<std::size_t>(dyn.d_un.d_val); break;
            case DT_FINI: fini_addr = dyn.d_un.d_ptr; break;
            case DT_FINI_ARRAY: fini_array_addr = dyn.d_un.d_ptr; break;
            case DT_FINI_ARRAYSZ: fini_array_size = static_cast<std::size_t>(dyn.d_un.d_val); break;
            case DT_NEEDED: needed_offsets.push_back(static_cast<std::uintptr_t>(dyn.d_un.d_val)); break;
            default: break;
        }
    }
    if (!saw_null) {
        error = "unterminated PT_DYNAMIC table";
        out.reset();
        return false;
    }
    if (!symtab_addr || !strtab_addr || strsz == 0 ||
        !readable_range(static_cast<std::size_t>(strtab_addr), strsz)) {
        error = "dynamic string table outside readable PT_LOAD segment";
        out.reset();
        return false;
    }
    std::size_t sym_count = 0;
    if (const auto *dynsym = find_section(sections, ".dynsym")) {
        if (dynsym->size % sizeof(Elf64_Sym)) {
            error = "invalid .dynsym size";
            out.reset();
            return false;
        }
        sym_count = dynsym->size / sizeof(Elf64_Sym);
    } else if (hash_addr && hash_addr <= span && span - hash_addr >= 8) {
        std::uint32_t nchain = 0;
        std::memcpy(&nchain, base + hash_addr + 4, sizeof(nchain));
        sym_count = nchain;
    }
    if (!sym_count || !readable_range(static_cast<std::size_t>(symtab_addr),
                                      sym_count * sizeof(Elf64_Sym))) {
        error = "dynamic symbol table outside readable PT_LOAD segment";
        out.reset();
        return false;
    }
    const auto *symtab = reinterpret_cast<const Elf64_Sym *>(base + symtab_addr);
    const char *strtab = reinterpret_cast<const char *>(base + strtab_addr);
    auto sym_name = [&](Elf64_Xword index) -> const char * {
        if (index >= sym_count) return nullptr;
        const auto &sym = symtab[index];
        if (sym.st_name >= strsz) return nullptr;
        const char *name = strtab + sym.st_name;
        const std::size_t remaining = strsz - sym.st_name;
        if (std::memchr(name, '\0', remaining) == nullptr) return nullptr;
        return name;
    };
    auto readable_symbol = [&](std::size_t offset, std::size_t width) {
        return range_contains(out.resident.readable, offset, width);
    };
    auto writable_symbol = [&](std::size_t offset, std::size_t width) {
        return range_contains(out.resident.writable, offset, width);
    };
    auto executable_symbol = [&](std::size_t offset) {
        return range_contains(out.resident.executable, offset, 1);
    };
    for (const auto offset : needed_offsets) {
        if (offset >= strsz || std::memchr(strtab + offset, '\0', strsz - offset) == nullptr) {
            error = "invalid DT_NEEDED string offset";
            out.reset();
            return false;
        }
    }

    struct ResidentLib {
        std::string base;
        std::string path;
    };
    std::vector<ResidentLib> resident;
    {
        static const auto collect = [](struct dl_phdr_info *info, std::size_t, void *data) {
            auto &out_libs = *static_cast<std::vector<ResidentLib> *>(data);
            if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
            const std::string path(info->dlpi_name);
            const auto slash = path.find_last_of('/');
            out_libs.push_back({slash == std::string::npos ? path : path.substr(slash + 1), path});
            return 0;
        };
        dl_iterate_phdr(collect, &resident);
    }
    for (auto offset : needed_offsets) {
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
        if (handle) out.dependency_handles.push_back(handle);
    }
    const auto resolve_external = [&](const char *name) -> std::uintptr_t {
        if (!name || !name[0]) return 0;
        if (std::string_view(name) == "__tls_get_addr") {
            return reinterpret_cast<std::uintptr_t>(&host_tls_get_addr);
        }
        if (void *address = dlsym(RTLD_DEFAULT, name)) {
            return reinterpret_cast<std::uintptr_t>(address);
        }
        for (void *handle : out.dependency_handles) {
            if (void *address = dlsym(handle, name)) {
                return reinterpret_cast<std::uintptr_t>(address);
            }
        }
        return 0;
    };

    auto external_tls_ref = [&](const char *name, TlsRef &ref) -> bool {
        const auto address = resolve_external(name);
        if (!address) {
            error = std::string("unresolved external TLS symbol: ") + (name ? name : "?");
            return false;
        }
        return find_external_tls_ref(address, ref, error);
    };

    if (rela_addr && (rela_size % sizeof(Elf64_Rela) != 0 ||
                      !readable_range(static_cast<std::size_t>(rela_addr), rela_size))) {
        error = "invalid DT_RELA bounds or unreadable table";
        out.reset();
        return false;
    }
    if (jmprel_addr && (jmprel_size % sizeof(Elf64_Rela) != 0 ||
                        !readable_range(static_cast<std::size_t>(jmprel_addr), jmprel_size))) {
        error = "invalid DT_JMPREL bounds or unreadable table";
        out.reset();
        return false;
    }
    if (hash_addr && !readable_range(static_cast<std::size_t>(hash_addr), 8)) {
        error = "DT_HASH outside readable PT_LOAD segment";
        out.reset();
        return false;
    }
    if (init_addr && !executable_symbol(init_addr)) {
        error = "DT_INIT outside executable segment";
        out.reset();
        return false;
    }
    if (init_array_addr && (init_array_size % sizeof(std::uintptr_t) != 0 ||
                            !readable_range(static_cast<std::size_t>(init_array_addr), init_array_size))) {
        error = "invalid DT_INIT_ARRAY bounds or unreadable table";
        out.reset();
        return false;
    }
    if (fini_addr && !executable_symbol(fini_addr)) {
        error = "DT_FINI outside executable segment";
        out.reset();
        return false;
    }
    if (fini_array_addr && (fini_array_size % sizeof(std::uintptr_t) != 0 ||
                            !readable_range(static_cast<std::size_t>(fini_array_addr), fini_array_size))) {
        error = "invalid DT_FINI_ARRAY bounds or unreadable table";
        out.reset();
        return false;
    }

    std::set<std::size_t> applied;
    auto apply_rela_table = [&](std::uintptr_t table, std::size_t size) -> bool {
        if (!table || size == 0) return true;
        if (size % sizeof(Elf64_Rela) != 0 || !readable_range(table, size)) {
            error = "invalid or unreadable ELF RELA table";
            return false;
        }
        const std::size_t count = size / sizeof(Elf64_Rela);
        for (std::size_t i = 0; i < count; ++i) {
            Elf64_Rela rela{};
            std::memcpy(&rela, base + table + i * sizeof(Elf64_Rela), sizeof(rela));
            if (!applied.insert(rela.r_offset).second) continue;
            constexpr std::size_t width = sizeof(std::uintptr_t);
            if (rela.r_offset >= span || width > span - rela.r_offset) {
                error = "relocation outside mapped image";
                return false;
            }
            if (!writable_symbol(rela.r_offset, width)) {
                error = "relocation target is not writable";
                return false;
            }
            const auto type = ELF64_R_TYPE(rela.r_info);
            const auto sym_index = ELF64_R_SYM(rela.r_info);
            if (sym_index >= sym_count) {
                error = "relocation symbol index out of bounds";
                return false;
            }
            const Elf64_Sym &symbol = symtab[sym_index];
            const char *name = sym_index ? sym_name(sym_index) : nullptr;
            if (sym_index && !name) {
                error = "relocation symbol name out of bounds";
                return false;
            }
            const bool undefined = sym_index != 0 && symbol.st_shndx == SHN_UNDEF;
            const bool weak = undefined && ELF64_ST_BIND(symbol.st_info) == STB_WEAK;
            const bool deferred = undefined && name && catalog.recognizes(name) &&
                                  (type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT);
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
                    if (undefined && !name) {
                        error = "undefined relocation has no symbol name";
                        return false;
                    }
                    const auto value = undefined ? resolve_external(name)
                                                 : reinterpret_cast<std::uintptr_t>(base) + symbol.st_value;
                    if (!value && undefined && !weak) {
                        error = std::string("unresolved ELF import: ") + name;
                        return false;
                    }
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_64: {
                    if (deferred) {
                        error = std::string("unsupported SDK relocation width: ") + name;
                        return false;
                    }
                    if (undefined && !name) {
                        error = "undefined relocation has no symbol name";
                        return false;
                    }
                    const auto base_value = undefined
                        ? resolve_external(name)
                        : (symbol.st_shndx == SHN_ABS
                               ? static_cast<std::uintptr_t>(symbol.st_value)
                               : reinterpret_cast<std::uintptr_t>(base) + symbol.st_value);
                    if (!base_value && undefined && !weak) {
                        error = std::string("unresolved ELF import: ") + name;
                        return false;
                    }
                    const auto value = base_value + static_cast<std::uintptr_t>(rela.r_addend);
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_IRELATIVE: {
                    std::uintptr_t resolver_addr = 0;
                    if (!checked_add(reinterpret_cast<std::uintptr_t>(base),
                                     static_cast<std::uintptr_t>(rela.r_addend), resolver_addr) ||
                        resolver_addr < reinterpret_cast<std::uintptr_t>(base) ||
                        resolver_addr - reinterpret_cast<std::uintptr_t>(base) >= span ||
                        !executable_symbol(resolver_addr - reinterpret_cast<std::uintptr_t>(base))) {
                        error = "IRELATIVE resolver outside executable segment";
                        return false;
                    }
                    const auto resolver = reinterpret_cast<std::uintptr_t (*)()>(resolver_addr);
                    const auto value = resolver();
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_DTPMOD64: {
                    std::size_t modid = 0;
                    if (undefined) {
                        if (!name) {
                            error = "DTPMOD64 undefined symbol has no name";
                            return false;
                        }
                        TlsRef ref;
                        if (!external_tls_ref(name, ref)) return false;
                        modid = ref.modid;
                    } else {
                        if (!tls_id) {
                            error = "DTPMOD64 references module without PT_TLS";
                            return false;
                        }
                        modid = tls_id;
                    }
                    const std::uint64_t value = modid;
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_DTPOFF64: {
                    std::size_t offset = 0;
                    std::size_t target_size = 0;
                    std::size_t symbol_size = 0;
                    if (undefined) {
                        if (!name) {
                            error = "DTPOFF64 undefined symbol has no name";
                            return false;
                        }
                        TlsRef ref;
                        if (!external_tls_ref(name, ref)) return false;
                        offset = ref.offset;
                        target_size = ref.size;
                        symbol_size = static_cast<std::size_t>(symbol.st_size);
                    } else if (sym_index == 0) {
                        if (!tls_id) {
                            error = "DTPOFF64 local relocation without module PT_TLS";
                            return false;
                        }
                        offset = 0;
                        target_size = tls_phdr ? static_cast<std::size_t>(tls_phdr->p_memsz) : 0;
                    } else {
                        if (ELF64_ST_TYPE(symbol.st_info) != STT_TLS) {
                            error = "DTPOFF64 defined symbol is not TLS";
                            return false;
                        }
                        if (!tls_id || !tls_phdr) {
                            error = "DTPOFF64 references module without PT_TLS";
                            return false;
                        }
                        offset = static_cast<std::size_t>(symbol.st_value);
                        target_size = static_cast<std::size_t>(tls_phdr->p_memsz);
                        symbol_size = static_cast<std::size_t>(symbol.st_size);
                    }
                    if (!target_size || offset > target_size ||
                        rela.r_addend > static_cast<Elf64_Sxword>(target_size) ||
                        rela.r_addend < -static_cast<Elf64_Sxword>(offset)) {
                        error = "DTPOFF64 TLS offset outside target TLS block";
                        return false;
                    }
                    const auto signed_value = static_cast<std::int64_t>(offset) + rela.r_addend;
                    if (signed_value < 0 || static_cast<std::uint64_t>(signed_value) >= target_size ||
                        (symbol_size && symbol_size > target_size - static_cast<std::size_t>(signed_value))) {
                        error = "DTPOFF64 TLS offset outside target TLS block";
                        return false;
                    }
                    const std::uint64_t value = static_cast<std::uint64_t>(signed_value);
                    std::memcpy(location, &value, sizeof(value));
                    break;
                }
                case R_X86_64_TPOFF64: {
                    error = "TPOFF64 external/static TLS is unsupported";
                    return false;
                }
                default:
                    error = "unsupported ELF relocation type " + std::to_string(type);
                    return false;
            }
        }
        return true;
    };
    if (!apply_rela_table(rela_addr, rela_size)) {
        out.reset();
        return false;
    }
    if (!apply_rela_table(jmprel_addr, jmprel_size)) {
        out.reset();
        return false;
    }

    // Export table for providers and lifecycle entrypoints. Function targets
    // must lie in executable PT_LOAD ranges; data must lie in readable ranges.
    for (std::size_t i = 1; i < sym_count; ++i) {
        const Elf64_Sym &sym = symtab[i];
        if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0 || sym.st_shndx == SHN_ABS) continue;
        const unsigned type = ELF64_ST_TYPE(sym.st_info);
        if (type == STT_TLS) continue;
        const unsigned bind = ELF64_ST_BIND(sym.st_info);
        if (bind != STB_GLOBAL && bind != STB_WEAK) continue;
        const unsigned visibility = ELF64_ST_VISIBILITY(sym.st_other);
        if (visibility != STV_DEFAULT && visibility != STV_PROTECTED) continue;
        const char *name = sym_name(i);
        if (!name || !name[0]) {
            error = "exported symbol has invalid name";
            out.reset();
            return false;
        }
        if (sym.st_value >= span) {
            error = "exported symbol outside mapped image";
            out.reset();
            return false;
        }
        const bool is_function = type == STT_FUNC || type == STT_GNU_IFUNC;
        if (is_function) {
            if (!executable_symbol(static_cast<std::size_t>(sym.st_value))) {
                error = "exported function outside executable segment";
                out.reset();
                return false;
            }
        } else if (type == STT_NOTYPE && sym.st_size == 0) {
            // Linker boundary markers such as `_end` have size zero and point
            // one past the last mapped segment; they carry no data access.
            const auto value = static_cast<std::size_t>(sym.st_value);
            const bool boundary = std::any_of(
                out.resident.readable.begin(), out.resident.readable.end(),
                [value](const auto &range) { return range.begin <= value && value <= range.end; });
            if (!boundary) {
                error = "exported data outside readable segment";
                out.reset();
                return false;
            }
        } else {
            const std::size_t size = std::max<std::size_t>(1, static_cast<std::size_t>(sym.st_size));
            if (!readable_symbol(static_cast<std::size_t>(sym.st_value), size)) {
                error = "exported data outside readable segment";
                out.reset();
                return false;
            }
        }
        out.exports.emplace(name, reinterpret_cast<std::uintptr_t>(base) + sym.st_value);
    }
    if (init_addr) out.initializers.push_back(reinterpret_cast<std::uintptr_t>(base) + init_addr);
    if (init_array_addr && init_array_size) {
        const auto *array = reinterpret_cast<const std::uintptr_t *>(base + init_array_addr);
        for (std::size_t i = 0; i < init_array_size / sizeof(std::uintptr_t); ++i) {
            const auto entry = array[i];
            if (!entry || entry == static_cast<std::uintptr_t>(-1)) continue;
            if (entry < reinterpret_cast<std::uintptr_t>(base) ||
                entry - reinterpret_cast<std::uintptr_t>(base) >= span ||
                !executable_symbol(entry - reinterpret_cast<std::uintptr_t>(base))) {
                error = "init_array entry outside executable segment";
                out.reset();
                return false;
            }
            out.initializers.push_back(entry);
        }
    }
    std::vector<std::uintptr_t> finalizers;
    if (fini_array_addr && fini_array_size) {
        const auto *array = reinterpret_cast<const std::uintptr_t *>(base + fini_array_addr);
        for (std::size_t i = 0; i < fini_array_size / sizeof(std::uintptr_t); ++i) {
            const auto entry = array[i];
            if (!entry || entry == static_cast<std::uintptr_t>(-1)) continue;
            if (entry < reinterpret_cast<std::uintptr_t>(base) ||
                entry - reinterpret_cast<std::uintptr_t>(base) >= span ||
                !executable_symbol(entry - reinterpret_cast<std::uintptr_t>(base))) {
                error = "fini_array entry outside executable segment";
                out.reset();
                return false;
            }
            finalizers.push_back(entry);
        }
    }
    if (const auto *eh = find_section(sections, ".eh_frame")) {
        if (!readable_range(eh->address, eh->size)) {
            error = ".eh_frame outside readable PT_LOAD segment";
            out.reset();
            return false;
        }
        if (!validate_eh_frame(base, eh->address, eh->size, error)) {
            out.reset();
            return false;
        }
        out.eh_frame = eh->address;
    }
    if (relro_phdr && relro_phdr->p_memsz) {
        const auto begin = static_cast<std::size_t>(relro_phdr->p_vaddr);
        const auto end = static_cast<std::size_t>(relro_phdr->p_vaddr + relro_phdr->p_memsz);
        out.resident.relro.push_back({begin, end});
        const auto page_begin = align_down(begin, kPage);
        const auto page_end = align_down(end, kPage);
        if (page_begin < page_end) out.relro_pages.push_back({page_begin, page_end});
    }
    out.finalizers = std::move(finalizers);
    out.fini = fini_addr ? reinterpret_cast<std::uintptr_t>(base) + fini_addr : 0;
    out.soname.clear();
    out.mapped_base = base;
    out.mapped_size = span;
    guard.release();
    return true;
}

bool protect_native_elf(LoadedNativeElf &elf, std::string &error) {
    if (elf.protected_pages) return register_eh_frame(elf, error);
    if (!elf.mapped_base || !elf.mapped_size || elf.mapped_size % kPage != 0) {
        error = "cannot protect unmapped or unaligned ELF image";
        return false;
    }
    const std::size_t page_count = elf.mapped_size / kPage;
    std::vector<int> page_prot(page_count, 0);
    for (const auto &segment : elf.segments) {
        if (segment.begin % kPage != 0 || segment.end % kPage != 0 ||
            segment.end > elf.mapped_size || segment.begin >= segment.end) {
            error = "invalid ELF segment protection range";
            return false;
        }
        for (std::size_t page = segment.begin / kPage; page < segment.end / kPage; ++page) {
            page_prot[page] |= segment.prot;
        }
    }
    for (std::size_t start = 0; start < page_count;) {
        const int prot = page_prot[start];
        if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            error = "W+X ELF segment protection is not allowed";
            return false;
        }
        std::size_t end = start + 1;
        while (end < page_count && page_prot[end] == prot) ++end;
        if (mprotect(elf.mapped_base + start * kPage, (end - start) * kPage, prot) != 0) {
            error = "mprotect failed while finalizing ELF segment permissions";
            return false;
        }
        start = end;
    }
    for (const auto &range : elf.relro_pages) {
        if (range.begin % kPage != 0 || range.end % kPage != 0 ||
            range.end > elf.mapped_size || range.begin >= range.end) {
            error = "invalid PT_GNU_RELRO page range";
            return false;
        }
        if (mprotect(elf.mapped_base + range.begin, range.end - range.begin, PROT_READ) != 0) {
            error = "mprotect failed while applying PT_GNU_RELRO";
            return false;
        }
        for (std::size_t page = range.begin / kPage; page < range.end / kPage; ++page) {
            page_prot[page] &= ~(PROT_WRITE | PROT_EXEC);
            page_prot[page] |= PROT_READ;
        }
    }
    // Refresh the reported writable ranges to what is actually writable now.
    elf.resident.writable.clear();
    for (std::size_t start = 0; start < page_count;) {
        if ((page_prot[start] & PROT_WRITE) == 0) {
            ++start;
            continue;
        }
        std::size_t end = start + 1;
        while (end < page_count && (page_prot[end] & PROT_WRITE) != 0) ++end;
        elf.resident.writable.push_back({start * kPage, end * kPage});
        start = end;
    }
    elf.protected_pages = true;
    return register_eh_frame(elf, error);
}

bool run_native_elf_initializers(LoadedNativeElf &elf, std::string &error) {
    if (elf.initialized) return true;
    if (!elf.mapped_base || !elf.protected_pages) {
        error = "cannot run ELF initializers before mapping and protection";
        return false;
    }
    try {
        for (const auto address : elf.initializers) {
            if (address) reinterpret_cast<void (*)()>(address)();
        }
    } catch (const std::exception &exception) {
        error = std::string("ELF initializer threw: ") + exception.what();
        return false;
    } catch (...) {
        error = "ELF initializer threw an unknown exception";
        return false;
    }
    elf.initialized = true;
    return true;
}

#else

bool load_native_elf(std::string_view, const native_sdk::ContractSymbols &,
                     LoadedNativeElf &out, std::string &error) {
    out.reset();
    error = "native ELF loader is only implemented on Linux";
    return false;
}

bool protect_native_elf(LoadedNativeElf &, std::string &error) {
    error = "native ELF loader is only implemented on Linux";
    return false;
}

bool run_native_elf_initializers(LoadedNativeElf &, std::string &error) {
    error = "native ELF loader is only implemented on Linux";
    return false;
}

#endif

} // namespace ds::plugin
