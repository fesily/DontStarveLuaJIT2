#include "NativeModuleHost.hpp"

#include "PluginHost.hpp"
#include "PluginServices.hpp"
#include "util/PathText.hpp"

#include "CoreVmSdkBindings.hpp"
#include "CoreVmSdkQuery.hpp"
#include "DstBindings.hpp"
#include "DstSdkDigest.hpp"
#include "FpsRenderSdkBindings.hpp"
#include "FpsRenderSdkQuery.hpp"
#include "InjectorHost.hpp"
#include "InjectorHostBindings.hpp"
#include "InjectorHostQuery.hpp"
#include "NetworkRpcSdkBindings.hpp"
#include "NetworkRpcSdkQuery.hpp"
#include "NetworkStatsSdkBindings.hpp"
#include "NetworkStatsSdkQuery.hpp"
#include "NetworkSimSdkBindings.hpp"
#include "NetworkSimSdkQuery.hpp"
#include "NetworkTickSdkBindings.hpp"
#include "NetworkTickSdkQuery.hpp"
#include "SimLagCompSdkBindings.hpp"
#include "SimLagCompSdkQuery.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <thread>

#if defined(__linux__)
#  include "NativeElfLoader.hpp"
#  include <frida-gum.h>
#  include "GumElf.hpp"

#  include <dlfcn.h>
#  include <elf.h>
#  include <sys/mman.h>
#else
#  include "GumImports.hpp"
#  include "ModuleDescriptor.hpp"
#  if defined(_WIN32)
#    ifndef NOMINMAX
#      define NOMINMAX
#    endif
#    ifndef WIN32_LEAN_AND_MEAN
#      define WIN32_LEAN_AND_MEAN
#    endif
#    include <Windows.h>
#  else
#    include <dlfcn.h>
#  endif
#endif

namespace ds::plugin {

namespace {
constexpr const char *kInjectorHostModuleId = "injector.host";
constexpr const char *kInjectorHostModulePath = "/.__ds_injector_host_native_sdk__";
constexpr const char *kInjectorHostAccessorKey = "InjectorHost::GetInjectorHost()";

struct ModuleHostService final : InjectorHost::IInjectorHost {
    NativeModuleHostCallbacks callbacks;
    const ConfigView *config = nullptr;
    bool is_client = true;
    std::string module_id;
    std::string last_error;
    std::string last_partial;

    bool IsClient() const override { return is_client; }
    bool GetBool(const char *key, bool *out) const override {
        if (!out) return false;
        const auto *value = config_value(key);
        if (!value || value->type != ConfigValueType::Bool) return false;
        *out = value->b;
        return true;
    }
    bool GetNumber(const char *key, double *out) const override {
        if (!out) return false;
        const auto *value = config_value(key);
        if (!value || value->type != ConfigValueType::Number) return false;
        *out = value->n;
        return true;
    }
    const char *GetString(const char *key) const override {
        const auto *value = config_value(key);
        return value && value->type == ConfigValueType::String ? value->s.c_str() : nullptr;
    }
    void Log(int level, const char *message) override {
        if (callbacks.module_log) {
            callbacks.module_log(module_id, level, message ? message : "");
            return;
        }
        if (callbacks.log) {
            callbacks.log(level, message ? message : "");
            return;
        }
        std::fprintf(stderr, "[native-sdk] %s: %s\n", module_id.c_str(), message ? message : "");
    }
    struct PendingService {
        std::string name;
        std::array<GiType, kGiMaxTypes> types{};
        unsigned int count = 0;
        void *fn = nullptr;
        ds_plugin_invoke_fn invoke = nullptr;
    };
    std::vector<PendingService> pending;
    bool fatal_partial = false;

    void *GetService(const char *name, const void *types, unsigned int count) override {
        if (!name || !name[0] || !types || count < 1 || count > kGiMaxTypes) return nullptr;
        GiType signature[kGiMaxTypes]{};
        if (!decode_signature(static_cast<const std::uint8_t *>(types), count, signature)) return nullptr;
        for (const auto &entry : pending) {
            if (entry.name == name && entry.count == count &&
                std::memcmp(entry.types.data(), signature, count * sizeof(GiType)) == 0)
                return entry.fn;
        }
        return ds::plugin::lookup_service_typed(name, signature, count);
    }
    bool PublishService(const char *name, const void *types, unsigned int count, void *fn,
                        void *invoke) override {
        if (!name || !name[0] || !types || count < 1 || count > kGiMaxTypes || !fn) return false;
        GiType signature[kGiMaxTypes]{};
        if (!decode_signature(static_cast<const std::uint8_t *>(types), count, signature)) return false;
        if (std::any_of(pending.begin(), pending.end(),
                        [&](const PendingService &entry) { return entry.name == name; }))
            return false;
        PendingService entry;
        entry.name = name;
        std::memcpy(entry.types.data(), signature, count * sizeof(GiType));
        entry.count = count;
        entry.fn = fn;
        entry.invoke = reinterpret_cast<ds_plugin_invoke_fn>(invoke);
        pending.push_back(std::move(entry));
        return true;
    }
    bool commit_pending() {
        // Always let the host validate the full declared provides set, even when
        // the module published nothing (empty publications must not bypass the
        // manifest contract).
        std::vector<NativeModuleServicePublication> publications;
        publications.reserve(pending.size());
        for (const auto &entry : pending) {
            publications.push_back({entry.name.c_str(), entry.types.data(), entry.count,
                                    entry.fn, entry.invoke});
        }
        bool ok = false;
        if (callbacks.commit_module_services) {
            ok = callbacks.commit_module_services(module_id, publications);
        } else {
            ok = true;
            for (const auto &entry : pending) {
                bool accepted = false;
                if (callbacks.publish_module_service)
                    accepted = callbacks.publish_module_service(module_id, entry.name.c_str(),
                                                                 entry.types.data(), entry.count,
                                                                 entry.fn, entry.invoke);
                else if (callbacks.publish_service)
                    accepted = callbacks.publish_service(entry.name.c_str(), entry.types.data(),
                                                          entry.count, entry.fn, entry.invoke);
                if (!accepted) {
                    ok = false;
                    break;
                }
            }
            if (!ok) {
                for (const auto &entry : pending) ds::plugin::unregister_service(entry.name);
            }
        }
        pending.clear();
        return ok;
    }
    void discard_pending() { pending.clear(); }
    void SetError(const char *detail) override {
        last_error = detail ? detail : "";
        Log(4, last_error.c_str());
    }
    void FailPartial(const char *detail) override {
        fatal_partial = true;
        last_partial = detail ? detail : "";
        last_error = last_partial;
        Log(4, last_partial.c_str());
    }

    static bool decode_signature(const std::uint8_t *raw, unsigned count, GiType *signature) {
        if (!raw || !signature || count < 1 || count > kGiMaxTypes) return false;
        for (unsigned i = 0; i < count; ++i) {
            if (raw[i] > static_cast<std::uint8_t>(GiType::LuaCFunction)) return false;
            if (raw[i] == static_cast<std::uint8_t>(GiType::LuaCFunction) && count != 1) return false;
            if (i == 0 && raw[i] == static_cast<std::uint8_t>(GiType::OptI32)) return false;
            if (i != 0 && (raw[i] == static_cast<std::uint8_t>(GiType::Void) ||
                           raw[i] == static_cast<std::uint8_t>(GiType::NetSimStats))) return false;
            signature[i] = static_cast<GiType>(raw[i]);
        }
        return true;
    }

private:
    const ConfigValue *config_value(const char *key) const {
        if (!config || !key) return nullptr;
        const auto it = config->find(key);
        return it == config->end() ? nullptr : &it->second;
    }
};

thread_local ModuleHostService *g_active_host_service = nullptr;
} // namespace

} // namespace ds::plugin

namespace InjectorHost {
IInjectorHost *GetInjectorHost() {
    return ds::plugin::g_active_host_service;
}
} // namespace InjectorHost

namespace ds::plugin {

#if defined(__linux__)

namespace {

std::string read_file_text(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read " + ds::util::path_to_utf8(path));
    return {std::istreambuf_iterator<char>(input), {}};
}

std::string make_synthetic_descriptor(const std::string &id, const std::string &version,
                                      const std::string &contract_id, const std::string &digest) {
    constexpr std::size_t header = 112, record = 128;
    std::string descriptor(header + record, '\0');
    static const unsigned char magic[11] = {'N', 'A', 'T', 'S', 'D', 'K', 6, 112, 128, 1, 0};
    std::memcpy(descriptor.data(), magic, sizeof(magic));
    descriptor[11] = 2; // Linux ELF
    descriptor[12] = 1; // x86_64
    descriptor[13] = 2; // Itanium ABI
    descriptor[14] = 0;
    descriptor[15] = 1; // AUTOMATIC: host extension provider is always resident
    const auto put = [&](std::size_t offset, std::size_t capacity, std::string_view text) {
        const auto count = std::min(text.size(), capacity);
        std::memcpy(descriptor.data() + offset, text.data(), count);
    };
    put(16, 64, id);
    put(80, 32, version);
    put(header, 64, contract_id);
    put(header + 64, 64, digest);
    return descriptor;
}

struct GameSections {
    std::vector<native_sdk::host::ImageRange> executable, readable, rodata;
    std::vector<std::pair<std::size_t, std::size_t>> fde_ranges;
    std::string error;
};

bool parse_game_elf_sections(const std::filesystem::path &path, std::size_t size, GameSections &out) {
    const std::string bytes = read_file_text(path);
    if (bytes.size() < sizeof(Elf64_Ehdr)) {
        out.error = "truncated game ELF";
        return false;
    }
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB || ehdr.e_shoff == 0 ||
        ehdr.e_shentsize != sizeof(Elf64_Shdr) || ehdr.e_shnum == 0) {
        out.error = "expected an ELF64 game image with section headers";
        return false;
    }
    const auto section_at = [&](std::uint16_t index, Elf64_Shdr &shdr) {
        const std::size_t offset = static_cast<std::size_t>(ehdr.e_shoff) +
                                   static_cast<std::size_t>(index) * sizeof(Elf64_Shdr);
        if (offset > bytes.size() || sizeof(shdr) > bytes.size() - offset) return false;
        std::memcpy(&shdr, bytes.data() + offset, sizeof(shdr));
        return true;
    };
    const auto section_name = [&](const Elf64_Shdr &shdr) -> std::string_view {
        if (!ehdr.e_shstrndx || ehdr.e_shstrndx >= ehdr.e_shnum) return {};
        Elf64_Shdr str{};
        if (!section_at(ehdr.e_shstrndx, str)) return {};
        if (str.sh_offset > bytes.size() || shdr.sh_name >= str.sh_size ||
            str.sh_offset + shdr.sh_name >= bytes.size()) return {};
        const auto available = std::min<std::size_t>(str.sh_size - shdr.sh_name, 256);
        const char *name = bytes.data() + str.sh_offset + shdr.sh_name;
        return std::string_view(name, strnlen(name, available));
    };
    Elf64_Shdr eh_hdr{}, eh_frame{};
    bool have_eh_hdr = false, have_eh_frame = false;
    for (std::uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr shdr{};
        if (!section_at(i, shdr)) break;
        if (!(shdr.sh_flags & SHF_ALLOC) || shdr.sh_size == 0) continue;
        if (shdr.sh_type != SHT_NOBITS && (shdr.sh_offset > bytes.size() ||
                                            shdr.sh_size > bytes.size() - shdr.sh_offset))
            continue;
        if (shdr.sh_addr + shdr.sh_size > size) continue;
        native_sdk::host::ImageRange range{
            static_cast<std::size_t>(shdr.sh_addr),
            static_cast<std::size_t>(shdr.sh_addr + shdr.sh_size)};
        out.readable.push_back(range);
        if (shdr.sh_flags & SHF_EXECINSTR) out.executable.push_back(range);
        const auto name = section_name(shdr);
        if (name == ".rodata" || name.starts_with(".rodata.")) out.rodata.push_back(range);
        if (name == ".eh_frame_hdr") {
            eh_hdr = shdr;
            have_eh_hdr = true;
        }
        if (name == ".eh_frame") {
            eh_frame = shdr;
            have_eh_frame = true;
        }
    }
    if (out.readable.empty()) {
        out.error = "game image has no allocatable sections";
        return false;
    }
    if (have_eh_hdr && have_eh_frame && eh_hdr.sh_offset + eh_hdr.sh_size <= bytes.size() &&
        eh_frame.sh_offset + eh_frame.sh_size <= bytes.size()) {
        const auto *hdr = reinterpret_cast<const std::uint8_t *>(bytes.data() + eh_hdr.sh_offset);
        const std::size_t hdr_size = eh_hdr.sh_size;
        const auto *frame = reinterpret_cast<const std::uint8_t *>(bytes.data() + eh_frame.sh_offset);
        const std::size_t frame_size = eh_frame.sh_size;
        const auto read_s32 = [](const std::uint8_t *p) {
            std::int32_t v{};
            std::memcpy(&v, p, sizeof(v));
            return v;
        };
        const auto read_u32 = [](const std::uint8_t *p) {
            std::uint32_t v{};
            std::memcpy(&v, p, sizeof(v));
            return v;
        };
        if (hdr_size >= 12 && hdr[0] == 1 && hdr[1] == 0x1b && hdr[2] == 0x03 && hdr[3] == 0x3b) {
            const std::uint32_t count = read_u32(hdr + 8);
            if (12ull + static_cast<std::uint64_t>(count) * 8 <= hdr_size) {
                std::vector<std::pair<std::uint64_t, std::uint64_t>> entries;
                entries.reserve(count);
                for (std::uint32_t i = 0; i < count; ++i) {
                    const std::uint8_t *entry = hdr + 12 + i * 8;
                    const auto initial = static_cast<std::int64_t>(eh_hdr.sh_addr) + read_s32(entry);
                    const auto fde = static_cast<std::int64_t>(eh_hdr.sh_addr) + read_s32(entry + 4);
                    entries.emplace_back(static_cast<std::uint64_t>(initial), static_cast<std::uint64_t>(fde));
                }
                auto parse_fde_range = [&](std::uint64_t fde_address, std::uint64_t &start,
                                           std::uint64_t &end) -> bool {
                    if (eh_frame.sh_addr > fde_address) return false;
                    const auto offset = static_cast<std::size_t>(fde_address - eh_frame.sh_addr);
                    if (offset + 12 > frame_size) return false;
                    const std::uint32_t length = read_u32(frame + offset);
                    if (length < 8 || offset + 4 + length > frame_size) return false;
                    const std::uint32_t cie_delta = read_u32(frame + offset + 4);
                    if (cie_delta == 0 || cie_delta > offset + 8) return false;
                    const std::size_t cie_offset = offset + 4 - cie_delta;
                    if (cie_offset + 12 > frame_size) return false;
                    const std::uint32_t cie_len = read_u32(frame + cie_offset);
                    if (cie_len < 8 || cie_offset + 4 + cie_len > frame_size) return false;
                    const auto *cie = frame + cie_offset + 4;
                    const auto *cie_end = frame + cie_offset + 4 + cie_len;
                    if (read_u32(cie) != 0) return false;
                    cie += 4;
                    const auto version = *cie++;
                    if (version != 1 && version != 3) return false;
                    const char *aug = reinterpret_cast<const char *>(cie);
                    while (cie < cie_end && *cie) ++cie;
                    if (cie >= cie_end) return false;
                    ++cie;
                    auto read_uleb = [&](const std::uint8_t *&p, std::uint64_t &v) -> bool {
                        v = 0;
                        unsigned shift = 0;
                        while (p < cie_end && shift < 64) {
                            const std::uint8_t byte = *p++;
                            v |= static_cast<std::uint64_t>(byte & 0x7f) << shift;
                            if (!(byte & 0x80)) return true;
                            shift += 7;
                        }
                        return false;
                    };
                    auto read_sleb = [&](const std::uint8_t *&p) -> bool {
                        unsigned shift = 0;
                        while (p < cie_end && shift < 64) {
                            const std::uint8_t byte = *p++;
                            if (!(byte & 0x80)) return true;
                            shift += 7;
                        }
                        return false;
                    };
                    std::uint64_t ignored{};
                    if (!read_uleb(cie, ignored) || !read_sleb(cie)) return false;
                    if (version == 1) {
                        if (cie >= cie_end) return false;
                        ++cie;
                    } else if (!read_uleb(cie, ignored)) {
                        return false;
                    }
                    unsigned char encoding = 0x1b;
                    if (aug[0] == 'z') {
                        std::uint64_t aug_len{};
                        if (!read_uleb(cie, aug_len) ||
                            aug_len > static_cast<std::uint64_t>(cie_end - cie))
                            return false;
                        const auto *aug_end = cie + aug_len;
                        for (const char *p = aug + 1; *p; ++p) {
                            if (*p == 'R') {
                                if (cie >= aug_end) return false;
                                encoding = *cie++;
                            } else if (*p == 'L') {
                                if (cie >= aug_end) return false;
                                ++cie;
                            } else if (*p == 'P') {
                                if (cie >= aug_end) return false;
                                ++cie;
                                cie += 8;
                            } else {
                                return false;
                            }
                        }
                    }
                    const std::uint8_t *body = frame + offset + 8;
                    const std::uint8_t *body_end = frame + offset + 4 + length;
                    if ((encoding & 0x0f) != 0x0b || (encoding & 0xf0) != 0x10 || body + 8 > body_end)
                        return false;
                    const auto field_vaddr = eh_frame.sh_addr + (body - frame);
                    start = static_cast<std::uint64_t>(static_cast<std::int64_t>(field_vaddr) + read_s32(body));
                    end = start + static_cast<std::uint64_t>(read_s32(body + 4));
                    return end > start;
                };
                for (std::size_t i = 0; i < entries.size(); ++i) {
                    std::uint64_t start = 0, end = 0;
                    if (!parse_fde_range(entries[i].second, start, end)) {
                        start = entries[i].first;
                        end = i + 1 < entries.size() ? entries[i + 1].first : start;
                    }
                    if (start < size && end <= size && end > start) {
                        out.fde_ranges.emplace_back(static_cast<std::size_t>(start),
                                                    static_cast<std::size_t>(end));
                    }
                }
            }
        }
    }
    std::sort(out.fde_ranges.begin(), out.fde_ranges.end());
    return true;
}

} // namespace

struct NativeModuleHost::Impl {
    native_sdk::host::ContractCatalog catalog{native_sdk::PluginFormat::Elf,
                                              native_sdk::ModuleArch::X64};
    std::unique_ptr<native_sdk::host::ModuleRuntime> runtime;
    NativeHostOptions options;
    NativeHostOptions default_options;
    GameSections game_sections;
    native_sdk::elf::ResidentImage game_resident{};
    std::map<std::filesystem::path, native_sdk::elf::ModuleImage> images;
    std::map<std::string, LoadedNativeElf> loaded;
    std::map<std::string, std::filesystem::path> module_paths;
    std::map<std::string, std::unique_ptr<ModuleHostService>> services;
    std::map<std::string, std::uintptr_t> host_exports;
    const ConfigView *default_config = nullptr;
    bool is_client = true;
    bool started = false;
    bool shut_down = false;
    std::thread::id startup_thread{};

    Impl() {
        catalog.add("DstSDK", DST_SDK_CONTRACT_DIGEST, native_sdk::generated::symbols());
        catalog.add("InjectorHost",
                    std::string(native_sdk::generated::InjectorHost::Contract::digest),
                    native_sdk::generated::InjectorHost::symbols());
        catalog.add("NetworkStatsSdk",
                    std::string(native_sdk::generated::NetworkStatsSdk::Contract::digest),
                    native_sdk::generated::NetworkStatsSdk::symbols());
        catalog.add("CoreVmSdk",
                    std::string(native_sdk::generated::CoreVmSdk::Contract::digest),
                    native_sdk::generated::CoreVmSdk::symbols());
        catalog.add("FpsRenderSdk",
                    std::string(native_sdk::generated::FpsRenderSdk::Contract::digest),
                    native_sdk::generated::FpsRenderSdk::symbols());
        catalog.add("NetworkRpcSdk",
                    std::string(native_sdk::generated::NetworkRpcSdk::Contract::digest),
                    native_sdk::generated::NetworkRpcSdk::symbols());
        catalog.add("NetworkTickSdk",
                    std::string(native_sdk::generated::NetworkTickSdk::Contract::digest),
                    native_sdk::generated::NetworkTickSdk::symbols());
        catalog.add("SimLagCompSdk",
                    std::string(native_sdk::generated::SimLagCompSdk::Contract::digest),
                    native_sdk::generated::SimLagCompSdk::symbols());
        catalog.add("NetworkSimSdk",
                    std::string(native_sdk::generated::NetworkSimSdk::Contract::digest),
                    native_sdk::generated::NetworkSimSdk::symbols());
        const auto &table = native_sdk::generated::InjectorHost::symbols();
        const auto it = table.find(kInjectorHostAccessorKey);
        if (it == table.end())
            throw std::runtime_error("generated InjectorHost contract lacks GetInjectorHost");
        host_exports.emplace(it->second.link_name,
                             reinterpret_cast<std::uintptr_t>(&InjectorHost::GetInjectorHost));
    }

    ModuleHostService *service_for(const std::string &id) {
        auto it = services.find(id);
        if (it != services.end()) return it->second.get();
        auto service = std::make_unique<ModuleHostService>();
        service->callbacks = options.callbacks;
        if (options.callbacks.module_log) {
            service->callbacks.module_log = options.callbacks.module_log;
        }
        service->is_client = options.is_client;
        service->module_id = id;
        const auto configured = options.module_configs.find(id);
        service->config = configured != options.module_configs.end() ? configured->second : default_config;
        auto *raw = service.get();
        services.emplace(id, std::move(service));
        return raw;
    }

    std::string synthetic_descriptor() const {
        return make_synthetic_descriptor(kInjectorHostModuleId, "1.0.0", "InjectorHost",
                                         std::string(native_sdk::generated::InjectorHost::Contract::digest));
    }
};

namespace {
thread_local NativeModuleHost::Impl *g_active_impl = nullptr;

void *game_lookup_symbol(const char *name) {
    if (!g_active_impl || !name) return nullptr;
    const auto &game = g_active_impl->options.game;
    if (game.lookup_symbol) return reinterpret_cast<void *>(game.lookup_symbol(name));
    return dlsym(RTLD_DEFAULT, name);
}

native_sdk::elf::ResidentImage find_resident_callback(const std::filesystem::path &path) {
    if (!g_active_impl) return {};
    for (const auto &[id, loaded] : g_active_impl->loaded) {
        const auto it = g_active_impl->module_paths.find(id);
        if (it != g_active_impl->module_paths.end() &&
            (it->second == path || it->second.filename() == path.filename() ||
             loaded.soname == ds::util::path_to_utf8(path.filename()) || loaded.soname == ds::util::path_to_utf8(path)))
            return loaded.resident;
    }
    return {};
}

void verify_identity(const native_sdk::elf::ModuleImage &image,
                     const native_sdk::elf::ResidentImage &owner) {
    if (!owner.base || image.bytes.empty()) throw std::runtime_error("empty resident module");
    for (const auto &section : image.identity) {
        const bool readable = std::any_of(owner.readable.begin(), owner.readable.end(), [&](auto range) {
            return range.end <= owner.size && section.address >= range.begin &&
                   section.address < range.end && section.size <= range.end - section.address;
        });
        if (!readable || section.offset > image.bytes.size() ||
            section.size > image.bytes.size() - section.offset ||
            std::memcmp(owner.base + section.address, image.bytes.data() + section.offset, section.size))
            throw std::runtime_error("resident ELF differs from inspected " + section.name);
    }
}

bool slot_offset_valid(const native_sdk::elf::ResidentImage &consumer, std::size_t offset) {
    constexpr auto width = sizeof(std::uintptr_t);
    if (offset % width || offset >= consumer.size || width > consumer.size - offset) return false;
    const bool writable = std::any_of(consumer.writable.begin(), consumer.writable.end(), [&](auto range) {
        return offset >= range.begin && offset < range.end && width <= range.end - offset;
    });
    if (!writable) return false;
    for (const auto &segment : consumer.relro) {
        if (segment.begin < offset + width && offset < segment.end) return false;
    }
    return true;
}

} // namespace

const char *resolve_dst_build_type_string() {
    auto *module = gum_process_get_main_module();
    auto *range = module ? gum_module_get_range(module) : nullptr;
    const char *path = module ? gum_module_get_path(module) : nullptr;
    if (!module || !range || !range->size || !path) return nullptr;
    GameSections sections;
    if (!parse_game_elf_sections(path, range->size, sections)) return nullptr;
    const native_sdk::Image image(
        reinterpret_cast<const std::uint8_t *>(range->base_address),
        static_cast<std::size_t>(range->size));
    native_sdk::Callbacks callbacks;
    callbacks.transforms["LinuxFdeEntry"] = [&sections](native_sdk::Image,
                                                       native_sdk::Candidate candidate)
        -> std::optional<native_sdk::Position> {
        for (const auto &[begin, end] : sections.fde_ranges) {
            if (candidate.current >= begin && candidate.current < end) return begin;
        }
        return std::nullopt;
    };
    callbacks.filters["VerifyReleaseString"] = [&sections](native_sdk::Image img,
                                                         native_sdk::Candidate candidate) -> bool {
        if (candidate.current + 7 > img.size()) return false;
        const auto *bytes = img.data() + candidate.current;
        if (bytes[0] != 0x48 || bytes[1] != 0x8d || bytes[2] != 0x05) return false;
        std::int32_t displacement{};
        std::memcpy(&displacement, bytes + 3, sizeof(displacement));
        const auto target = static_cast<std::int64_t>(candidate.current) + 7 + displacement;
        if (target < 0 || static_cast<std::size_t>(target) >= img.size()) return false;
        const auto offset = static_cast<std::size_t>(target);
        const bool in_rodata = std::any_of(sections.rodata.begin(), sections.rodata.end(),
                                           [&](auto r) { return offset >= r.begin && offset < r.end &&
                                                               sizeof("release") - 1 <= r.end - offset; });
        return in_rodata && std::memcmp(img.data() + offset, "release", sizeof("release") - 1) == 0;
    };
    callbacks.filters["FilteredLowest"] = callbacks.filters["VerifyReleaseString"];
    const auto &table = native_sdk::generated::symbols();
    const auto it = table.find("CoreVm::build_type(void*)");
    if (it == table.end()) return nullptr;
    const auto rule = it->second.rules.find("linux");
    if (rule == it->second.rules.end()) return nullptr;
    const auto result = native_sdk::resolve(rule->second, image, callbacks);
    const auto target = result.target();
    if (!target) return nullptr;
    const auto address = reinterpret_cast<uintptr_t>(range->base_address) + *target;
    using GetBuildTypeFn = const char *(*)(void *);
    return reinterpret_cast<GetBuildTypeFn>(address)(nullptr);
}

NativeModuleHost::NativeModuleHost() : impl_(std::make_unique<Impl>()) {}
NativeModuleHost::~NativeModuleHost() = default;

void NativeModuleHost::set_default_options(NativeHostOptions options) {
    impl_->default_options = std::move(options);
}

bool NativeModuleHost::register_contract(const std::string &id, const std::string &digest,
                                         const native_sdk::BindingTable &entries,
                                         native_sdk::ContractSymbols::Recognizer reserved,
                                         std::string *detail) {
    try {
        impl_->catalog.add(id, digest, entries, reserved);
        return true;
    } catch (const std::exception &error) {
        if (detail) *detail = error.what();
        return false;
    }
}

void NativeModuleHost::attach(PluginHost &host) {
    host.set_native_sdk_host(this);
    host.set_native_sdk_starter([this, &host](bool is_client, const std::vector<std::filesystem::path> &files,
                                              const std::set<std::string> &roots, std::string &detail) {
        auto options = impl_->default_options;
        options.is_client = is_client;
        options.module_policies = host.native_sdk_policies();
        options.available_services = host.native_sdk_available_services();
        options.module_configs = host.native_sdk_module_configs();
        if (!options.callbacks.publish_module_service) {
            options.callbacks.publish_module_service =
                [&host](const std::string &module_id, const char *name, const GiType *types,
                        size_t count, void *fn, ds_plugin_invoke_fn invoke) {
                    return host.publish_native_module_service(module_id, name, types, count, fn, invoke);
                };
        }
        if (!options.callbacks.commit_module_services) {
            options.callbacks.commit_module_services =
                [&host](const std::string &module_id,
                        const std::vector<NativeModuleServicePublication> &publications) {
                    return host.publish_native_module_services(module_id, publications);
                };
        }
        auto result = start(options, files, roots);
        if (!result.ok) {
            if (!result.detail.empty()) detail = result.detail;
            else if (!result.failures.empty()) detail = result.failures.begin()->first + ": " + result.failures.begin()->second;
            else if (!result.excluded.empty()) detail = result.excluded.begin()->first + ": " + result.excluded.begin()->second;
            else if (!result.rejected.empty()) detail = result.rejected.begin()->first + ": " + result.rejected.begin()->second;
            else detail = "native SDK startup failed";
        }
        return result.ok;
    });
}

NativeModuleHostResult NativeModuleHost::start(const NativeHostOptions &options,
                                               const std::vector<std::filesystem::path> &candidates,
                                               const std::set<std::string> &roots) {
    NativeModuleHostResult result;
    auto &impl = *impl_;
    if (impl.runtime) {
        result.detail = "native SDK runtime already started";
        return result;
    }
    impl.options = options;
    impl.default_config = options.config;
    impl.is_client = options.is_client;
    impl.startup_thread = std::this_thread::get_id();
    impl.game_sections = {};
    impl.game_resident = {};
    impl.images.clear();
    impl.loaded.clear();
    impl.module_paths.clear();
    impl.services.clear();
    impl.started = false;
    impl.shut_down = false;

    const auto &game = options.game;
    if (!game.base || !game.size || game.path.empty()) {
        result.detail = "native SDK host requires a game image base, size and path";
        return result;
    }
    if (!parse_game_elf_sections(game.path, game.size, impl.game_sections)) {
        result.detail = impl.game_sections.error;
        return result;
    }
    impl.game_resident.base = game.base;
    impl.game_resident.size = game.size;
    impl.game_resident.executable = impl.game_sections.executable;
    impl.game_resident.readable = impl.game_sections.readable;
    impl.game_resident.writable = {};
    impl.game_resident.relro = {};

    native_sdk::host::LoaderConfig config{{native_sdk::PluginFormat::Elf, native_sdk::ModuleArch::X64},
                                          {}, {}};
    config.options.platform = "linux";
    config.options.policies = options.module_policies;
    config.options.available_services = options.available_services;
    config.options.files = candidates;
    config.options.files.emplace_back(kInjectorHostModulePath);
    config.options.roots = roots;
    config.options.authorize = [](const native_sdk::DiscoveredModule &module) {
        return [exports = module.symbols.exports](std::string_view, const native_sdk::BindingEntry &entry) {
            return exports.contains(entry.link_name) ? native_sdk::ProviderCheck::Verified
                                                     : native_sdk::ProviderCheck::Missing;
        };
    };
    config.catalog = impl.catalog;
    g_active_impl = impl_.get();
    native_sdk::elf::configure(config, impl.game_resident, &find_resident_callback,
                               &game_lookup_symbol);

    // Native Provider callbacks: Linux FDE entry backtracking and the
    // FilteredLowest-style .rodata build-type verifier.
    auto &callbacks = config.backend.native.callbacks;
    callbacks.transforms["LinuxFdeEntry"] = [this](native_sdk::Image image, native_sdk::Candidate candidate)
        -> std::optional<native_sdk::Position> {
        auto &impl = *impl_;
        if (image.data() != impl.game_resident.base || image.size() != impl.game_resident.size)
            return std::nullopt;
        for (const auto &[begin, end] : impl.game_sections.fde_ranges) {
            if (candidate.current >= begin && candidate.current < end) return begin;
        }
        return std::nullopt;
    };
    const auto verify_release = [this](native_sdk::Image image, native_sdk::Candidate candidate) -> bool {
        auto &impl = *impl_;
        if (image.data() != impl.game_resident.base || candidate.current + 7 > image.size())
            return false;
        const auto *bytes = image.data() + candidate.current;
        if (bytes[0] != 0x48 || bytes[1] != 0x8d || bytes[2] != 0x05) return false;
        std::int32_t displacement{};
        std::memcpy(&displacement, bytes + 3, sizeof(displacement));
        const auto target = static_cast<std::int64_t>(candidate.current) + 7 + displacement;
        if (target < 0 || static_cast<std::size_t>(target) >= image.size()) return false;
        const auto offset = static_cast<std::size_t>(target);
        const bool in_rodata = std::any_of(impl.game_sections.rodata.begin(),
                                           impl.game_sections.rodata.end(), [&](auto range) {
            return offset >= range.begin && offset < range.end &&
                   sizeof("release") - 1 <= range.end - offset;
        });
        if (!in_rodata) return false;
        return std::memcmp(image.data() + offset, "release", sizeof("release") - 1) == 0;
    };
    callbacks.filters["VerifyReleaseString"] = verify_release;
    callbacks.filters["FilteredLowest"] = verify_release;

    config.backend.bindings.insert(native_sdk::host::BindingCapability::Native);
    config.backend.bindings.insert(native_sdk::host::BindingCapability::Data);
    config.backend.bindings.insert(native_sdk::host::BindingCapability::FieldOffset);
    config.backend.bindings.insert(native_sdk::host::BindingCapability::Provider);
    config.backend.bindings.insert(native_sdk::host::BindingCapability::Host);

    config.backend.inspect = [this](const std::filesystem::path &path,
                                    const native_sdk::ContractSymbols *symbols)
        -> native_sdk::ModuleInspection {
        auto &impl = *impl_;
        if (path == kInjectorHostModulePath) {
            native_sdk::ModuleInspection inspection{};
            inspection.format = native_sdk::PluginFormat::Elf;
            inspection.architecture = native_sdk::ModuleArch::X64;
            inspection.descriptor = impl.synthetic_descriptor();
            const auto &table = native_sdk::generated::InjectorHost::symbols();
            const auto it = table.find(kInjectorHostAccessorKey);
            if (it == table.end()) throw std::runtime_error("missing InjectorHost accessor");
            inspection.symbols.exports.insert(it->second.link_name);
            inspection.file_sha256 = std::string(64, '0');
            return inspection;
        }
        native_sdk::elf::ModuleImage image{};
        image.bytes = read_file_text(path);
        const native_sdk::ContractSymbols empty;
        auto facts = native_sdk::elf::inspect(image, symbols ? *symbols : empty);
        impl.images.insert_or_assign(path, std::move(image));
        return facts;
    };
    config.backend.map = [this](const native_sdk::host::ApprovedModule &module) {
        auto &impl = *impl_;
        const auto &image = module.image();
        if (image.path == kInjectorHostModulePath) return;
        const auto it = impl.images.find(image.path);
        if (it == impl.images.end())
            throw std::runtime_error("module was not inspected: " + ds::util::path_to_utf8(image.path));
        if (read_file_text(image.path) != it->second.bytes)
            throw std::runtime_error("module changed after inspection: " + ds::util::path_to_utf8(image.path));
        LoadedNativeElf loaded;
        std::string error;
        if (!load_native_elf(it->second.bytes, impl.catalog.symbols, loaded, error))
            throw std::runtime_error("native ELF load failed (" + error + "): " + ds::util::path_to_utf8(image.path));
        impl.module_paths[image.id] = image.path;
        impl.loaded.emplace(image.id, std::move(loaded));
    };
    config.backend.link = [this](const native_sdk::host::ApprovedModule &module)
        -> native_sdk::host::ModuleEntrypoints {
        auto &impl = *impl_;
        const auto &image = module.image();
        if (image.path == kInjectorHostModulePath) {
            if (module.links().imports.empty()) return {};
            throw std::runtime_error("synthetic host module has imports");
        }
        const auto image_it = impl.images.find(image.path);
        const auto loaded_it = impl.loaded.find(image.id);
        if (image_it == impl.images.end() || loaded_it == impl.loaded.end())
            throw std::runtime_error("module was not loaded: " + image.id);
        auto &stored_image = image_it->second;
        auto &loaded = loaded_it->second;
        verify_identity(stored_image, loaded.resident);

        const auto &links = module.links();
        native_sdk::ModuleLinks native_links{image.id, {}};
        native_sdk::elf::ImportSlots native_slots;
        for (const auto &[name, edge] : links.imports) {
            const auto slot_it = stored_image.slots.find(name);
            if (slot_it == stored_image.slots.end() || slot_it->second.empty())
                throw std::runtime_error("missing native SDK relocation slot: " + name);
            if (std::holds_alternative<native_sdk::NativeTarget>(edge.target) ||
                std::holds_alternative<native_sdk::FieldTarget>(edge.target)) {
                native_links.imports.emplace(name, edge);
                native_slots.emplace(name, slot_it->second);
            }
        }
        if (!native_links.imports.empty()) {
            // GNU_RELRO commonly covers .got, which contains the GLOB_DAT slots
            // used by SDK function-address imports. The system loader resolves
            // these slots before locking RELRO; allow only the exact SDK slots
            // during binding, then apply the complete RELRO protection below.
            auto bindable = loaded.resident;
            for (const auto &[name, offsets] : native_slots) {
                (void)name;
                for (const auto offset : offsets) {
                    std::vector<native_sdk::host::ImageRange> trimmed;
                    for (const auto range : bindable.relro) {
                        const auto slot_end = offset + sizeof(std::uintptr_t);
                        if (slot_end <= range.begin || offset >= range.end) {
                            trimmed.push_back(range);
                            continue;
                        }
                        if (range.begin < offset) trimmed.push_back({range.begin, offset});
                        if (slot_end < range.end) trimmed.push_back({slot_end, range.end});
                    }
                    bindable.relro = std::move(trimmed);
                }
            }
            native_sdk::elf::bind_native(native_sdk::ModuleArch::X64, native_links, native_slots,
                                         bindable, impl.game_resident);
        }
        std::map<std::size_t, std::uintptr_t> writes;
        for (const auto &[name, edge] : links.imports) {
            if (std::holds_alternative<native_sdk::NativeTarget>(edge.target) ||
                std::holds_alternative<native_sdk::FieldTarget>(edge.target))
                continue;
            std::uintptr_t target = 0;
            if (const auto *export_target = std::get_if<native_sdk::ExportTarget>(&edge.target)) {
                if (export_target->module_id == kInjectorHostModuleId) {
                    const auto it = impl.host_exports.find(name);
                    if (it == impl.host_exports.end())
                        throw std::runtime_error("missing host SDK export: " + name);
                    target = it->second;
                } else {
                    const auto provider = impl.loaded.find(export_target->module_id);
                    if (provider == impl.loaded.end())
                        throw std::runtime_error("missing SDK provider module: " + export_target->module_id);
                    const auto export_it = provider->second.exports.find(name);
                    if (export_it == provider->second.exports.end())
                        throw std::runtime_error("missing SDK provider export: " + name);
                    target = export_it->second;
                }
            } else if (std::holds_alternative<native_sdk::HostTarget>(edge.target)) {
                const auto lookup_it = impl.catalog.table.find(native_sdk::service_lookup_key);
                if (lookup_it == impl.catalog.table.end() || lookup_it->second.link_name != name)
                    throw std::runtime_error("unsupported host SDK target: " + name);
                target = reinterpret_cast<std::uintptr_t>(&native_sdk::abi_v1::LookupService);
            } else {
                throw std::runtime_error("unsupported SDK binding target: " + name);
            }
            const auto slot_it = stored_image.slots.find(name);
            if (slot_it == stored_image.slots.end() || slot_it->second.empty())
                throw std::runtime_error("missing SDK import slot: " + name);
            for (const auto offset : slot_it->second) {
                if (!slot_offset_valid(loaded.resident, offset))
                    throw std::runtime_error("invalid or protected SDK import slot: " + name);
                if (!writes.emplace(offset, target).second)
                    throw std::runtime_error("duplicate SDK import slot: " + name);
            }
        }
        for (const auto &[offset, target] : writes) {
            std::memcpy(loaded.resident.base + offset, &target, sizeof(target));
        }
        std::string protect_error;
        if (!protect_native_elf(loaded, protect_error))
            throw std::runtime_error("native ELF protection failed (" + protect_error + "): " + image.id);
        for (const auto address : loaded.initializers) {
            reinterpret_cast<void (*)()>(address)();
        }
        stored_image.bytes.clear();

        if (!image.plugin_lifecycle) return {};
        const auto init_it = loaded.exports.find("NativeModuleInitialize");
        const auto shutdown_it = loaded.exports.find("NativeModuleShutdown");
        if (init_it == loaded.exports.end() || shutdown_it == loaded.exports.end())
            throw std::runtime_error("missing SDK lifecycle entrypoint: " + image.id);
        auto *service = impl.service_for(image.id);
        const auto initialize = reinterpret_cast<bool (*)()>(init_it->second);
        const auto shutdown_fn = reinterpret_cast<void (*)()>(shutdown_it->second);
        return {
            [initialize, service]() -> bool {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                service->pending.clear();
                service->fatal_partial = false;
                bool ok = false;
                try {
                    ok = initialize();
                } catch (...) {
                    service->discard_pending();
                    g_active_host_service = previous;
                    throw;
                }
                if (service->fatal_partial) {
                    const auto detail = service->last_partial.empty()
                                            ? std::string("module requested fatal partial status")
                                            : service->last_partial;
                    std::fprintf(stderr, "[native-sdk] fatal partial initialization: %s: %s\n",
                                 service->module_id.c_str(), detail.c_str());
                    std::fflush(stderr);
                    g_active_host_service = previous;
                    std::exit(EXIT_FAILURE);
                }
                if (ok) ok = service->commit_pending();
                else service->discard_pending();
                g_active_host_service = previous;
                return ok;
            },
            [shutdown_fn, service]() {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                try {
                    shutdown_fn();
                } catch (...) {
                    g_active_host_service = previous;
                    throw;
                }
                service->discard_pending();
                g_active_host_service = previous;
            },
        };
    };
    config.backend.accessor = [this](const native_sdk::host::ApprovedModule &module,
                                     const std::string &name) -> native_sdk::ServiceAccessor {
        auto &impl = *impl_;
        if (module.image().id == kInjectorHostModuleId) {
            const auto it = impl.host_exports.find(name);
            if (it == impl.host_exports.end())
                throw std::runtime_error("missing host SDK accessor: " + name);
            return reinterpret_cast<native_sdk::ServiceAccessor>(it->second);
        }
        const auto loaded = impl.loaded.find(module.image().id);
        if (loaded == impl.loaded.end())
            throw std::runtime_error("provider module not mapped: " + module.image().id);
        const auto export_it = loaded->second.exports.find(name);
        if (export_it == loaded->second.exports.end())
            throw std::runtime_error("missing SDK service accessor: " + name);
        return reinterpret_cast<native_sdk::ServiceAccessor>(export_it->second);
    };

    try {
        impl.runtime = std::make_unique<native_sdk::host::ModuleRuntime>(
            config.catalog, std::move(config.options), std::move(config.backend));
    } catch (const std::exception &error) {
        result.detail = error.what();
        return result;
    }
    impl.runtime->plan();
    for (const auto &[path, issue] : impl.runtime->rejected())
        result.rejected.emplace(ds::util::path_to_utf8(path), issue);
    for (const auto &[id, issue] : impl.runtime->excluded())
        result.excluded.emplace(id, issue.detail);
    for (const auto &module : impl.runtime->plan().links().modules)
        result.loaded_order.push_back(module.consumer);
    for (const auto &[key, request] : impl.runtime->plan().requests())
        result.requested_services.push_back(key.contract + ":" + key.type);
    impl.started = impl.runtime->start();
    if (!impl.started) {
        if (!impl.runtime->failures().empty()) {
            const auto &[id, failure] = *impl.runtime->failures().begin();
            result.detail = id + ": " + failure.detail;
        } else if (!impl.runtime->rejected().empty()) {
            result.detail = ds::util::path_to_utf8(impl.runtime->rejected().begin()->first) + ": " + impl.runtime->rejected().begin()->second;
        } else if (!impl.runtime->excluded().empty()) {
            result.detail = impl.runtime->excluded().begin()->first + ": " + impl.runtime->excluded().begin()->second.detail;
        } else {
            result.detail = "native SDK startup failed";
        }
    }
    for (const auto &[id, failure] : impl.runtime->failures())
        result.failures.emplace(id, failure.detail);
    result.ok = impl.started && result.failures.empty() && result.excluded.empty() &&
                result.rejected.empty();
    if (result.excluded.empty()) {
        for (const auto &[id, issue] : impl.runtime->excluded())
            result.excluded.emplace(id, issue.detail);
    }
    for (const auto &id : result.loaded_order) {
        std::fprintf(stderr, "[native-sdk] loaded module: %s\n", id.c_str());
    }
    if (!result.loaded_order.empty()) std::fflush(stderr);
    return result;
}

bool NativeModuleHost::shutdown() {
    auto &impl = *impl_;
    if (!impl.runtime) return false;
    if (impl.shut_down) return true;
    bool ok = false;
    if (impl.startup_thread == std::this_thread::get_id()) {
        try {
            ok = impl.runtime->shutdown();
        } catch (const std::exception &) {
            ok = false;
        }
    } else {
        // ModuleRuntime's session owns a thread_local active-session token.
        // A process-exit destructor can run on another thread, so stop the
        // already-loaded lifecycle entrypoints directly in reverse order.
        const auto &order = impl.runtime->plan().startup_order();
        ok = true;
        for (auto it = order.rbegin(); it != order.rend(); ++it) {
            const auto loaded = impl.loaded.find(*it);
            if (loaded == impl.loaded.end()) continue;
            const auto shutdown = loaded->second.exports.find("NativeModuleShutdown");
            if (shutdown == loaded->second.exports.end()) continue;
            auto *service = impl.service_for(*it);
            ModuleHostService *previous = g_active_host_service;
            g_active_host_service = service;
            try {
                reinterpret_cast<void (*)()>(shutdown->second)();
            } catch (...) {
                ok = false;
            }
            g_active_host_service = previous;
        }
    }
    impl.shut_down = true;
    impl.started = false;
    impl.services.clear();
    return ok;
}

void *NativeModuleHost::module_symbol(std::string_view module_id, std::string_view export_name) const {
    const auto &impl = *impl_;
    if (module_id == kInjectorHostModuleId) {
        const auto it = impl.host_exports.find(std::string(export_name));
        return it == impl.host_exports.end() ? nullptr : reinterpret_cast<void *>(it->second);
    }
    const auto loaded = impl.loaded.find(std::string(module_id));
    if (loaded == impl.loaded.end()) return nullptr;
    const auto it = loaded->second.exports.find(std::string(export_name));
    return it == loaded->second.exports.end() ? nullptr : reinterpret_cast<void *>(it->second);
}

bool NativeModuleHost::running() const { return impl_->started; }
bool NativeModuleHost::module_failed(std::string_view module_id) const {
    const auto &impl = *impl_;
    if (!impl.runtime) return true;
    const std::string id(module_id);
    const auto *plan = impl.runtime ? &impl.runtime->plan() : nullptr;
    return !plan || plan->excluded().contains(id) || impl.runtime->failures().contains(id) ||
           impl.runtime->blocked().contains(id) || !plan->initial().contains(id);
}
const native_sdk::host::ModuleRuntime *NativeModuleHost::runtime() const { return impl_->runtime.get(); }
const native_sdk::host::ModulePlan *NativeModuleHost::plan() const {
    return impl_->runtime ? &impl_->runtime->plan() : nullptr;
}

#else

namespace {

native_sdk::PluginFormat native_module_format() {
#if defined(_WIN32)
    return native_sdk::PluginFormat::Pe;
#elif defined(__APPLE__)
    return native_sdk::PluginFormat::MachO;
#else
    return native_sdk::PluginFormat::Elf;
#endif
}

native_sdk::ModuleArch native_module_arch() {
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64__)
    return native_sdk::ModuleArch::Arm64;
#else
    return native_sdk::ModuleArch::X64;
#endif
}

void *system_load_module(const std::filesystem::path &path, std::string &error) {
#if defined(_WIN32)
    const UINT previous = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX |
                                       SEM_NOGPFAULTERRORBOX);
    SetLastError(0);
    HMODULE handle = LoadLibraryExW(path.wstring().c_str(), nullptr,
                                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                        LOAD_LIBRARY_SEARCH_USER_DIRS);
    if (!handle) {
        SetLastError(0);
        handle = LoadLibraryW(path.wstring().c_str());
    }
    if (!handle) {
        error = "load_failed(err=" + std::to_string(GetLastError()) + ")";
        return nullptr;
    }
    SetErrorMode(previous);
    return reinterpret_cast<void *>(handle);
#else
    void *handle = dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!handle) {
        const char *message = dlerror();
        error = message ? message : "dlopen failed";
    }
    return handle;
#endif
}

void *system_lookup_symbol(void *handle, const char *name) {
#if defined(_WIN32)
    return reinterpret_cast<void *>(GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return handle ? dlsym(handle, name) : nullptr;
#endif
}

} // namespace

struct NativeModuleHost::Impl {
    native_sdk::host::ContractCatalog catalog{native_module_format(), native_module_arch()};
    NativeHostOptions options;
    NativeHostOptions default_options;
    std::map<std::string, void *> handles;
    std::map<std::string, std::map<std::string, std::uintptr_t>> exports;
    std::map<std::string, std::unique_ptr<ModuleHostService>> services;
    std::map<std::string, native_sdk::host::ModuleEntrypoints> module_entrypoints;
    std::vector<std::string> started_ids;
    std::map<std::string, std::uintptr_t> host_exports;
    std::map<std::string, std::string> failures;
    std::map<std::string, std::string> excluded;
    std::map<std::string, std::string> rejected;
    std::vector<std::string> loaded_order;
    bool started = false;
    bool shut_down = false;

    Impl() {
        catalog.add("DstSDK", DST_SDK_CONTRACT_DIGEST, native_sdk::generated::symbols());
        catalog.add("InjectorHost", std::string(native_sdk::generated::InjectorHost::Contract::digest),
                    native_sdk::generated::InjectorHost::symbols());
        catalog.add("NetworkStatsSdk", std::string(native_sdk::generated::NetworkStatsSdk::Contract::digest),
                    native_sdk::generated::NetworkStatsSdk::symbols());
        catalog.add("CoreVmSdk", std::string(native_sdk::generated::CoreVmSdk::Contract::digest),
                    native_sdk::generated::CoreVmSdk::symbols());
        catalog.add("FpsRenderSdk", std::string(native_sdk::generated::FpsRenderSdk::Contract::digest),
                    native_sdk::generated::FpsRenderSdk::symbols());
        catalog.add("NetworkRpcSdk", std::string(native_sdk::generated::NetworkRpcSdk::Contract::digest),
                    native_sdk::generated::NetworkRpcSdk::symbols());
        catalog.add("NetworkTickSdk", std::string(native_sdk::generated::NetworkTickSdk::Contract::digest),
                    native_sdk::generated::NetworkTickSdk::symbols());
        catalog.add("SimLagCompSdk", std::string(native_sdk::generated::SimLagCompSdk::Contract::digest),
                    native_sdk::generated::SimLagCompSdk::symbols());
        catalog.add("NetworkSimSdk", std::string(native_sdk::generated::NetworkSimSdk::Contract::digest),
                    native_sdk::generated::NetworkSimSdk::symbols());
        const auto &table = native_sdk::generated::InjectorHost::symbols();
        const auto it = table.find(kInjectorHostAccessorKey);
        if (it == table.end())
            throw std::runtime_error("generated InjectorHost contract lacks GetInjectorHost");
        host_exports.emplace(it->second.link_name,
                             reinterpret_cast<std::uintptr_t>(&InjectorHost::GetInjectorHost));
    }

    ModuleHostService *service_for(const std::string &id) {
        auto it = services.find(id);
        if (it != services.end()) return it->second.get();
        auto service = std::make_unique<ModuleHostService>();
        service->callbacks = options.callbacks;
        service->is_client = options.is_client;
        service->module_id = id;
        const auto configured = options.module_configs.find(id);
        service->config = configured != options.module_configs.end() ? configured->second : options.config;
        auto *raw = service.get();
        services.emplace(id, std::move(service));
        return raw;
    }
};

NativeModuleHost::NativeModuleHost() : impl_(std::make_unique<Impl>()) {}
NativeModuleHost::~NativeModuleHost() = default;

void NativeModuleHost::set_default_options(NativeHostOptions options) {
    impl_->default_options = std::move(options);
}

bool NativeModuleHost::register_contract(const std::string &id, const std::string &digest,
                                         const native_sdk::BindingTable &entries,
                                         native_sdk::ContractSymbols::Recognizer reserved,
                                         std::string *detail) {
    try {
        impl_->catalog.add(id, digest, entries, reserved);
        return true;
    } catch (const std::exception &error) {
        if (detail) *detail = error.what();
        return false;
    }
}

void NativeModuleHost::attach(PluginHost &host) {
    host.set_native_sdk_host(this);
    host.set_native_sdk_starter([this, &host](bool is_client,
                                              const std::vector<std::filesystem::path> &files,
                                              const std::set<std::string> &roots,
                                              std::string &detail) {
        auto options = impl_->default_options;
        options.is_client = is_client;
        options.module_policies = host.native_sdk_policies();
        options.available_services = host.native_sdk_available_services();
        options.module_configs = host.native_sdk_module_configs();
        if (!options.callbacks.publish_module_service) {
            options.callbacks.publish_module_service =
                [&host](const std::string &module_id, const char *name, const GiType *types,
                        size_t count, void *fn, ds_plugin_invoke_fn invoke) {
                    return host.publish_native_module_service(module_id, name, types, count, fn, invoke);
                };
        }
        if (!options.callbacks.commit_module_services) {
            options.callbacks.commit_module_services =
                [&host](const std::string &module_id,
                        const std::vector<NativeModuleServicePublication> &publications) {
                    return host.publish_native_module_services(module_id, publications);
                };
        }
        auto result = start(options, files, roots);
        if (!result.ok) {
            detail = result.detail.empty() ? "native SDK startup failed" : result.detail;
        }
        return result.ok;
    });
}

NativeModuleHostResult NativeModuleHost::start(const NativeHostOptions &options,
                                               const std::vector<std::filesystem::path> &candidates,
                                               const std::set<std::string> &roots) {
    NativeModuleHostResult result;
    auto &impl = *impl_;
    if (impl.started || !impl.loaded_order.empty()) {
        result.detail = "native SDK runtime already started";
        return result;
    }
    impl.options = options;
    impl.started = false;
    impl.shut_down = false;
    impl.handles.clear();
    impl.exports.clear();
    impl.services.clear();
    impl.module_entrypoints.clear();
    impl.started_ids.clear();
    impl.loaded_order.clear();
    impl.failures.clear();
    impl.excluded.clear();
    impl.rejected.clear();

    std::vector<native_sdk::DiscoveredModule> modules;
    for (const auto &path : candidates) {
        try {
            const auto inspection = native_sdk::inspect_module(path, &impl.catalog.symbols);
            auto module = native_sdk::decode_module(path, inspection, impl.catalog.symbols);
            if (module.format != impl.catalog.target.format ||
                module.architecture != impl.catalog.target.architecture) {
                impl.rejected.emplace(path, "SDK target or architecture mismatch");
                continue;
            }
            bool contracts_ok = !module.contracts.empty();
            for (const auto &[name, digest] : module.contracts) {
                const auto expected = impl.catalog.target.digests.find(name);
                if (expected == impl.catalog.target.digests.end() || expected->second != digest) {
                    contracts_ok = false;
                    break;
                }
            }
            if (!contracts_ok) {
                impl.rejected.emplace(path, "unknown or incompatible SDK contract");
                continue;
            }
            modules.push_back(std::move(module));
        } catch (const std::exception &error) {
            impl.rejected.emplace(path, error.what());
        }
    }
    if (!impl.rejected.empty() && modules.empty()) {
        result.detail = util::path_to_utf8(impl.rejected.begin()->first) + ": " +
                        impl.rejected.begin()->second;
    }
    std::set<std::string> selected_roots = roots;
    auto load_one = [&](const native_sdk::DiscoveredModule &module) -> bool {
        std::string error;
        void *handle = system_load_module(module.path, error);
        if (!handle) {
            impl.failures[module.id] = error;
            return false;
        }
        impl.handles[module.id] = handle;
        auto &entries = impl.exports[module.id];
        for (const auto &name : module.symbols.exports) {
            if (void *address = system_lookup_symbol(handle, name.c_str()))
                entries.emplace(name, reinterpret_cast<std::uintptr_t>(address));
        }
        if (module.plugin_lifecycle) {
            auto init = entries.find("NativeModuleInitialize");
            auto shutdown = entries.find("NativeModuleShutdown");
            if (init == entries.end() || shutdown == entries.end()) {
                impl.failures[module.id] = "missing SDK lifecycle entrypoint";
                return false;
            }
            auto *service = impl.service_for(module.id);
            const auto initialize = reinterpret_cast<bool (*)()>(init->second);
            const auto shutdown_fn = reinterpret_cast<void (*)()>(shutdown->second);
            module_entrypoints.emplace(module.id, ModuleEntrypoints{
                [initialize, shutdown_fn, service]() -> bool {
                    ModuleHostService *previous = g_active_host_service;
                    g_active_host_service = service;
                    service->pending.clear();
                    service->fatal_partial = false;
                    bool ok = false;
                    try {
                        ok = initialize();
                    } catch (...) {
                        service->discard_pending();
                        g_active_host_service = previous;
                        throw;
                    }
                    if (service->fatal_partial) {
                        const auto detail = service->last_partial.empty()
                                                ? std::string("module requested fatal partial status")
                                                : service->last_partial;
                        std::fprintf(stderr, "[native-sdk] fatal partial initialization: %s: %s\n",
                                     service->module_id.c_str(), detail.c_str());
                        std::fflush(stderr);
                        g_active_host_service = previous;
                        std::exit(EXIT_FAILURE);
                    }
                    if (ok) ok = service->commit_pending();
                    else service->discard_pending();
                    g_active_host_service = previous;
                    return ok;
                },
                [shutdown_fn, service]() {
                    ModuleHostService *previous = g_active_host_service;
                    g_active_host_service = service;
                    try {
                        shutdown_fn();
                    } catch (...) {
                        g_active_host_service = previous;
                        throw;
                    }
                    service->discard_pending();
                    g_active_host_service = previous;
                }});
        }
        impl.loaded_order.push_back(module.id);
        return true;
    };
    // Providers are loaded before consumers so the system loader can resolve
    // provider exports on platforms using normal dynamic linking.
    std::vector<const native_sdk::DiscoveredModule *> ordered;
    for (const auto &module : modules)
        if (!module.symbols.exports.empty() && !module.plugin_lifecycle) ordered.push_back(&module);
    for (const auto &module : modules)
        if (!( !module.symbols.exports.empty() && !module.plugin_lifecycle)) ordered.push_back(&module);
    for (auto *module : ordered) {
        if (!selected_roots.empty() && !selected_roots.contains(module->id) &&
            module->symbols.exports.empty() && module->plugin_lifecycle) continue;
        if (!load_one(*module)) {
            if (selected_roots.contains(module->id)) {
                impl.excluded[module->id] = impl.failures[module->id];
            }
        } else if (selected_roots.contains(module->id)) {
            selected_roots.erase(module->id);
        }
    }
    for (const auto &id : selected_roots) impl.excluded[id] = "unknown SDK root";
    // Start lifecycle modules in loaded order; failures stay isolated per module.
    std::vector<std::string> started;
    for (const auto &id : impl.loaded_order) {
        auto it = module_entrypoints.find(id);
        if (it == module_entrypoints.end()) continue;
        try {
            if (!it->second.initialize()) {
                impl.failures[id] = "NativeModuleInitialize returned false";
                continue;
            }
        } catch (const std::exception &error) {
            impl.failures[id] = error.what();
            continue;
        } catch (...) {
            impl.failures[id] = "NativeModuleInitialize threw";
            continue;
        }
        started.push_back(id);
    }
    impl.started = !started.empty();
    result.loaded_order = started;
    result.failures = impl.failures;
    result.excluded = impl.excluded;
    result.rejected = impl.rejected;
    result.ok = !impl.loaded_order.empty() && impl.failures.empty() && impl.excluded.empty() &&
                impl.rejected.empty();
    if (!result.ok && result.detail.empty()) {
        if (!impl.failures.empty()) result.detail = impl.failures.begin()->first + ": " + impl.failures.begin()->second;
        else if (!impl.excluded.empty()) result.detail = impl.excluded.begin()->first + ": " + impl.excluded.begin()->second;
        else if (!impl.rejected.empty()) result.detail = util::path_to_utf8(impl.rejected.begin()->first) + ": " + impl.rejected.begin()->second;
        else result.detail = "native SDK startup failed";
    }
    impl.started_ids = std::move(started);
    return result;
}

bool NativeModuleHost::shutdown() {
    auto &impl = *impl_;
    if (impl.shut_down) return true;
    bool ok = true;
    for (auto it = impl.started_ids.rbegin(); it != impl.started_ids.rend(); ++it) {
        const auto entry = module_entrypoints.find(*it);
        if (entry == module_entrypoints.end()) continue;
        try {
            entry->second.shutdown();
        } catch (...) {
            ok = false;
        }
    }
    impl.started_ids.clear();
    impl.handles.clear();
    impl.exports.clear();
    impl.services.clear();
    impl.started = false;
    impl.shut_down = true;
    return ok;
}

void *NativeModuleHost::module_symbol(std::string_view module_id, std::string_view export_name) const {
    const auto &impl = *impl_;
    if (module_id == kInjectorHostModuleId) {
        const auto it = impl.host_exports.find(std::string(export_name));
        return it == impl.host_exports.end() ? nullptr : reinterpret_cast<void *>(it->second);
    }
    const auto loaded = impl.exports.find(std::string(module_id));
    if (loaded == impl.exports.end()) return nullptr;
    const auto it = loaded->second.find(std::string(export_name));
    return it == loaded->second.end() ? nullptr : reinterpret_cast<void *>(it->second);
}

bool NativeModuleHost::running() const { return impl_->started; }
bool NativeModuleHost::module_failed(std::string_view module_id) const {
    const std::string id(module_id);
    return impl_->failures.contains(id) || impl_->excluded.contains(id) ||
           std::ranges::find(impl_->loaded_order, id) == impl_->loaded_order.end();
}
const native_sdk::host::ModuleRuntime *NativeModuleHost::runtime() const { return nullptr; }
const native_sdk::host::ModulePlan *NativeModuleHost::plan() const { return nullptr; }

#endif

} // namespace ds::plugin
