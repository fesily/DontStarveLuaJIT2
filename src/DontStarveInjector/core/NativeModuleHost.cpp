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
#include "PhysicsJoltSdkBindings.hpp"
#include "PhysicsJoltSdkQuery.hpp"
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
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <unordered_set>

#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)
#  include "NativeElfLoader.hpp"
#  include <frida-gum.h>
#  include "GumElf.hpp"

#  include <dlfcn.h>
#  include <elf.h>
#  include <sys/mman.h>
#else
#  include "GumImage.hpp"
#  include "GumImports.hpp"
#  include "ModuleDescriptor.hpp"
#  include "ModuleLoader.hpp"
#  include "PlatformModuleLayout.hpp"
#  include <frida-gum.h>
#  if defined(__linux__)
#    include <elf.h>
#  endif
#  if !defined(_WIN32)
#    include <sys/mman.h>
#    include <unistd.h>
#  endif
#  if defined(_WIN32)
#    ifndef NOMINMAX
#      define NOMINMAX
#    endif
#    ifndef WIN32_LEAN_AND_MEAN
#      define WIN32_LEAN_AND_MEAN
#    endif
#    include <Windows.h>
#    include "util/module.hpp"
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
    std::string module_path;
    std::string last_error;
    std::string last_partial;

    bool IsClient() const override { return is_client; }
    const char *GetModulePath() const override {
        return module_path.empty() ? nullptr : module_path.c_str();
    }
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
    std::vector<std::string> committed_services;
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
        } else if (!callbacks.publish_module_service && !callbacks.publish_service) {
            ok = ds::plugin::commit_native_module_publications(publications, {});
        } else {
            ok = true;
            for (const auto &entry : pending) {
                bool accepted = false;
                if (callbacks.publish_module_service)
                    accepted = callbacks.publish_module_service(module_id, entry.name.c_str(),
                                                                 entry.types.data(), entry.count,
                                                                 entry.fn, entry.invoke);
                else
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
        if (ok) {
            committed_services.clear();
            for (const auto &entry : pending) committed_services.push_back(entry.name);
        }
        pending.clear();
        return ok;
    }
    void discard_pending() { pending.clear(); }
    void revoke_committed() {
        for (const auto &name : committed_services) {
            ds::plugin::unregister_service(name);
            ds::plugin::unregister_game_injector_export(name.c_str());
        }
        committed_services.clear();
    }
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

[[noreturn]] void fatal_partial_exit(ModuleHostService *service) {
    const auto detail = service->last_partial.empty()
                            ? std::string("module requested fatal partial status")
                            : service->last_partial;
    std::fprintf(stderr, "[native-sdk] fatal partial initialization: %s: %s\n",
                 service->module_id.c_str(), detail.c_str());
    std::fflush(stderr);
    std::exit(EXIT_FAILURE);
}
} // namespace

} // namespace ds::plugin

namespace InjectorHost {
IInjectorHost *GetInjectorHost() {
    return ds::plugin::g_active_host_service;
}
} // namespace InjectorHost

namespace ds::plugin {

#if defined(__linux__) && !defined(DS_NATIVE_SDK_FORCE_NONLINUX)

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
    std::vector<std::pair<std::size_t, std::size_t>> scan_ranges;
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
    // The ELF address span can contain unmapped pages between PT_LOADs.
    if (ehdr.e_phentsize != sizeof(Elf64_Phdr) || ehdr.e_phoff > bytes.size() ||
        ehdr.e_phnum > (bytes.size() - ehdr.e_phoff) / sizeof(Elf64_Phdr)) {
        out.error = "invalid game ELF program headers";
        return false;
    }
    for (std::size_t i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr ph{};
        std::memcpy(&ph, bytes.data() + ehdr.e_phoff + i * sizeof(ph), sizeof(ph));
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_R) || !ph.p_memsz) continue;
        if (ph.p_vaddr > size || ph.p_memsz > size - ph.p_vaddr) {
            out.error = "readable game ELF segment outside image";
            return false;
        }
        const auto end = ph.p_vaddr + ph.p_memsz;
        if (!out.scan_ranges.empty() && ph.p_vaddr <= out.scan_ranges.back().second)
            out.scan_ranges.back().second = std::max(out.scan_ranges.back().second, end);
        else
            out.scan_ranges.emplace_back(ph.p_vaddr, end);
    }
    if (out.scan_ranges.empty()) {
        out.error = "no readable game ELF segments";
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
    std::vector<std::string> mapped_order;
    std::vector<std::string> loaded_order;
    std::vector<std::string> started_ids;
    std::unordered_set<std::string> linked_ids;
 
    ~Impl() {
        // A custom-mapped module with live non-host-thread TLS users stays
        // resident. Preserve its full custom SDK dependency closure (including
        // independent providers without PT_TLS) so surviving threads cannot
        // observe dangling strong imports after the host is destroyed.
        std::set<std::string> pinned;
        for (const auto &[id, elf] : loaded) {
            if (elf.has_other_thread_tls_users()) pinned.insert(id);
        }
        if (!pinned.empty() && runtime) {
            bool changed = true;
            while (changed) {
                changed = false;
                for (const auto &module : runtime->plan().links().modules) {
                    if (!pinned.contains(module.consumer)) continue;
                    for (const auto &[name, edge] : module.imports) {
                        (void) name;
                        if (const auto *export_target =
                                std::get_if<native_sdk::ExportTarget>(&edge.target)) {
                            if (pinned.insert(export_target->module_id).second) changed = true;
                        }
                    }
                }
            }
            for (const auto &id : pinned) {
                auto it = loaded.find(id);
                if (it != loaded.end()) it->second.pin_resident();
            }
        }
    }
 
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
        catalog.add("PhysicsJoltSdk",
                    std::string(native_sdk::generated::PhysicsJoltSdk::Contract::digest),
                    native_sdk::generated::PhysicsJoltSdk::symbols());
        const auto &table = native_sdk::generated::InjectorHost::symbols();
        const auto it = table.find(kInjectorHostAccessorKey);
        if (it == table.end())
            throw std::runtime_error("generated InjectorHost contract lacks GetInjectorHost");
        host_exports.emplace(it->second.link_name,
                             reinterpret_cast<std::uintptr_t>(&InjectorHost::GetInjectorHost));
    }

    void record_module_path(const std::string &id, const std::filesystem::path &path) {
        module_paths[id] = path;
        const auto it = services.find(id);
        if (it != services.end()) it->second->module_path = ds::util::path_to_utf8(path);
    }

    ModuleHostService *service_for(const std::string &id) {
        auto it = services.find(id);
        if (it != services.end()) {
            if (it->second->module_path.empty()) {
                const auto path_it = module_paths.find(id);
                if (path_it != module_paths.end())
                    it->second->module_path = ds::util::path_to_utf8(path_it->second);
            }
            return it->second.get();
        }
        auto service = std::make_unique<ModuleHostService>();
        service->callbacks = options.callbacks;
        if (options.callbacks.module_log) {
            service->callbacks.module_log = options.callbacks.module_log;
        }
        service->is_client = options.is_client;
        service->module_id = id;
        const auto path_it = module_paths.find(id);
        if (path_it != module_paths.end())
            service->module_path = ds::util::path_to_utf8(path_it->second);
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
    callbacks.scan_ranges = sections.scan_ranges;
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
    const auto it = table.find("AppVersion::GetBranch");
    if (it == table.end()) return nullptr;
    const auto rule = it->second.rules.find("linux");
    if (rule == it->second.rules.end()) return nullptr;
    const auto result = native_sdk::resolve(rule->second, image, callbacks);
    const auto target = result.target();
    if (!target) return nullptr;
    const auto address = reinterpret_cast<uintptr_t>(range->base_address) + *target;
    using GetBuildTypeFn = const char *(*)();
    return reinterpret_cast<GetBuildTypeFn>(address)();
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
    impl.mapped_order.clear();
    impl.loaded_order.clear();
    impl.started_ids.clear();
    impl.linked_ids.clear();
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
    callbacks.scan_ranges = impl.game_sections.scan_ranges;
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
        impl.record_module_path(image.id, image.path);
        impl.loaded.emplace(image.id, std::move(loaded));
        impl.mapped_order.push_back(image.id);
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
        std::map<std::size_t, std::uintptr_t> writes;
        std::set<std::size_t> all_slots;
        auto bindable = loaded.resident;
        auto trim_relro = [&](std::size_t offset) {
            const auto slot_end = offset + sizeof(std::uintptr_t);
            std::vector<native_sdk::host::ImageRange> trimmed;
            for (const auto range : bindable.relro) {
                if (slot_end <= range.begin || offset >= range.end) {
                    trimmed.push_back(range);
                    continue;
                }
                if (range.begin < offset) trimmed.push_back({range.begin, offset});
                if (slot_end < range.end) trimmed.push_back({slot_end, range.end});
            }
            bindable.relro = std::move(trimmed);
        };
        for (const auto &[name, edge] : links.imports) {
            const auto slot_it = stored_image.slots.find(name);
            if (slot_it == stored_image.slots.end() || slot_it->second.empty())
                throw std::runtime_error("missing native SDK relocation slot: " + name);
            for (const auto offset : slot_it->second) {
                if (!all_slots.insert(offset).second)
                    throw std::runtime_error("duplicate SDK import slot: " + name);
                trim_relro(offset);
            }
            if (std::holds_alternative<native_sdk::NativeTarget>(edge.target) ||
                std::holds_alternative<native_sdk::FieldTarget>(edge.target)) {
                native_links.imports.emplace(name, edge);
                native_slots.emplace(name, slot_it->second);
            }
        }
        for (const auto &[name, edge] : links.imports) {
            const auto slot_it = stored_image.slots.find(name);
            for (const auto offset : slot_it->second) {
                if (!slot_offset_valid(bindable, offset))
                    throw std::runtime_error("invalid or protected SDK import slot: " + name);
            }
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
            for (const auto offset : slot_it->second) {
                if (!writes.emplace(offset, target).second)
                    throw std::runtime_error("duplicate SDK import slot: " + name);
            }
        }
        if (!native_links.imports.empty()) {
            native_sdk::elf::bind_native(native_sdk::ModuleArch::X64, native_links, native_slots,
                                         bindable, impl.game_resident);
        }
        for (const auto &[offset, target] : writes) {
            std::memcpy(loaded.resident.base + offset, &target, sizeof(target));
        }
        std::string protect_error;
        if (!protect_native_elf(loaded, protect_error))
            throw std::runtime_error("native ELF protection failed (" + protect_error + "): " + image.id);
        std::string init_error;
        if (!run_native_elf_initializers(loaded, init_error))
            throw std::runtime_error("native ELF initialization failed (" + init_error + "): " + image.id);
        stored_image.bytes.clear();
        impl.linked_ids.insert(image.id);

        if (!image.plugin_lifecycle) return {};
        const auto init_it = loaded.exports.find("NativeModuleInitialize");
        const auto shutdown_it = loaded.exports.find("NativeModuleShutdown");
        if (init_it == loaded.exports.end() || shutdown_it == loaded.exports.end())
            throw std::runtime_error("missing SDK lifecycle entrypoint: " + image.id);
        auto *service = impl.service_for(image.id);
        const auto initialize = reinterpret_cast<bool (*)()>(init_it->second);
        const auto shutdown_fn = reinterpret_cast<void (*)()>(shutdown_it->second);
        const std::string module_id = image.id;
        auto *host_impl = impl_.get();
        return {
            [initialize, service, module_id, host_impl]() -> bool {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                service->pending.clear();
                service->fatal_partial = false;
                bool ok = false;
                try {
                    ok = initialize();
                } catch (...) {
                    if (service->fatal_partial) fatal_partial_exit(service);
                    service->discard_pending();
                    g_active_host_service = previous;
                    throw;
                }
                if (service->fatal_partial) fatal_partial_exit(service);
                if (ok) ok = service->commit_pending();
                else service->discard_pending();
                g_active_host_service = previous;
                if (ok) host_impl->started_ids.push_back(module_id);
                return ok;
            },
            [shutdown_fn, service]() {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                try {
                    shutdown_fn();
                } catch (...) {
                    service->revoke_committed();
                    g_active_host_service = previous;
                    throw;
                }
                service->discard_pending();
                service->revoke_committed();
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
    for (const auto &[key, request] : impl.runtime->plan().requests())
        result.requested_services.push_back(key.contract + ":" + key.type);
    const bool runtime_started = impl.runtime->start();
    impl.started = runtime_started || !impl.started_ids.empty();
    if (!runtime_started) {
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
    result.ok = runtime_started && result.failures.empty() && result.excluded.empty() &&
                result.rejected.empty();
    if (result.excluded.empty()) {
        for (const auto &[id, issue] : impl.runtime->excluded())
            result.excluded.emplace(id, issue.detail);
    }
    const std::set<std::string> started_ids(impl.started_ids.begin(), impl.started_ids.end());
    const auto &link_only = impl.runtime->plan().link_only();
    for (const auto &id : impl.mapped_order) {
        if (started_ids.contains(id) || (link_only.contains(id) && impl.linked_ids.contains(id)))
            result.loaded_order.push_back(id);
    }
    for (const auto &id : result.loaded_order) {
        std::fprintf(stderr, "[native-sdk] loaded module: %s\n", id.c_str());
    }
    if (!result.loaded_order.empty()) std::fflush(stderr);
    impl.loaded_order = result.loaded_order;
    return result;
}

bool NativeModuleHost::shutdown() {
    auto &impl = *impl_;
    if (!impl.runtime) return false;
    if (impl.shut_down) return true;
    if (impl.startup_thread != std::this_thread::get_id()) {
        // active_session is thread_local in native-sdk. Refuse rather than
        // reporting success while leaving the startup thread's ModuleSession
        // open and its service capability alive.
        std::fprintf(stderr,
                     "[native-sdk] error: shutdown rejected: must run on the startup thread\n");
        std::fflush(stderr);
        return false;
    }
    bool ok = false;
    try {
        ok = impl.runtime->shutdown();
    } catch (const std::exception &error) {
        std::fprintf(stderr, "[native-sdk] error: session shutdown failed: %s\n", error.what());
        std::fflush(stderr);
        ok = false;
    }
    if (ok) {
        std::fprintf(stderr, "[native-sdk] host shutdown complete: %s\n",
                     impl.shut_down ? "already stopped" : "session closed");
        std::fflush(stderr);
    }
    for (const auto &id : impl.started_ids) {
        if (auto it = impl.services.find(id); it != impl.services.end())
            it->second->revoke_committed();
    }
    impl.started_ids.clear();
    impl.linked_ids.clear();
    impl.loaded_order.clear();
    impl.shut_down = true;
    impl.started = false;
    impl.services.clear();
    g_active_host_service = nullptr;
    if (g_active_impl == impl_.get()) g_active_impl = nullptr;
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
const std::vector<std::string> &NativeModuleHost::loaded_order() const {
    return impl_->loaded_order;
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

std::string make_synthetic_descriptor(const std::string &id, const std::string &version,
                                      const std::string &contract_id, const std::string &digest) {
    constexpr std::size_t header = 112, record = 128;
    std::string descriptor(header + record, '\0');
    static const unsigned char magic[11] = {'N', 'A', 'T', 'S', 'D', 'K', 6, 112, 128, 1, 0};
    std::memcpy(descriptor.data(), magic, sizeof(magic));
#if defined(_WIN32)
    descriptor[11] = 1;
    descriptor[13] = 1;
#elif defined(__APPLE__)
    descriptor[11] = 3;
    descriptor[13] = 2;
#else
    descriptor[11] = 2;
    descriptor[13] = 2;
#endif
    descriptor[12] = native_module_arch() == native_sdk::ModuleArch::Arm64 ? 2 : 1;
    descriptor[15] = 1;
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

std::string read_file_bytes(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read " + ds::util::path_to_utf8(path));
    return {std::istreambuf_iterator<char>(input), {}};
}

bool build_native_image(const NativeGameImage &game, native_sdk::PluginFormat format,
                        native_sdk::host::NativeImage &image, std::string &error) {
    if (!game.base || !game.size) {
        error = "native SDK host requires a game image base and size";
        return false;
    }
    image.bytes = native_sdk::Image(game.base, game.size);
    if (format == native_sdk::PluginFormat::Elf) {
#if defined(__linux__)
        const std::string bytes = read_file_bytes(game.path);
        if (bytes.size() < sizeof(Elf64_Ehdr)) {
            error = "truncated game ELF";
            return false;
        }
        Elf64_Ehdr eh{};
        std::memcpy(&eh, bytes.data(), sizeof(eh));
        if (std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
            eh.e_phentsize != sizeof(Elf64_Phdr) ||
            eh.e_phoff + static_cast<std::uint64_t>(eh.e_phnum) * sizeof(Elf64_Phdr) > bytes.size()) {
            error = "invalid game ELF program headers";
            return false;
        }
        for (std::uint16_t i = 0; i < eh.e_phnum; ++i) {
            Elf64_Phdr ph{};
            std::memcpy(&ph, bytes.data() + eh.e_phoff + i * sizeof(Elf64_Phdr), sizeof(ph));
            if (ph.p_type != PT_LOAD || !ph.p_memsz) continue;
            const auto end = static_cast<std::size_t>(ph.p_vaddr + ph.p_memsz);
            if (end > game.size) continue;
            const native_sdk::host::ImageRange range{static_cast<std::size_t>(ph.p_vaddr), end};
            if (ph.p_flags & PF_R) image.readable.push_back(range);
            if (ph.p_flags & PF_X) image.executable.push_back(range);
        }
#else
        error = "ELF game image is unsupported on this platform";
        return false;
#endif
    } else if (format == native_sdk::PluginFormat::Pe) {
#if defined(_WIN32)
        const std::string bytes = read_file_bytes(game.path);
        ds::platform::PeImageInfo pe{};
        std::string pe_error;
        if (!ds::platform::parse_pe64_headers(reinterpret_cast<const std::uint8_t *>(bytes.data()),
                                              bytes.size(), pe, pe_error) ||
            pe.machine != 0x8664u) {
            error = "invalid game PE: " + (pe_error.empty() ? std::string("expected x64") : pe_error);
            return false;
        }
        std::vector<std::pair<std::size_t, std::size_t>> readable, executable;
        if (!ds::platform::collect_pe64_ranges(pe, game.size, readable, executable, pe_error)) {
            error = pe_error;
            return false;
        }
        for (const auto &[begin, end] : readable)
            image.readable.push_back({begin, end});
        for (const auto &[begin, end] : executable)
            image.executable.push_back({begin, end});
#else
        error = "PE game image is unsupported on this host";
        return false;
#endif
    } else {
#if defined(__APPLE__)
        const auto file = game.path.c_str();
        GError *gum_error = nullptr;
        auto *module = gum_macho_module_new_from_file(file, GUM_NATIVE_CPU, gum_query_ptrauth_support(),
                                                      GUM_MACHO_MODULE_FLAGS_NONE, &gum_error);
        if (!module) {
            error = gum_error ? gum_error->message : "cannot inspect game Mach-O";
            if (gum_error) g_error_free(gum_error);
            return false;
        }
        std::vector<std::pair<std::string, std::uint64_t>> segments;
        for (gsize i = 0;; ++i) {
            const auto *segment = gum_macho_module_get_nth_segment(module, i);
            if (!segment) break;
            segments.emplace_back(segment->name, static_cast<std::uint64_t>(segment->vm_address));
            if (i >= 4096) break;
        }
        const auto preferred_text = ds::platform::macho_preferred_text_base(
            segments, static_cast<std::uint64_t>(module->preferred_address));
        struct GameSectionContext {
            native_sdk::host::NativeImage *image = nullptr;
            std::uint64_t preferred_text = 0;
        } section_context{&image, preferred_text};
        gum_macho_module_enumerate_sections(module, [](const GumMachoSectionDetails *details, gpointer data) -> gboolean {
            auto &ctx = *static_cast<GameSectionContext *>(data);
            std::uint64_t offset = 0;
            if (!ds::platform::macho_vmaddr_to_span_offset(details->vm_address, ctx.preferred_text,
                                                           details->size, ctx.image->bytes.size(), offset))
                return TRUE;
            const native_sdk::host::ImageRange range{static_cast<std::size_t>(offset),
                                                     static_cast<std::size_t>(offset + details->size)};
            if (details->protection & 1) ctx.image->readable.push_back(range);
            if (details->protection & 4) ctx.image->executable.push_back(range);
            return TRUE;
        }, &section_context);
        g_object_unref(module);
#else
        error = "Mach-O game image is unsupported on this host";
        return false;
#endif
    }
    if (image.readable.empty() || image.executable.empty()) {
        error = "game image has no readable/executable ranges";
        return false;
    }
    const auto image_base = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(game.base));
    std::vector<std::pair<std::size_t, std::size_t>> release_readable;
    release_readable.reserve(image.readable.size());
    for (const auto &range : image.readable)
        release_readable.emplace_back(static_cast<std::size_t>(range.begin),
                                      static_cast<std::size_t>(range.end));
    image.callbacks.filters["VerifyReleaseString"] =
        [image_base, release_readable](native_sdk::Image img, native_sdk::Candidate candidate) -> bool {
        return ds::platform::verify_release_string_candidate(
            img.data(), img.size(), image_base, static_cast<std::size_t>(candidate.current),
            release_readable);
    };
    image.callbacks.filters["FilteredLowest"] = image.callbacks.filters["VerifyReleaseString"];
    image.callbacks.filters["VerifyExecutionErrorStorage"] = [](native_sdk::Image, native_sdk::Candidate) { return true; };
    image.callbacks.filters["VerifyNotebookMode"] = [](native_sdk::Image, native_sdk::Candidate) { return true; };
    image.callbacks.filters["VerifyMacosVersion"] = [](native_sdk::Image, native_sdk::Candidate) { return true; };
    return true;
}

struct PlatformModule {
    void *handle = nullptr;
    std::uintptr_t base = 0;
    std::map<std::string, std::uintptr_t> exports;
    std::map<std::string, std::vector<std::uintptr_t>> import_slots;
#if defined(_WIN32)
    std::uint32_t image_size = 0;
#endif
};

std::uintptr_t resolve_target(const native_sdk::LinkEdge &edge, const std::string &name,
                              const native_sdk::host::ContractCatalog &catalog,
                              const NativeGameImage &game,
                              const std::map<std::string, PlatformModule> &modules,
                              const std::map<std::string, std::uintptr_t> &host_exports);

#if defined(_WIN32)
std::uintptr_t module_base_from_handle(void *handle) { return reinterpret_cast<std::uintptr_t>(handle); }

struct StubSearchState {
    std::mutex mutex;
    std::set<std::wstring> added_dirs;
    std::map<std::string, HMODULE> modules;
};

StubSearchState &stub_search_state() {
    static auto *state = new StubSearchState();
    return *state;
}

// Register the generated per-contract stub DLL directory with the OS loader
// before LoadLibraryExW. The stubs cover every contract .dll (DstSDK.dll,
// InjectorHost.dll and each extension <Contract>.dll) so the Windows loader
// can satisfy the plugin's PE import descriptors; PlatformBackend::link then
// overwrites only the SDK contract IAT slots with resolved plan targets.
bool ensure_sdk_stub_search_paths(const std::filesystem::path &module_path, std::string &error) {
    std::vector<std::filesystem::path> candidates;
#if defined(DS_NATIVE_SDK_STUB_DIR)
    candidates.push_back(ds::util::path_from_utf8(DS_NATIVE_SDK_STUB_DIR));
#endif
    if (const char *env = std::getenv("DS_LUAJIT_SDK_STUB_DIR"); env && *env)
        candidates.push_back(ds::util::path_from_utf8(env));
    auto directory = module_path.parent_path();
    for (int depth = 0; depth < 4 && !directory.empty(); ++depth) {
        candidates.push_back(directory / "deps");
        const auto parent = directory.parent_path();
        if (parent == directory) break;
        directory = parent;
    }
    HMODULE self = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&ensure_sdk_stub_search_paths), &self)) {
        wchar_t module_file[MAX_PATH]{};
        const DWORD len = GetModuleFileNameW(self, module_file, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            const auto self_dir = std::filesystem::path(std::wstring(module_file, len)).parent_path();
            candidates.push_back(self_dir / "deps");
        }
    }
    static constexpr const char *kContracts[] = {
        "DstSDK", "InjectorHost", "NetworkStatsSdk", "CoreVmSdk", "FpsRenderSdk",
        "NetworkRpcSdk", "NetworkTickSdk", "SimLagCompSdk", "NetworkSimSdk", "PhysicsJoltSdk"};
    std::vector<std::filesystem::path> existing;
    for (const auto &candidate : candidates) {
        std::error_code ec;
        if (candidate.empty() || !std::filesystem::is_directory(candidate, ec)) continue;
        auto canonical = std::filesystem::weakly_canonical(candidate, ec);
        const auto dir = ec ? candidate : canonical;
        if (std::find(existing.begin(), existing.end(), dir) == existing.end()) existing.push_back(dir);
    }
    auto &state = stub_search_state();
    std::lock_guard lock(state.mutex);
    for (const auto &dir : existing) {
        const auto wide = dir.wstring();
        if (state.added_dirs.insert(wide).second) {
            SetLastError(0);
            if (!AddDllDirectory(wide.c_str()) && GetLastError() != ERROR_ALREADY_EXISTS) {
                const DWORD code = GetLastError();
                error = "AddDllDirectory failed for SDK stub directory (error " + std::to_string(code) + ")";
                return false;
            }
        }
        // Preload any stub DLLs present so dependency resolution finds them
        // even when a search-path variant is unavailable.
        for (const char *contract : kContracts) {
            const auto stub = dir / (std::string(contract) + ".dll");
            std::error_code ec;
            if (!std::filesystem::is_regular_file(stub, ec)) continue;
            HMODULE stub_handle = LoadLibraryExW(
                stub.wstring().c_str(), nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                    LOAD_LIBRARY_SEARCH_USER_DIRS);
            if (!stub_handle) {
                const DWORD code = GetLastError();
                error = "cannot preload SDK stub " + ds::util::path_to_utf8(stub) +
                        " (error " + std::to_string(code) + ")";
                return false;
            }
            state.modules.try_emplace(contract, stub_handle);
        }
    }
    return true;
}

bool bind_windows_stub_symbol(const std::string &contract, const std::string &symbol,
                              std::uintptr_t target, std::string &error) {
    HMODULE stub = nullptr;
    {
        auto &state = stub_search_state();
        std::lock_guard lock(state.mutex);
        const auto it = state.modules.find(contract);
        if (it != state.modules.end()) stub = it->second;
    }
    if (!stub) {
        error = "SDK contract stub not loaded: " + contract;
        return false;
    }
    using BindFn = int (*)(const char *, void *);
    const auto bind = reinterpret_cast<BindFn>(GetProcAddress(stub, "ds_sdk_stub_bind"));
    if (!bind) {
        error = "SDK contract stub lacks ds_sdk_stub_bind: " + contract;
        return false;
    }
    if (!bind(symbol.c_str(), reinterpret_cast<void *>(target))) {
        error = "SDK contract stub rejected symbol " + symbol + " for " + contract;
        return false;
    }
    return true;
}

bool map_windows_module(const std::filesystem::path &path, std::uint32_t image_size,
                        PlatformModule &out, std::string &error) {
    if (!image_size) {
        error = "PE module has zero image size";
        return false;
    }
    std::error_code path_ec;
    auto absolute_path = std::filesystem::weakly_canonical(path, path_ec);
    if (path_ec) absolute_path = std::filesystem::absolute(path, path_ec);
    if (path_ec || absolute_path.empty()) absolute_path = path;
    if (!ensure_sdk_stub_search_paths(absolute_path, error)) return false;
    const UINT previous_mode = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    SetLastError(0);
    HMODULE handle = LoadLibraryExW(absolute_path.wstring().c_str(), nullptr,
                                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                        LOAD_LIBRARY_SEARCH_USER_DIRS);
    const DWORD load_error = handle ? 0 : GetLastError();
    SetErrorMode(previous_mode);
    if (!handle) {
        error = "LoadLibraryExW failed (error " + std::to_string(load_error) + ")";
        return false;
    }
    out.handle = handle;
    out.base = reinterpret_cast<std::uintptr_t>(handle);
    out.image_size = image_size;
    return true;
}

// Patch SDK contract imports in the OS-mapped PE image. Non-SDK imports were
// already resolved by LoadLibraryExW (system DLLs and preloaded contract stubs).
bool link_windows_module(PlatformModule &module, const native_sdk::ModuleLinks &links,
                         const native_sdk::host::ContractCatalog &catalog,
                         const NativeGameImage &game,
                         const std::map<std::string, PlatformModule> &modules,
                         const std::map<std::string, std::uintptr_t> &host_exports,
                         std::string &error) {
    const auto *base = reinterpret_cast<const std::uint8_t *>(module.base);
    if (!base || !module.image_size) {
        error = "mapped PE module has no image";
        return false;
    }
    ds::platform::PeImageInfo mapped{};
    if (!ds::platform::parse_pe64_headers(base, module.image_size, mapped, error) ||
        mapped.machine != 0x8664u) {
        if (error.empty()) error = "mapped module is not a Windows x64 PE";
        return false;
    }
    std::vector<ds::platform::PeImportRef> imports;
    if (!ds::platform::parse_pe64_imports(base, module.image_size, mapped, imports, error))
        return false;

    std::map<std::string, std::uintptr_t> planned;
    for (const auto &[name, edge] : links.imports) {
        planned.emplace(name, resolve_target(edge, name, catalog, game, modules, host_exports));
    }
    std::set<std::string> patched;
    for (const auto &ref : imports) {
        std::string contract;
        for (const auto &id : catalog.symbols.ids) {
            if (ds::platform::pe64_imported_dll_is(ref.dll, id)) {
                contract = id;
                break;
            }
        }
        if (contract.empty()) {
            if (catalog.symbols.recognizes(ref.name)) {
                error = "SDK import from unexpected DLL: " + ref.dll + "!" + ref.name;
                return false;
            }
            continue;
        }
        if (ref.by_ordinal) {
            error = "ordinal SDK import is unsupported: " + contract;
            return false;
        }
        const auto owner = catalog.symbols.owners.find(ref.name);
        if (owner == catalog.symbols.owners.end() || owner->second != contract) {
            error = "unknown or misplaced SDK import: " + ref.dll + "!" + ref.name;
            return false;
        }
        const auto target = planned.find(ref.name);
        if (target == planned.end()) {
            error = "unplanned SDK import in PE module: " + ref.name;
            return false;
        }
        if (ref.iat_rva > module.image_size ||
            sizeof(std::uintptr_t) > module.image_size - ref.iat_rva) {
            error = "SDK IAT slot outside mapped PE image: " + ref.name;
            return false;
        }
        auto *slot = reinterpret_cast<void *>(module.base + ref.iat_rva);
        DWORD old_protect = 0;
        if (!VirtualProtect(slot, sizeof(std::uintptr_t), PAGE_READWRITE, &old_protect)) {
            error = "VirtualProtect failed for SDK IAT slot: " + ref.name;
            return false;
        }
        std::memcpy(slot, &target->second, sizeof(target->second));
        DWORD ignored = 0;
        VirtualProtect(slot, sizeof(std::uintptr_t), old_protect, &ignored);
        FlushInstructionCache(GetCurrentProcess(), slot, sizeof(target->second));
        patched.insert(ref.name);
    }
    for (const auto &[name, edge] : links.imports) {
        (void) edge;
        if (!patched.contains(name)) {
            error = "missing native SDK relocation slot: " + name;
            return false;
        }
    }
    return true;
}
#else
std::uintptr_t module_base_from_handle(void *handle) {
    if (!handle) return 0;
    Dl_info info{};
    if (dladdr(handle, &info) && info.dli_fbase) return reinterpret_cast<std::uintptr_t>(info.dli_fbase);
    return 0;
}

bool map_system_module(const std::filesystem::path &path, PlatformModule &out,
                       const native_sdk::ContractSymbols &, std::string &error) {
    void *handle = dlopen(path.c_str(), RTLD_LAZY | RTLD_LOCAL);
    if (!handle) {
        const char *message = dlerror();
        error = message ? message : "dlopen failed";
        return false;
    }
    out.handle = handle;
    out.base = module_base_from_handle(handle);
    return true;
}
#endif

void collect_platform_exports(PlatformModule &module, const native_sdk::ModuleSymbols &symbols) {
    for (const auto &name : symbols.exports) {
#if defined(_WIN32)
        if (module.exports.contains(name)) continue;
        if (auto *proc = GetProcAddress(static_cast<HMODULE>(module.handle), name.c_str()))
            module.exports.emplace(name, reinterpret_cast<std::uintptr_t>(proc));
#else
        if (void *address = dlsym(module.handle, name.c_str()))
            module.exports.emplace(name, reinterpret_cast<std::uintptr_t>(address));
#endif
    }
#if defined(_WIN32)
    if (module.handle) {
        module_enumerate_exports(
            static_cast<HMODULE>(module.handle),
            +[](const ExportDetails *details, void *user_data) -> bool {
                auto *self = static_cast<PlatformModule *>(user_data);
                if (self && details && details->name && details->address)
                    self->exports.try_emplace(details->name,
                                              reinterpret_cast<std::uintptr_t>(details->address));
                return true;
            },
            &module);
    }
#endif
}

#if defined(__APPLE__)
std::uintptr_t macho_bind_slot(const PlatformModule &module, const GumMachoBindDetails &details,
                               std::uint64_t preferred_text) {
    const auto segment = static_cast<std::uint64_t>(details.segment ? details.segment->vm_address : 0);
    if (segment < preferred_text) return 0;
    return module.base + static_cast<std::uintptr_t>(segment - preferred_text) +
           static_cast<std::uintptr_t>(details.offset);
}

struct MachoSlotCollectContext {
    PlatformModule *module = nullptr;
    std::uint64_t preferred_text = 0;
};

bool collect_macho_slots(const std::filesystem::path &path, PlatformModule &module, std::string &error) {
    const auto file = path.c_str();
    GError *gum_error = nullptr;
    auto *macho = gum_macho_module_new_from_file(file, GUM_NATIVE_CPU, gum_query_ptrauth_support(),
                                                 GUM_MACHO_MODULE_FLAGS_NONE, &gum_error);
    if (!macho) {
        error = gum_error ? gum_error->message : "cannot inspect Mach-O imports";
        if (gum_error) g_error_free(gum_error);
        return false;
    }
    std::vector<std::pair<std::string, std::uint64_t>> segments;
    for (gsize i = 0;; ++i) {
        const auto *segment = gum_macho_module_get_nth_segment(macho, i);
        if (!segment) break;
        segments.emplace_back(segment->name, static_cast<std::uint64_t>(segment->vm_address));
        if (i >= 4096) break;
    }
    MachoSlotCollectContext context{
        &module, ds::platform::macho_preferred_text_base(
                     segments, static_cast<std::uint64_t>(macho->preferred_address))};
    auto collect = [](const GumMachoBindDetails *details, gpointer data) -> gboolean {
        auto &ctx = *static_cast<MachoSlotCollectContext *>(data);
        if (!details || !details->symbol_name) return TRUE;
        const auto address = macho_bind_slot(*ctx.module, *details, ctx.preferred_text);
        if (!address) return TRUE;
        const auto name = ds::platform::normalize_macho_symbol_name(details->symbol_name);
        if (!name.empty()) ctx.module->import_slots[name].push_back(address);
        return TRUE;
    };
    gum_macho_module_enumerate_binds(macho, collect, &context);
    gum_macho_module_enumerate_lazy_binds(macho, collect, &context);
    g_object_unref(macho);
    return true;
}
#endif

std::uintptr_t resolve_target(const native_sdk::LinkEdge &edge, const std::string &name,
                              const native_sdk::host::ContractCatalog &catalog,
                              const NativeGameImage &game,
                              const std::map<std::string, PlatformModule> &modules,
                              const std::map<std::string, std::uintptr_t> &host_exports) {
    if (const auto *native = std::get_if<native_sdk::NativeTarget>(&edge.target)) {
        if (!game.base || native->image_offset >= game.size)
            throw std::runtime_error("native SDK target outside game image: " + name);
        return reinterpret_cast<std::uintptr_t>(game.base) + native->image_offset;
    }
    if (const auto *field = std::get_if<native_sdk::FieldTarget>(&edge.target)) {
        return reinterpret_cast<std::uintptr_t>(&field->offset);
    }
    if (const auto *export_target = std::get_if<native_sdk::ExportTarget>(&edge.target)) {
        if (export_target->module_id == kInjectorHostModuleId) {
            const auto it = host_exports.find(name);
            if (it == host_exports.end())
                throw std::runtime_error("missing host SDK export: " + name);
            return it->second;
        }
        const auto provider = modules.find(export_target->module_id);
        if (provider == modules.end())
            throw std::runtime_error("missing SDK provider module: " + export_target->module_id);
        const auto export_it = provider->second.exports.find(name);
        if (export_it == provider->second.exports.end())
            throw std::runtime_error("missing SDK provider export: " + name);
        return export_it->second;
    }
    if (std::holds_alternative<native_sdk::HostTarget>(edge.target)) {
        const auto lookup_it = catalog.table.find(native_sdk::service_lookup_key);
        if (lookup_it == catalog.table.end() || lookup_it->second.link_name != name)
            throw std::runtime_error("unsupported host SDK target: " + name);
        return reinterpret_cast<std::uintptr_t>(&native_sdk::abi_v1::LookupService);
    }
    throw std::runtime_error("unsupported SDK binding target: " + name);
}

} // namespace

struct NativeModuleHost::Impl {
    native_sdk::host::ContractCatalog catalog{native_module_format(), native_module_arch()};
    std::unique_ptr<native_sdk::host::ModuleRuntime> runtime;
    NativeHostOptions options;
    NativeHostOptions default_options;
    native_sdk::host::NativeImage native_image{};
    std::map<std::filesystem::path, std::string> inspected_bytes;
    std::map<std::string, std::filesystem::path> module_paths;
    std::map<std::string, PlatformModule> modules;
    std::map<std::string, std::unique_ptr<ModuleHostService>> services;
    std::map<std::string, native_sdk::host::ModuleEntrypoints> entrypoints;
    std::map<std::string, std::uintptr_t> host_exports;
    std::vector<std::string> mapped_order;
    std::vector<std::string> loaded_order;
    std::vector<std::string> started_ids;
    std::unordered_set<std::string> linked_ids;
    std::thread::id startup_thread{};
    bool started = false;
    bool shut_down = false;

    ~Impl() {
#if defined(_WIN32)
        for (auto &[id, module] : modules) {
            (void) id;
            if (module.handle) FreeLibrary(static_cast<HMODULE>(module.handle));
        }
#endif
    }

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
        catalog.add("PhysicsJoltSdk",
                    std::string(native_sdk::generated::PhysicsJoltSdk::Contract::digest),
                    native_sdk::generated::PhysicsJoltSdk::symbols());
        const auto &table = native_sdk::generated::InjectorHost::symbols();
        const auto it = table.find(kInjectorHostAccessorKey);
        if (it == table.end())
            throw std::runtime_error("generated InjectorHost contract lacks GetInjectorHost");
        host_exports.emplace(it->second.link_name,
                             reinterpret_cast<std::uintptr_t>(&InjectorHost::GetInjectorHost));
    }

    void record_module_path(const std::string &id, const std::filesystem::path &path) {
        module_paths[id] = path;
        const auto it = services.find(id);
        if (it != services.end()) it->second->module_path = ds::util::path_to_utf8(path);
    }

    ModuleHostService *service_for(const std::string &id) {
        auto it = services.find(id);
        if (it != services.end()) {
            if (it->second->module_path.empty()) {
                const auto path_it = module_paths.find(id);
                if (path_it != module_paths.end())
                    it->second->module_path = ds::util::path_to_utf8(path_it->second);
            }
            return it->second.get();
        }
        auto service = std::make_unique<ModuleHostService>();
        service->callbacks = options.callbacks;
        service->is_client = options.is_client;
        service->module_id = id;
        const auto path_it = module_paths.find(id);
        if (path_it != module_paths.end())
            service->module_path = ds::util::path_to_utf8(path_it->second);
        const auto configured = options.module_configs.find(id);
        service->config = configured != options.module_configs.end() ? configured->second : options.config;
        auto *raw = service.get();
        services.emplace(id, std::move(service));
        return raw;
    }

    std::string synthetic_descriptor() const {
        return make_synthetic_descriptor(kInjectorHostModuleId, "1.0.0", "InjectorHost",
                                         std::string(native_sdk::generated::InjectorHost::Contract::digest));
    }
};

const char *resolve_dst_build_type_string() {
    auto *module = gum_process_get_main_module();
    auto *range = module ? gum_module_get_range(module) : nullptr;
    const char *path = module ? gum_module_get_path(module) : nullptr;
    if (!module || !range || !range->size || !path) return nullptr;
    NativeGameImage game;
    game.base = reinterpret_cast<std::uint8_t *>(range->base_address);
    game.size = static_cast<std::size_t>(range->size);
    game.path = path;
    native_sdk::host::NativeImage image;
    std::string error;
    if (!build_native_image(game, native_module_format(), image, error)) return nullptr;
    const auto &table = native_sdk::generated::symbols();
    const auto it = table.find("AppVersion::GetBranch");
    if (it == table.end()) return nullptr;
    const std::string platform = native_module_format() == native_sdk::PluginFormat::Pe
                                     ? "win"
                                     : native_module_format() == native_sdk::PluginFormat::MachO ? "imac" : "linux";
    const auto rule = it->second.rules.find(platform);
    if (rule == it->second.rules.end()) return nullptr;
    const auto result = native_sdk::resolve(rule->second, image.bytes, image.callbacks);
    const auto target = result.target();
    if (!target) return nullptr;
    const auto address = reinterpret_cast<uintptr_t>(game.base) + *target;
    using GetBuildTypeFn = const char *(*)();
    return reinterpret_cast<GetBuildTypeFn>(address)();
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
        const auto result = start(options, files, roots);
        if (!result.ok) {
            if (!result.detail.empty()) detail = result.detail;
            else if (!result.failures.empty()) detail = result.failures.begin()->first + ": " + result.failures.begin()->second;
            else if (!result.excluded.empty()) detail = result.excluded.begin()->first + ": " + result.excluded.begin()->second;
            else if (!result.rejected.empty()) detail = ds::util::path_to_utf8(result.rejected.begin()->first) + ": " + result.rejected.begin()->second;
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
    impl.startup_thread = std::this_thread::get_id();
    impl.native_image = {};
    impl.inspected_bytes.clear();
    impl.module_paths.clear();
    impl.modules.clear();
    impl.services.clear();
    impl.entrypoints.clear();
    impl.mapped_order.clear();
    impl.loaded_order.clear();
    impl.started_ids.clear();
    impl.linked_ids.clear();
    impl.started = false;
    impl.shut_down = false;
    gum_init();
    std::string image_error;
    if (!build_native_image(options.game, native_module_format(), impl.native_image, image_error)) {
        result.detail = image_error;
        return result;
    }
    const std::string platform = native_module_format() == native_sdk::PluginFormat::Pe
                                     ? "win"
                                     : native_module_format() == native_sdk::PluginFormat::MachO ? "imac" : "linux";
    native_sdk::host::LoaderConfig config{{native_module_format(), native_module_arch()}, {}, {}};
    config.options.platform = platform;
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
    auto &backend = config.backend;
    backend.native = impl.native_image;
    backend.bindings = {native_sdk::host::BindingCapability::Native,
                        native_sdk::host::BindingCapability::Provider,
                        native_sdk::host::BindingCapability::Host,
                        native_sdk::host::BindingCapability::Data,
                        native_sdk::host::BindingCapability::FieldOffset};
    backend.inspect = [this](const std::filesystem::path &path,
                             const native_sdk::ContractSymbols *symbols) -> native_sdk::ModuleInspection {
        auto &impl = *impl_;
        if (path == kInjectorHostModulePath) {
            native_sdk::ModuleInspection inspection{};
            inspection.format = native_module_format();
            inspection.architecture = native_module_arch();
            inspection.descriptor = impl.synthetic_descriptor();
            const auto &table = native_sdk::generated::InjectorHost::symbols();
            const auto it = table.find(kInjectorHostAccessorKey);
            if (it == table.end()) throw std::runtime_error("missing InjectorHost accessor");
            inspection.symbols.exports.insert(it->second.link_name);
            inspection.file_sha256 = std::string(64, '0');
            return inspection;
        }
        const std::string bytes = read_file_bytes(path);
        auto inspection = native_sdk::inspect_module(path, symbols);
        impl.inspected_bytes.insert_or_assign(path, bytes);
        return inspection;
    };
    backend.map = [this](const native_sdk::host::ApprovedModule &module) {
        auto &impl = *impl_;
        const auto &image = module.image();
        if (image.path == kInjectorHostModulePath) return;
        const auto stored = impl.inspected_bytes.find(image.path);
        if (stored == impl.inspected_bytes.end())
            throw std::runtime_error("module was not inspected: " + ds::util::path_to_utf8(image.path));
        if (read_file_bytes(image.path) != stored->second)
            throw std::runtime_error("module changed after inspection: " + ds::util::path_to_utf8(image.path));
        PlatformModule platform_module;
        std::string error;
#if defined(_WIN32)
        ds::platform::PeImageInfo pe{};
        if (!ds::platform::parse_pe64_headers(reinterpret_cast<const std::uint8_t *>(stored->second.data()),
                                              stored->second.size(), pe, error) ||
            pe.machine != 0x8664u) {
            throw std::runtime_error("invalid PE module header (" + error + "): " +
                                     ds::util::path_to_utf8(image.path));
        }
        std::error_code path_ec;
        auto absolute_path = std::filesystem::weakly_canonical(image.path, path_ec);
        if (path_ec || absolute_path.empty()) absolute_path = image.path;
        if (!ensure_sdk_stub_search_paths(absolute_path, error))
            throw std::runtime_error("SDK stub setup failed (" + error + "): " +
                                     ds::util::path_to_utf8(image.path));
        // Resolve and pre-bind contract stub slots before LoadLibraryExW runs
        // any CRT/global constructors in this consumer.
        for (const auto &[name, edge] : module.links().imports) {
            const auto owner = impl.catalog.symbols.owners.find(name);
            if (owner == impl.catalog.symbols.owners.end()) continue;
            std::uintptr_t target = 0;
            try {
                target = resolve_target(edge, name, impl.catalog, impl.options.game,
                                        impl.modules, impl.host_exports);
            } catch (const std::exception &target_error) {
                throw std::runtime_error("SDK stub prebind target failed (" +
                                         std::string(target_error.what()) + "): " + name);
            }
            std::string prebind_error;
            if (!bind_windows_stub_symbol(owner->second, name, target, prebind_error))
                throw std::runtime_error("SDK stub prebind failed (" + prebind_error + "): " + name);
        }
        if (!map_windows_module(image.path, pe.image_size, platform_module, error))
            throw std::runtime_error("native PE load failed (" + error + "): " + ds::util::path_to_utf8(image.path));
#else
        if (!map_system_module(image.path, platform_module, impl.catalog.symbols, error))
            throw std::runtime_error("native module load failed (" + error + "): " + ds::util::path_to_utf8(image.path));
#endif
        collect_platform_exports(platform_module, image.symbols);
#if defined(_WIN32)
        if (image.plugin_lifecycle && platform_module.handle) {
            // GumImports keeps only catalog-recognized names in symbols.exports;
            // lifecycle entrypoints are recorded separately as plugin_lifecycle.
            for (const char *lifecycle : {"NativeModuleInitialize", "NativeModuleShutdown"}) {
                if (auto *proc = GetProcAddress(static_cast<HMODULE>(platform_module.handle), lifecycle))
                    platform_module.exports.emplace(lifecycle,
                                                    reinterpret_cast<std::uintptr_t>(proc));
            }
        }
#endif
        impl.record_module_path(image.id, image.path);
        impl.modules.emplace(image.id, std::move(platform_module));
        impl.mapped_order.push_back(image.id);
    };
    backend.link = [this](const native_sdk::host::ApprovedModule &module)
        -> native_sdk::host::ModuleEntrypoints {
        auto &impl = *impl_;
        const auto &image = module.image();
        if (image.path == kInjectorHostModulePath) {
            if (module.links().imports.empty()) return {};
            throw std::runtime_error("synthetic host module has imports");
        }
        const auto module_it = impl.modules.find(image.id);
        if (module_it == impl.modules.end())
            throw std::runtime_error("module was not loaded: " + image.id);
        auto &platform_module = module_it->second;
#if defined(_WIN32)
        std::string link_error;
        if (!link_windows_module(platform_module, module.links(), impl.catalog, impl.options.game,
                                 impl.modules, impl.host_exports, link_error))
            throw std::runtime_error("native PE link failed (" + link_error + "): " + image.id);
#else
#if defined(__APPLE__)
        if (platform_module.base == 0 && !platform_module.exports.empty()) {
            Dl_info info{};
            if (dladdr(reinterpret_cast<void *>(platform_module.exports.begin()->second), &info) &&
                info.dli_fbase)
                platform_module.base = reinterpret_cast<std::uintptr_t>(info.dli_fbase);
        }
        std::string slot_error;
        if (!module.links().imports.empty() && !collect_macho_slots(image.path, platform_module, slot_error))
            throw std::runtime_error("native Mach-O import scan failed: " + slot_error);
#endif
        for (const auto &[name, edge] : module.links().imports) {
            const auto target = resolve_target(edge, name, impl.catalog, impl.options.game,
                                               impl.modules, impl.host_exports);
            const auto slots = platform_module.import_slots.find(name);
            if (slots == platform_module.import_slots.end() || slots->second.empty())
                throw std::runtime_error("missing native SDK relocation slot: " + name);
            for (const auto slot : slots->second) {
                void *page = reinterpret_cast<void *>(slot & ~static_cast<std::uintptr_t>(4095));
                if (mprotect(page, 4096, PROT_READ | PROT_WRITE) != 0)
                    throw std::runtime_error("mprotect failed for SDK import slot: " + name);
                std::memcpy(reinterpret_cast<void *>(slot), &target, sizeof(target));
            }
        }
#endif
        impl.linked_ids.insert(image.id);
        if (!image.plugin_lifecycle) return {};
        const auto init_it = platform_module.exports.find("NativeModuleInitialize");
        const auto shutdown_it = platform_module.exports.find("NativeModuleShutdown");
        if (init_it == platform_module.exports.end() || shutdown_it == platform_module.exports.end())
            throw std::runtime_error("missing SDK lifecycle entrypoint: " + image.id);
        auto *service = impl.service_for(image.id);
        auto initialize = reinterpret_cast<bool (*)()>(init_it->second);
        auto shutdown_fn = reinterpret_cast<void (*)()>(shutdown_it->second);
        const std::string module_id = image.id;
        auto *host_impl = impl_.get();
        native_sdk::host::ModuleEntrypoints entries{
            [initialize, service, module_id, host_impl]() -> bool {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                service->pending.clear();
                service->fatal_partial = false;
                bool ok = false;
                try {
                    ok = initialize();
                } catch (...) {
                    if (service->fatal_partial) fatal_partial_exit(service);
                    service->discard_pending();
                    g_active_host_service = previous;
                    throw;
                }
                if (service->fatal_partial) fatal_partial_exit(service);
                if (ok) ok = service->commit_pending();
                else service->discard_pending();
                g_active_host_service = previous;
                if (ok) host_impl->started_ids.push_back(module_id);
                return ok;
            },
            [shutdown_fn, service]() {
                ModuleHostService *previous = g_active_host_service;
                g_active_host_service = service;
                try {
                    shutdown_fn();
                } catch (...) {
                    service->revoke_committed();
                    g_active_host_service = previous;
                    throw;
                }
                service->discard_pending();
                service->revoke_committed();
                g_active_host_service = previous;
            }};
        impl.entrypoints[module_id] = entries;
        return entries;
    };
    backend.accessor = [this](const native_sdk::host::ApprovedModule &module,
                              const std::string &name) -> native_sdk::ServiceAccessor {
        auto &impl = *impl_;
        if (module.image().id == kInjectorHostModuleId) {
            const auto it = impl.host_exports.find(name);
            if (it == impl.host_exports.end())
                throw std::runtime_error("missing host SDK accessor: " + name);
            return reinterpret_cast<native_sdk::ServiceAccessor>(it->second);
        }
        const auto loaded = impl.modules.find(module.image().id);
        if (loaded == impl.modules.end())
            throw std::runtime_error("provider module not mapped: " + module.image().id);
        const auto export_it = loaded->second.exports.find(name);
        if (export_it == loaded->second.exports.end())
            throw std::runtime_error("missing SDK service accessor: " + name);
        return reinterpret_cast<native_sdk::ServiceAccessor>(export_it->second);
    };
    try {
        impl.runtime = std::make_unique<native_sdk::host::ModuleRuntime>(
            config.catalog, std::move(config.options), std::move(backend));
    } catch (const std::exception &error) {
        result.detail = error.what();
        return result;
    }
    impl.runtime->plan();
    for (const auto &[path, issue] : impl.runtime->rejected())
        result.rejected.emplace(ds::util::path_to_utf8(path), issue);
    for (const auto &[id, issue] : impl.runtime->excluded())
        result.excluded.emplace(id, issue.detail);
    for (const auto &[key, request] : impl.runtime->plan().requests())
        result.requested_services.push_back(key.contract + ":" + key.type);
    const bool runtime_started = impl.runtime->start();
    impl.started = runtime_started || !impl.started_ids.empty();
    if (!runtime_started) {
        if (!impl.runtime->failures().empty()) {
            const auto &[id, failure] = *impl.runtime->failures().begin();
            result.detail = id + ": " + failure.detail;
        } else if (!impl.runtime->rejected().empty()) {
            result.detail = ds::util::path_to_utf8(impl.runtime->rejected().begin()->first) + ": " +
                            impl.runtime->rejected().begin()->second;
        } else if (!impl.runtime->excluded().empty()) {
            result.detail = impl.runtime->excluded().begin()->first + ": " +
                            impl.runtime->excluded().begin()->second.detail;
        } else {
            result.detail = "native SDK startup failed";
        }
    }
    for (const auto &[id, failure] : impl.runtime->failures()) result.failures.emplace(id, failure.detail);
    result.ok = runtime_started && result.failures.empty() && result.excluded.empty() &&
                result.rejected.empty();
    if (result.excluded.empty()) {
        for (const auto &[id, issue] : impl.runtime->excluded()) result.excluded.emplace(id, issue.detail);
    }
    const std::set<std::string> started(impl.started_ids.begin(), impl.started_ids.end());
    const auto &link_only = impl.runtime->plan().link_only();
    for (const auto &id : impl.mapped_order) {
        if (started.contains(id) || (link_only.contains(id) && impl.linked_ids.contains(id)))
            result.loaded_order.push_back(id);
    }
    for (const auto &id : result.loaded_order)
        std::fprintf(stderr, "[native-sdk] loaded module: %s\n", id.c_str());
    if (!result.loaded_order.empty()) std::fflush(stderr);
    impl.loaded_order = result.loaded_order;
    return result;
}

bool NativeModuleHost::shutdown() {
    auto &impl = *impl_;
    if (!impl.runtime) return false;
    if (impl.shut_down) return true;
    if (impl.startup_thread != std::this_thread::get_id()) {
        std::fprintf(stderr,
                     "[native-sdk] error: shutdown rejected: must run on the startup thread\n");
        std::fflush(stderr);
        return false;
    }
    bool ok = false;
    try {
        ok = impl.runtime->shutdown();
    } catch (const std::exception &error) {
        std::fprintf(stderr, "[native-sdk] error: session shutdown failed: %s\n", error.what());
        std::fflush(stderr);
        ok = false;
    }
    if (ok) {
        std::fprintf(stderr, "[native-sdk] host shutdown complete: %s\n",
                     impl.shut_down ? "already stopped" : "session closed");
        std::fflush(stderr);
    }
    for (const auto &id : impl.started_ids) {
        if (auto it = impl.services.find(id); it != impl.services.end()) it->second->revoke_committed();
    }
    impl.started_ids.clear();
    impl.linked_ids.clear();
    impl.loaded_order.clear();
    impl.started = false;
    impl.shut_down = true;
    impl.services.clear();
    g_active_host_service = nullptr;
    return ok;
}

void *NativeModuleHost::module_symbol(std::string_view module_id, std::string_view export_name) const {
    const auto &impl = *impl_;
    if (module_id == kInjectorHostModuleId) {
        const auto it = impl.host_exports.find(std::string(export_name));
        return it == impl.host_exports.end() ? nullptr : reinterpret_cast<void *>(it->second);
    }
    const auto loaded = impl.modules.find(std::string(module_id));
    if (loaded == impl.modules.end()) return nullptr;
    const auto it = loaded->second.exports.find(std::string(export_name));
    return it == loaded->second.exports.end() ? nullptr : reinterpret_cast<void *>(it->second);
}

bool NativeModuleHost::running() const { return impl_->started; }
bool NativeModuleHost::module_failed(std::string_view module_id) const {
    const auto &impl = *impl_;
    if (!impl.runtime) return true;
    const std::string id(module_id);
    const auto *plan = &impl.runtime->plan();
    return plan->excluded().contains(id) || impl.runtime->failures().contains(id) ||
           impl.runtime->blocked().contains(id) || !plan->initial().contains(id);
}
const native_sdk::host::ModuleRuntime *NativeModuleHost::runtime() const { return impl_->runtime.get(); }
const native_sdk::host::ModulePlan *NativeModuleHost::plan() const {
    return impl_->runtime ? &impl_->runtime->plan() : nullptr;
}
const std::vector<std::string> &NativeModuleHost::loaded_order() const {
    return impl_->loaded_order;
}

#endif

} // namespace ds::plugin
