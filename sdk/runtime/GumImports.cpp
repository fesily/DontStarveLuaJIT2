#include "GumImports.hpp"

#include <frida-gum.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace dst::sdk {
    namespace {
        bool sdk_import(std::string_view name) {
            if (name.starts_with("dst_sdk_v")) return true;
            auto versioned = [](std::string_view part) {
                return part.starts_with("sdk_v") && part.size() > 5 && part.find_first_not_of("0123456789", 5) == part.npos;
            };
            if (name.starts_with('?')) {
                const auto end = name.find("@dst@@");
                if (end == name.npos) return false;
                const auto start = name.rfind('@', end - 1);
                return start != name.npos && versioned(name.substr(start + 1, end - start - 1));
            }
            // Only the two namespace components matter. Keep unknown ABI versions.
            if (!name.starts_with("_ZN")) return false;
            name.remove_prefix(3);
            if (name.starts_with('K')) name.remove_prefix(1);
            if (!name.starts_with("3dst")) return false;
            name.remove_prefix(4);
            std::size_t length{};
            auto [p, ec] = std::from_chars(name.data(), name.data() + name.size(), length);
            if (ec != std::errc{}) return false;
            name.remove_prefix(p - name.data());
            return length < name.size() && versioned(name.substr(0, length));
        }

        struct DescriptorSection {
            unsigned count = 0;
            guint64 offset = 0, size = 0;

            void record(guint64 start, guint64 length) {
                ++count;
                offset = start;
                size = length;
            }
            static gboolean pe(const GumPeSectionDetails *d, gpointer data) {
                if (g_strcmp0(d->name, ".dstsdk") == 0)
                    static_cast<DescriptorSection *>(data)->record(d->raw_data_offset,
                                                                   d->raw_data_size >= d->virtual_size ? d->virtual_size : 0);
                return TRUE;
            }
            static gboolean elf(const GumElfSectionDetails *d, gpointer data) {
                if (g_strcmp0(d->name, ".dstsdk") == 0)
                    static_cast<DescriptorSection *>(data)->record(d->offset,
                                                                   d->type == GUM_ELF_SECTION_PROGBITS ? d->size : 0);
                return TRUE;
            }
            static gboolean macho(const GumMachoSectionDetails *d, gpointer data) {
                if (g_strcmp0(d->section_name, "__dstsdk") == 0)
                    static_cast<DescriptorSection *>(data)->record(d->file_offset,
                                                                   g_strcmp0(d->segment_name, "__DATA_CONST") == 0 ? d->size : 0);
                return TRUE;
            }
        };

        struct Collector {
            std::vector<std::string> names;
            std::exception_ptr failure;
            bool saw_symbol = false;
            bool strict_windows = false;
            const ContractSymbols *catalog = nullptr;
            std::map<std::string, std::string> dlls;
            std::string_view owner(std::string_view name) const {
                if (catalog) {
                    auto it = catalog->owners.find(name);
                    if (it != catalog->owners.end()) return it->second;
                }
                return sdk_import(name) ? "DstSDK" : "";
            }
            bool matches(std::string_view name) const {
                return !owner(name).empty();
            }
            const char *invalid_import = nullptr;
            bool initialize = false, shutdown = false, legacy = false;

            static gboolean macho_export(const GumMachoExportDetails *d, gpointer data) {
                if (d->flags & (GUM_MACHO_EXPORT_KIND_MASK | GUM_MACHO_EXPORT_REEXPORT |
                                GUM_MACHO_EXPORT_STUB_AND_RESOLVER)) return TRUE;
                return static_cast<Collector *>(data)->add(d->name, true);
            }

            static gboolean elf_export(const GumExportDetails *d, gpointer data) {
                if (d->type != GUM_EXPORT_FUNCTION) return TRUE;
                return static_cast<Collector *>(data)->add(d->name);
            }

            static gboolean macho_symbol(const GumMachoSymbolDetails *d, gpointer data) {
                auto &self = *static_cast<Collector *>(data);
                self.saw_symbol = true;
                // nlist N_UNDF | N_EXT. Offline chained binds have no resolved addresses.
                if (d->type != 0x01) return TRUE;
                return self.add(d->name, true);
            }

            static gboolean elf_symbol(const GumElfSymbolDetails *d, gpointer data) {
                auto &self = *static_cast<Collector *>(data);
                self.saw_symbol = true;
                // Undefined imports may have STT_NOTYPE rather than STT_FUNC.
                if (d->shdr_index != GUM_ELF_SHDR_INDEX_UNDEF || d->bind == GUM_ELF_BIND_LOCAL) return TRUE;
                return self.add(d->name);
            }

            static gboolean pe_import(const GumPeImportDetails *d, gpointer data) {
                auto &self = *static_cast<Collector *>(data);
                if (self.strict_windows) {
                    for (const auto &[dll, id]: self.dlls) {
                        if (g_ascii_strcasecmp(d->module_name, dll.c_str()) != 0) continue;
                        if (d->type != GUM_PE_IMPORT_BY_NAME)
                            self.invalid_import = "ordinal SDK import";
                        else if (self.catalog && self.owner(d->name) != id)
                            self.invalid_import = "unknown or misplaced SDK import";
                        else
                            return self.add(d->name);
                        return FALSE;
                    }
                    if (d->type == GUM_PE_IMPORT_BY_NAME && self.matches(d->name))
                        self.invalid_import = "SDK import from unexpected DLL";
                    return self.invalid_import == nullptr;
                }
                if (d->type != GUM_PE_IMPORT_BY_NAME) return TRUE;
                return self.add(d->name);
            }

            static gboolean pe_export(const GumPeExportDetails *d, gpointer data) {
                if (d->type != GUM_PE_EXPORT_REGULAR || !d->rva) return TRUE;
                return static_cast<Collector *>(data)->add(d->name);
            }

            gboolean add(const char *raw, bool macho = false) noexcept {
                if (!raw) return TRUE;
                std::string_view name(raw);
                if (macho && name.starts_with('_')) name.remove_prefix(1);
                if (name == "DstModuleInitialize") initialize = true;
                if (name == "DstModuleShutdown") shutdown = true;
                if (name == "ds_plugin_register_v1" || name == "ds_plugin_sdk_version") legacy = true;
                if (!strict_windows && !matches(name)) return TRUE;
                try {
                    names.emplace_back(name);
                    return TRUE;
                } catch (...) {
                    failure = std::current_exception();
                    return FALSE;
                }
            }
        };
    }// namespace

    static std::vector<std::string> collect(const std::filesystem::path &path, PluginFormat format,
                                            bool strict_windows = false, Collector *exports = nullptr,
                                            GBytes *blob = nullptr, DescriptorSection *section = nullptr,
                                            ModuleArch arch = ModuleArch::X64) {
        const auto utf8 = path.u8string();
        const auto *file = reinterpret_cast<const char *>(utf8.c_str());
        if (utf8.find(u8'\0') != std::u8string::npos) throw std::invalid_argument("invalid plugin path");
        GError *error = nullptr;
        auto checked = [&]<typename T>(T *module) {
            if (!module) {
                std::unique_ptr<GError, decltype(&g_error_free)> reason(error, g_error_free);
                throw std::runtime_error(std::string(file) + ": " + (reason ? reason->message : "cannot inspect plugin"));
            }
            return std::unique_ptr<T, decltype(&g_object_unref)>(module, g_object_unref);
        };
        Collector result;
        if (exports) result.catalog = exports->catalog;
        switch (format) {
            case PluginFormat::MachO: {
                auto module = checked(blob ? gum_macho_module_new_from_blob(blob,
                                                                            arch == ModuleArch::Arm64 ? GUM_CPU_ARM64 : GUM_CPU_AMD64,
                                                                            GUM_PTRAUTH_UNSUPPORTED, GUM_MACHO_MODULE_FLAGS_NONE, &error)
                                           : gum_macho_module_new_from_file(file, GUM_NATIVE_CPU, gum_query_ptrauth_support(),
                                                                            GUM_MACHO_MODULE_FLAGS_NONE, &error));
                if (section) gum_macho_module_enumerate_sections(module.get(), DescriptorSection::macho, section);
                if (exports) gum_macho_module_enumerate_exports(module.get(), Collector::macho_export, exports);
                gum_macho_module_enumerate_symbols(module.get(), Collector::macho_symbol, &result);
                break;
            }
            case PluginFormat::Elf: {
                auto module = checked(blob ? gum_elf_module_new_from_blob(blob, &error) : gum_elf_module_new_from_file(file, &error));
                if (section) {
                    if (gum_elf_module_get_etype(module.get()) != GUM_ELF_DYN ||
                        gum_elf_module_get_interpreter(module.get()) != nullptr ||
                        gum_elf_module_get_pointer_size(module.get()) != 8 ||
                        gum_elf_module_get_byte_order(module.get()) != G_LITTLE_ENDIAN ||
                        gum_elf_module_get_machine(module.get()) !=
                                (arch == ModuleArch::Arm64 ? GUM_ELF_MACHINE_AARCH64 : GUM_ELF_MACHINE_X86_64))
                        throw std::runtime_error("unsupported ELF module");
                    gum_elf_module_enumerate_sections(module.get(), DescriptorSection::elf, section);
                }
                if (exports) gum_elf_module_enumerate_exports(module.get(), Collector::elf_export, exports);
                gum_elf_module_enumerate_dynamic_symbols(module.get(), Collector::elf_symbol, &result);
                break;
            }
            case PluginFormat::Pe: {
                auto module = checked(blob ? gum_pe_module_new_from_blob(blob, &error) : gum_pe_module_new_from_file(file, &error));
                if (section) gum_pe_module_enumerate_sections(module.get(), DescriptorSection::pe, section);
                result.strict_windows = strict_windows;
                result.dlls.emplace("DstSDK.dll", "DstSDK");
                if (result.catalog)
                    for (const auto &id: result.catalog->ids) result.dlls.emplace(id + ".dll", id);
                if (strict_windows && gum_pe_module_get_machine(module.get()) != GUM_PE_MACHINE_AMD64)
                    throw std::runtime_error("expected Windows x64 plugin");
                gum_pe_module_enumerate_imports(module.get(), Collector::pe_import, &result);
                if (result.invalid_import) throw std::runtime_error(result.invalid_import);
                if (exports) gum_pe_module_enumerate_exports(module.get(), Collector::pe_export, exports);
                break;
            }
            default:
                throw std::invalid_argument("unsupported plugin format");
        }
        if (result.failure) std::rethrow_exception(result.failure);
        if (exports && exports->failure) std::rethrow_exception(exports->failure);
        if (format != PluginFormat::Pe && !result.saw_symbol)
            throw std::runtime_error(std::string(file) + ": no readable plugin symbols");
        auto &names = result.names;
        std::sort(names.begin(), names.end());
        names.erase(std::unique(names.begin(), names.end()), names.end());
        return std::move(result.names);
    }

    DiscoveredModule discover_module(const std::filesystem::path &path, const ContractSymbols *catalog) {
        const auto utf8 = path.u8string();
        gchar *data = nullptr;
        gsize length = 0;
        if (utf8.find(u8'\0') != utf8.npos ||
            !g_file_get_contents(reinterpret_cast<const char *>(utf8.c_str()), &data, &length, nullptr))
            throw std::runtime_error("cannot read SDK module");
        std::unique_ptr<GBytes, decltype(&g_bytes_unref)> blob(g_bytes_new_take(data, length), g_bytes_unref);
        if (length < 64) throw std::runtime_error("truncated SDK module");
        const std::string_view bytes(data, length);
        // Read the container identity before choosing the Gum parser (thin little-endian images only).
        auto word = [&](std::size_t offset) {
            if (offset > length - 4) throw std::runtime_error("truncated module header");
            guint32 value;
            std::memcpy(&value, data + offset, sizeof(value));
            return GUINT32_FROM_LE(value);
        };
        DiscoveredModule result{};
        result.path = path;
        result.architecture = ModuleArch::X64;
        char os;
        if (bytes.starts_with("MZ")) {
            const std::size_t pe = word(0x3c);
            if (pe > length - 24 || word(pe) != 0x4550 || !(word(pe + 20) & 0x20000000u))
                throw std::runtime_error("expected PE DLL");
            os = 1;
            result.format = PluginFormat::Pe;
        } else if (bytes.starts_with("\x7f"
                                     "ELF")) {
            os = 2;
            result.format = PluginFormat::Elf;
            if ((word(16) >> 16) == GUM_ELF_MACHINE_AARCH64) result.architecture = ModuleArch::Arm64;
        } else if (bytes.starts_with("\xcf\xfa\xed\xfe")) {
            os = 3;
            result.format = PluginFormat::MachO;
            if (word(4) == 0x0100000c) result.architecture = ModuleArch::Arm64;
            else if (word(4) != 0x01000007)
                throw std::runtime_error("unsupported Mach-O CPU");
            if (word(12) != 6 && word(12) != 8) throw std::runtime_error("expected Mach-O dylib or bundle");
        } else {
            throw std::runtime_error("unsupported SDK module format");
        }
        Collector exports;
        exports.catalog = catalog;
        DescriptorSection section;
        const auto imports = collect(path, result.format, true, &exports, blob.get(), &section, result.architecture);
        constexpr std::size_t header = 112, record = 128;
        if (section.count != 1 || section.size < header + record || (section.size - header) % record ||
            length < section.size || section.offset > length - section.size)
            throw std::runtime_error("expected one SDK descriptor v5 section");
        const auto d = bytes.substr(section.offset, section.size);
        if (d.substr(0, 11) != std::string_view("DSTSDK\x05\x70\x80\x01\x00", 11) ||
            d[11] != os || d[12] != static_cast<char>(result.architecture) || d[13] != (os == 1 ? 1 : 2) ||
            d[14] != 0 || static_cast<unsigned char>(d[15]) > 2)
            throw std::runtime_error("incompatible SDK descriptor");
        if (exports.legacy) throw std::runtime_error("legacy plugin entrypoint in SDK module");
        if (exports.initialize != exports.shutdown)
            throw std::runtime_error("SDK lifecycle entrypoint mismatch");
        result.plugin_lifecycle = exports.initialize;
        const bool automatic = d[15] == 1 || (d[15] == 2 && result.plugin_lifecycle);
        result.startup = automatic ? StartupPolicy::Automatic : StartupPolicy::OnDemand;
        auto field = [](std::string_view value) {
            const auto end = value.find('\0');
            constexpr std::string_view allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-";
            if (!end || end == value.npos || value.find_first_not_of('\0', end) != value.npos ||
                value.substr(0, end).find_first_not_of(allowed) != value.npos)
                throw std::runtime_error("invalid SDK descriptor field");
            return value.substr(0, end);
        };
        result.id = field(d.substr(16, 64));
        result.version = field(d.substr(80, 32));
        for (auto pos = header; pos < d.size(); pos += record) {
            const std::string id(field(d.substr(pos, 64)));
            const auto digest = d.substr(pos + 64, 64);
            if (digest.find_first_not_of("0123456789abcdef") != digest.npos)
                throw std::runtime_error("invalid SDK contract digest");
            if (!result.contracts.emplace(id, digest).second)
                throw std::runtime_error("duplicate SDK contract");
            if (id != "DstSDK" && (!catalog || !catalog->ids.contains(id)))
                throw std::runtime_error("unknown SDK contract: " + id);
        }
        auto validate = [&](const auto &names) {
            for (const auto &name: names) {
                if (catalog && !catalog->owners.contains(name))
                    throw std::runtime_error("unknown SDK symbol: " + name);
                if (!result.contracts.contains(std::string(exports.owner(name))))
                    throw std::runtime_error("undeclared SDK symbol: " + name);
            }
        };
        validate(imports);
        validate(exports.names);
        result.symbols = {{imports.begin(), imports.end()}, {exports.names.begin(), exports.names.end()}};
        std::unique_ptr<gchar, decltype(&g_free)> hash(g_compute_checksum_for_bytes(G_CHECKSUM_SHA256, blob.get()), g_free);
        result.file_sha256 = hash.get();
        return result;
    }

    std::vector<std::string> read_sdk_imports(const std::filesystem::path &path, PluginFormat format) {
        return collect(path, format);
    }

    ModuleSymbols inspect_windows_module(const std::filesystem::path &path) {
        Collector exports;
        const auto imports = collect(path, PluginFormat::Pe, true, &exports);
        return {{imports.begin(), imports.end()}, {exports.names.begin(), exports.names.end()}};
    }

    WindowsContract inspect_windows_contract(const std::filesystem::path &plugin, const std::filesystem::path &provider) {
        const auto path = provider.u8string();
        const auto filename = provider.filename().u8string();
        if (path.find(u8'\0') != path.npos ||
            g_ascii_strcasecmp(reinterpret_cast<const char *>(filename.c_str()), "DstSDK.dll") != 0)
            throw std::invalid_argument("expected DstSDK.dll");
        GError *error = nullptr;
        std::unique_ptr<GumPeModule, decltype(&g_object_unref)> module(
                gum_pe_module_new_from_file(reinterpret_cast<const char *>(path.c_str()), &error), g_object_unref);
        if (!module) {
            std::unique_ptr<GError, decltype(&g_error_free)> reason(error, g_error_free);
            throw std::runtime_error(reason ? reason->message : "cannot inspect DstSDK.dll");
        }
        if (gum_pe_module_get_machine(module.get()) != GUM_PE_MACHINE_AMD64)
            throw std::runtime_error("expected Windows x64 provider");
        WindowsContract result{collect(plugin, PluginFormat::Pe, true), {}};
        Collector exports;
        exports.strict_windows = true;
        gum_pe_module_enumerate_exports(module.get(), Collector::pe_export, &exports);
        if (exports.failure) std::rethrow_exception(exports.failure);
        for (auto &name: exports.names) result.exports.emplace(std::move(name));
        for (const auto &name: result.imports)
            if (!result.exports.contains(name)) result.missing_exports.push_back(name);
        return result;
    }
}// namespace dst::sdk
