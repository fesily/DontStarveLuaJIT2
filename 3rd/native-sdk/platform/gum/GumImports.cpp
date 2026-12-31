#include "GumImports.hpp"
#include "GumImage.hpp"
#include "ModuleDescriptor.hpp"
#include "DstSymbolNames.hpp"

#include <algorithm>
#include <cstring>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace native_sdk {
    namespace {
        struct DescriptorSection {
            unsigned count = 0;
            guint64 offset = 0, size = 0;

            void record(guint64 start, guint64 length) {
                ++count;
                offset = start;
                size = length;
            }
            static gboolean pe(const GumPeSectionDetails *d, gpointer data) {
                if (g_strcmp0(d->name, ".natsdk") == 0)
                    static_cast<DescriptorSection *>(data)->record(d->raw_data_offset,
                                                                   d->raw_data_size >= d->virtual_size ? d->virtual_size : 0);
                return TRUE;
            }
            static gboolean macho(const GumMachoSectionDetails *d, gpointer data) {
                if (g_strcmp0(d->section_name, "__natsdk") == 0)
                    static_cast<DescriptorSection *>(data)->record(d->file_offset,
                                                                   g_strcmp0(d->segment_name, "__DATA_CONST") == 0 ? d->size : 0);
                return TRUE;
            }
        };

        struct Inspection {
            const gum::Image &image;
            ModuleInspection &facts;
            DescriptorSection section{};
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
                return {};
            }
            bool matches(std::string_view name) const {
                return catalog ? catalog->recognizes(name) : dst_sdk_import(name) || framework_import(name);
            }
            const char *invalid_import = nullptr;
            bool initialize = false, shutdown = false, legacy = false;

            static gboolean macho_export(const GumMachoExportDetails *d, gpointer data) {
                if (d->flags & (GUM_MACHO_EXPORT_KIND_MASK | GUM_MACHO_EXPORT_REEXPORT |
                                GUM_MACHO_EXPORT_STUB_AND_RESOLVER)) return TRUE;
                return static_cast<Collector *>(data)->add(d->name, true);
            }

            static gboolean macho_symbol(const GumMachoSymbolDetails *d, gpointer data) {
                auto &self = *static_cast<Collector *>(data);
                self.saw_symbol = true;
                // nlist N_UNDF | N_EXT. Offline chained binds have no resolved addresses.
                if (d->type != 0x01) return TRUE;
                return self.add(d->name, true);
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
                if (name == "NativeModuleInitialize") initialize = true;
                if (name == "NativeModuleShutdown") shutdown = true;
                if (legacy_entrypoint(name)) legacy = true;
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
                                            Inspection *inspection = nullptr) {
        const auto utf8 = path.u8string();
        const auto *file = reinterpret_cast<const char *>(utf8.c_str());
        if (utf8.find(u8'\0') != std::u8string::npos) throw std::invalid_argument("invalid plugin path");
        Collector result;
        if (exports) result.catalog = exports->catalog;
        switch (format) {
            case PluginFormat::MachO: {
                auto module = inspection ? inspection->image.macho(inspection->facts.architecture) : gum::open_module([&](GError **error) {
                    return gum_macho_module_new_from_file(file, GUM_NATIVE_CPU, gum_query_ptrauth_support(),
                                                          GUM_MACHO_MODULE_FLAGS_NONE, error);
                });
                if (inspection) gum_macho_module_enumerate_sections(module.get(), DescriptorSection::macho, &inspection->section);
                if (exports) gum_macho_module_enumerate_exports(module.get(), Collector::macho_export, exports);
                gum_macho_module_enumerate_symbols(module.get(), Collector::macho_symbol, &result);
                break;
            }
            case PluginFormat::Elf: {
                auto module = inspection ? inspection->image.elf() : gum::open_module([&](GError **error) {
                    return gum_elf_module_new_from_file(file, error);
                });
                if (inspection) {
                    inspection->facts.architecture = gum::elf_architecture(module.get());
                    gum::enumerate(module.get(), gum_elf_module_enumerate_sections, [&](const GumElfSectionDetails &s) {
                        if (g_strcmp0(s.name, ".natsdk") == 0)
                            inspection->section.record(s.offset, s.type == GUM_ELF_SECTION_PROGBITS ? s.size : 0);
                    });
                }
                if (exports) {
                    gum::enumerate(module.get(), gum_elf_module_enumerate_exports, [&](const GumExportDetails &s) {
                        if (s.type == GUM_EXPORT_FUNCTION) exports->add(s.name);
                    });
                }
                gum::enumerate(module.get(), gum_elf_module_enumerate_dynamic_symbols, [&](const GumElfSymbolDetails &s) {
                    result.saw_symbol = true;
                    // Undefined imports may have STT_NOTYPE rather than STT_FUNC.
                    if (s.shdr_index == GUM_ELF_SHDR_INDEX_UNDEF && s.bind != GUM_ELF_BIND_LOCAL) result.add(s.name);
                });
                break;
            }
            case PluginFormat::Pe: {
                auto module = inspection ? inspection->image.pe() : gum::open_module([&](GError **error) {
                    return gum_pe_module_new_from_file(file, error);
                });
                if (inspection) gum_pe_module_enumerate_sections(module.get(), DescriptorSection::pe, &inspection->section);
                result.strict_windows = strict_windows;
                if (result.catalog)
                    for (const auto &id: result.catalog->ids) result.dlls.emplace(id + ".dll", id);
                else
                    result.dlls.emplace("DstSDK.dll", "DstSDK");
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
        auto image = inspect_module(path, catalog);
        if (catalog) return decode_module(path, std::move(image), *catalog);

        // Offline DST diagnostics only: report observed names without authorizing them.
        ContractSymbols observed;
        observed.ids.insert("DstSDK");
        for (const auto &name: image.symbols.imports) observed.owners.emplace(name, "DstSDK");
        for (const auto &name: image.symbols.exports) observed.owners.emplace(name, "DstSDK");
        return decode_module(path, std::move(image), observed);
    }

    ModuleInspection inspect_module(const std::filesystem::path &path, const ContractSymbols *catalog) {
        const auto storage = gum::read_file(path);
        const std::string_view bytes(storage);
        const auto length = bytes.size();
        if (length < 64) throw std::runtime_error("truncated SDK module");
        const gum::Image image(bytes);
        // Read the container identity before choosing the Gum parser (thin little-endian images only).
        auto word = [&](std::size_t offset) {
            if (offset > length - 4) throw std::runtime_error("truncated module header");
            guint32 value;
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            return GUINT32_FROM_LE(value);
        };
        ModuleInspection result{};
        result.architecture = ModuleArch::X64;
        if (bytes.starts_with("MZ")) {
            const std::size_t pe = word(0x3c);
            if (pe > length - 24 || word(pe) != 0x4550 || !(word(pe + 20) & 0x20000000u))
                throw std::runtime_error("expected PE DLL");
            result.format = PluginFormat::Pe;
        } else if (bytes.starts_with("\x7f"
                                     "ELF")) {
            result.format = PluginFormat::Elf;
        } else if (bytes.starts_with("\xcf\xfa\xed\xfe")) {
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
        Inspection inspection{image, result};
        const auto imports = collect(path, result.format, true, &exports, &inspection);
        const auto &section = inspection.section;
        if (section.count != 1 || length < section.size || section.offset > length - section.size)
            throw std::runtime_error("expected one SDK descriptor v6 section");
        result.descriptor = bytes.substr(section.offset, section.size);
        result.initialize = exports.initialize;
        result.shutdown = exports.shutdown;
        result.legacy = exports.legacy;
        result.symbols = {{imports.begin(), imports.end()}, {exports.names.begin(), exports.names.end()}};
        result.file_sha256 = image.sha256();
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
        auto module = gum::open_module([&](GError **error) {
            return gum_pe_module_new_from_file(reinterpret_cast<const char *>(path.c_str()), error);
        });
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
}// namespace native_sdk
