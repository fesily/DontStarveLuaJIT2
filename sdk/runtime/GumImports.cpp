#include "GumImports.hpp"

#include <frida-gum.h>

#include <algorithm>
#include <charconv>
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

        struct Collector {
            std::vector<std::string> names;
            std::exception_ptr failure;
            bool saw_symbol = false;
            bool strict_windows = false;
            const char *invalid_import = nullptr;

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
                    if (g_ascii_strcasecmp(d->module_name, "DstSDK.dll") == 0) {
                        if (d->type != GUM_PE_IMPORT_BY_NAME)
                            self.invalid_import = "ordinal import from DstSDK.dll";
                        else
                            return self.add(d->name);
                    } else if (d->type == GUM_PE_IMPORT_BY_NAME && sdk_import(d->name))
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
                if (!strict_windows && !sdk_import(name)) return TRUE;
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
                                            bool strict_windows = false, Collector *exports = nullptr) {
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
        switch (format) {
            case PluginFormat::MachO: {
                auto module = checked(gum_macho_module_new_from_file(file, GUM_NATIVE_CPU, gum_query_ptrauth_support(),
                                                                     GUM_MACHO_MODULE_FLAGS_NONE, &error));
                gum_macho_module_enumerate_symbols(module.get(), Collector::macho_symbol, &result);
                break;
            }
            case PluginFormat::Elf: {
                auto module = checked(gum_elf_module_new_from_file(file, &error));
                gum_elf_module_enumerate_dynamic_symbols(module.get(), Collector::elf_symbol, &result);
                break;
            }
            case PluginFormat::Pe: {
                auto module = checked(gum_pe_module_new_from_file(file, &error));
                result.strict_windows = strict_windows;
                if (strict_windows && gum_pe_module_get_machine(module.get()) != GUM_PE_MACHINE_AMD64)
                    throw std::runtime_error("expected Windows x64 plugin");
                gum_pe_module_enumerate_imports(module.get(), Collector::pe_import, &result);
                if (result.invalid_import) throw std::runtime_error(result.invalid_import);
                if (exports) {
                    gum_pe_module_enumerate_exports(module.get(), Collector::pe_export, exports);
                    if (exports->failure) std::rethrow_exception(exports->failure);
                }
                break;
            }
            default:
                throw std::invalid_argument("unsupported plugin format");
        }
        if (result.failure) std::rethrow_exception(result.failure);
        if (format != PluginFormat::Pe && !result.saw_symbol)
            throw std::runtime_error(std::string(file) + ": no readable plugin symbols");
        auto &names = result.names;
        std::sort(names.begin(), names.end());
        names.erase(std::unique(names.begin(), names.end()), names.end());
        return std::move(result.names);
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
