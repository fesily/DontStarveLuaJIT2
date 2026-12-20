#pragma once

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace native_sdk {
    inline bool legacy_entrypoint(std::string_view name) noexcept {
        return name == "DstModuleInitialize" || name == "DstModuleShutdown" ||
               name == "ds_plugin_register_v1" || name == "ds_plugin_sdk_version";
    }

    // Preserve unknown protocol versions for exact catalog validation.
    inline bool framework_import(std::string_view name) noexcept {
        if (name.starts_with("?LookupService@abi_v"))
            return name.find("@native_sdk@@") != name.npos;
        if (!name.starts_with("_ZN10native_sdk")) return false;
        name.remove_prefix(sizeof("_ZN10native_sdk") - 1);
        const auto length = name.find_first_not_of("0123456789");
        return length && length != name.npos && name.substr(length).starts_with("abi_v") &&
               name.find("13LookupServiceE") != name.npos;
    }

    enum class PluginFormat { MachO,
                              Elf,
                              Pe };

    struct ModuleSymbols {
        std::set<std::string> imports;
        std::set<std::string> exports;
    };

    enum class ModuleArch { X64 = 1,
                            Arm64 = 2 };

    enum class StartupPolicy { OnDemand,
                               Automatic };

    struct DiscoveredModule {
        std::filesystem::path path;
        std::string file_sha256;
        PluginFormat format;
        ModuleArch architecture;
        std::string id, version;
        std::map<std::string, std::string> contracts;
        bool plugin_lifecycle;
        ModuleSymbols symbols;
        StartupPolicy startup = StartupPolicy::OnDemand;
    };

    // Host-supplied contract, never inferred from untrusted module names.
    struct ContractSymbols {
        using Recognizer = bool (*)(std::string_view) noexcept;
        std::set<std::string> ids;
        std::map<std::string, std::string, std::less<>> owners;
        std::vector<Recognizer> reserved;
        std::set<std::string, std::less<>> globals;

        // Keep unknown versions for rejection. Only exact entries establish ownership.
        bool recognizes(std::string_view name) const {
            if (owners.contains(name) || framework_import(name)) return true;
            for (auto matches: reserved)
                if (matches(name)) return true;
            return false;
        }
    };

    // Container facts only. The framework decodes the descriptor before admission.
    struct ModuleInspection {
        PluginFormat format;
        ModuleArch architecture;
        std::string descriptor;
        ModuleSymbols symbols;
        bool initialize = false, shutdown = false, legacy = false;
        std::string file_sha256;
    };

}// namespace native_sdk
