#pragma once

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace dst::sdk {
    enum class PluginFormat { MachO,
                              Elf,
                              Pe };

    // The host owns Gum initialization. Inspection does not load the plugin.
    std::vector<std::string> read_sdk_imports(const std::filesystem::path &path, PluginFormat format);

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
        std::set<std::string> ids;
        std::map<std::string, std::string, std::less<>> owners;
    };

    // Descriptor v5, SDK 1.0. No code execution, trust or ABI approval.
    DiscoveredModule discover_module(const std::filesystem::path &path, const ContractSymbols *catalog = nullptr);

    // Physical filename is independent of the logical DstSDK.dll contract.
    // Discovery alone never authorizes a module to provide implementations.
    ModuleSymbols inspect_windows_module(const std::filesystem::path &path);

    struct WindowsContract {
        std::vector<std::string> imports;
        std::vector<std::string> missing_exports;
        std::set<std::string> exports{};
    };

    // Name coverage only. Neither a trust decision nor an ABI verification.
    WindowsContract inspect_windows_contract(const std::filesystem::path &plugin, const std::filesystem::path &provider);
}// namespace dst::sdk
