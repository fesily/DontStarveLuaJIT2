#pragma once

#include <filesystem>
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
