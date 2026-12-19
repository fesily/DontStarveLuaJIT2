#pragma once

#include "BindingRuntime.hpp"
#include "GumImports.hpp"
#include "ModuleManifest.hpp"

#include <stdexcept>

namespace ds::plugin {
    struct ModuleScan {
        std::vector<dst::sdk::DiscoveredModule> modules;
        std::map<std::filesystem::path, std::string> rejected;
    };

    // Invalid descriptors have no reliable module ID. Report these failures by file.
    inline ModuleScan discover_modules(const std::vector<std::filesystem::path> &paths,
                                       const dst::sdk::ContractSymbols *catalog = nullptr) {
        ModuleScan scan;
        for (const auto &path: paths) {
            try {
                scan.modules.push_back(dst::sdk::discover_module(path, catalog));
            } catch (const std::runtime_error &error) {
                scan.rejected.emplace(path, error.what());
            }
        }
        return scan;
    }

    struct ModuleContract {
        dst::sdk::PluginFormat format;
        dst::sdk::ModuleArch architecture;
        std::map<std::string, std::string> digests;
    };

    struct ContractCatalog {
        ModuleContract target;
        dst::sdk::ContractSymbols symbols;
        dst::sdk::BindingTable table;

        ContractCatalog(dst::sdk::PluginFormat format, dst::sdk::ModuleArch architecture)
            : target{format, architecture, {}} {}

        void add(const std::string &id, const std::string &digest, const dst::sdk::BindingTable &entries) {
            constexpr std::string_view letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            if (id.empty() || id.size() > 63 || letters.find(id.front()) == letters.npos ||
                id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != id.npos ||
                entries.empty() || digest.size() != 64 ||
                digest.find_first_not_of("0123456789abcdef") != digest.npos)
                throw std::invalid_argument("invalid SDK contract: " + id);
            auto folded = [](std::string name) {
                for (char &c: name)
                    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
                return name;
            };
            const auto logical = folded(id);
            if (logical == "dstsdk" && id != "DstSDK") throw std::invalid_argument("reserved SDK contract: " + id);
            for (const auto &known: symbols.ids)
                if (folded(known) == logical) throw std::invalid_argument("duplicate SDK contract: " + id);
            std::set<std::string> names;
            for (const auto &[key, entry]: entries) {
                if (table.contains(key)) throw std::invalid_argument("duplicate SDK key: " + key);
                if (entry.signature.kind != dst::sdk::Kind::Function) continue;
                if (entry.link_name.empty() || symbols.owners.contains(entry.link_name) ||
                    !names.insert(entry.link_name).second)
                    throw std::invalid_argument("ambiguous SDK symbol: " + key);
            }
            target.digests.emplace(id, digest);
            symbols.ids.insert(id);
            for (const auto &name: names) symbols.owners.emplace(name, id);
            table.insert(entries.begin(), entries.end());
        }
    };

    enum class AdmissionFailure { Incompatible,
                                  Rejected,
                                  Unsatisfied };

    struct ModuleIssue {
        AdmissionFailure reason;
        std::string detail;
    };

    struct ModulePolicy {
        bool enabled = true;
        std::optional<dst::sdk::StartupPolicy> startup_override;
        bool sdk_exports_require_start = true;
    };

    struct ModuleInputs {
        dst::sdk::ModuleSet roots;
        dst::sdk::Providers providers;
        std::set<std::string> link_only;
        std::map<std::string, ModuleIssue> excluded;
        std::map<std::string, ModuleManifest> manifests;
        std::set<std::string> available_services;
    };

    struct ModuleAdmission {
        std::optional<dst::sdk::BindingPlan> bindings;
        std::set<std::string> link_only;
        std::map<std::string, ModuleIssue> excluded;
        std::vector<std::string> startup_order;
        // Includes activation-only edges which are absent from the linker table.
        std::map<std::string, std::set<std::string>> dependencies{};
        std::map<std::string, std::set<std::string>> startup_dependencies{};
    };

    ModuleAdmission plan_available_modules(const dst::sdk::BindingTable &table, const ModuleInputs &inputs,
                                           const std::string &platform, dst::sdk::Image image,
                                           const dst::sdk::Callbacks &callbacks = {},
                                           const std::optional<dst::sdk::DatabaseInput> &database = std::nullopt);

    // Only pass host-approved files. An enabled root need not be authorized to supply symbols.
    template<class Authorize>
    ModuleInputs prepare_modules(const std::vector<dst::sdk::DiscoveredModule> &modules, const ModuleContract &contract,
                                 std::set<std::string> roots, Authorize authorize,
                                 const std::map<std::string, ModulePolicy> &policies = {}) {
        ModuleInputs inputs;
        std::set<std::string> ids;
        for (const auto &module: modules) {
            if (module.id.empty() || module.id == "native" || !ids.insert(module.id).second)
                inputs.excluded[module.id] = {AdmissionFailure::Rejected, "invalid or duplicate SDK module ID"};
        }
        for (const auto &module: modules) {
            const auto &id = module.id;
            const bool requested = roots.erase(id) != 0;
            if (inputs.excluded.contains(id)) continue;
            const auto policy = policies.contains(id) ? policies.at(id) : ModulePolicy{};
            if (!policy.enabled) {
                inputs.excluded[id] = {AdmissionFailure::Rejected, "disabled by host"};
                continue;
            }
            const bool root = requested || policy.startup_override.value_or(module.startup) == dst::sdk::StartupPolicy::Automatic;
            if (module.format != contract.format || module.architecture != contract.architecture ||
                module.contracts.empty()) {
                inputs.excluded[id] = {AdmissionFailure::Incompatible, "SDK target or contract mismatch"};
                continue;
            }
            for (const auto &[name, hash]: module.contracts) {
                auto expected = contract.digests.find(name);
                if (expected == contract.digests.end() || expected->second != hash) {
                    inputs.excluded[id] = {AdmissionFailure::Incompatible, "unknown or incompatible SDK: " + name};
                    break;
                }
            }
            if (inputs.excluded.contains(id)) continue;
            const auto &symbols = module.symbols;
            if (!module.plugin_lifecycle) inputs.link_only.insert(id);
            else inputs.manifests[id].sdk_exports_require_start = policy.sdk_exports_require_start;
            if (!symbols.exports.empty()) {
                if (auto check = authorize(module)) {
                    inputs.providers.compiled.emplace(id, dst::sdk::CompiledProvider{symbols.exports, std::move(check), symbols.imports});
                    if (root) inputs.roots.active_providers.insert(id);
                    continue;
                }
            }
            if (root) inputs.roots.plugins.emplace(id, symbols.imports);
            else if (module.plugin_lifecycle)
                inputs.roots.on_demand_plugins.emplace(id, symbols.imports);
        }
        for (const auto &id: roots) inputs.excluded[id] = {AdmissionFailure::Rejected, "unknown SDK root"};
        return inputs;
    }
}// namespace ds::plugin
