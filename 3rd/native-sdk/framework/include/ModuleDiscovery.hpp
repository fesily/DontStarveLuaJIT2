#pragma once

#include "BindingRuntime.hpp"
#include "ModuleManifest.hpp"
#include "ModuleTypes.hpp"

#include <functional>
#include <stdexcept>

namespace native_sdk::host {
    struct ModuleScan {
        std::vector<native_sdk::DiscoveredModule> modules;
        std::map<std::filesystem::path, std::string> rejected;
    };

    using ModuleInspector = std::function<native_sdk::ModuleInspection(const std::filesystem::path &,
                                                                    const native_sdk::ContractSymbols *)>;

    // Invalid descriptors have no reliable module ID. Report these failures by file.
    ModuleScan discover_modules(const std::vector<std::filesystem::path> &paths, const ModuleInspector &inspect,
                                const native_sdk::ContractSymbols *catalog);

    struct ModuleContract {
        native_sdk::PluginFormat format;
        native_sdk::ModuleArch architecture;
        std::map<std::string, std::string> digests;
    };

    struct ContractCatalog {
        ModuleContract target;
        native_sdk::ContractSymbols symbols;
        native_sdk::BindingTable table;

        ContractCatalog(native_sdk::PluginFormat format, native_sdk::ModuleArch architecture)
            : target{format, architecture, {}} {}

        void add(const std::string &id, const std::string &digest, const native_sdk::BindingTable &entries,
                 native_sdk::ContractSymbols::Recognizer reserved = nullptr) {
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
            for (const auto &known: symbols.ids)
                if (folded(known) == logical) throw std::invalid_argument("duplicate SDK contract: " + id);
            std::set<std::string> names;
            for (const auto &[key, entry]: entries) {
                if (table.contains(key)) throw std::invalid_argument("duplicate SDK key: " + key);
                if (!entry.signature.importable()) continue;
                if (entry.link_name.empty() || symbols.owners.contains(entry.link_name) ||
                    !names.insert(entry.link_name).second)
                    throw std::invalid_argument("ambiguous SDK symbol: " + key);
            }
            target.digests.emplace(id, digest);
            symbols.ids.insert(id);
            if (reserved) symbols.reserved.push_back(reserved);
            for (const auto &name: names) symbols.owners.emplace(name, id);
            for (const auto &[key, entry]: entries)
                if (entry.signature.kind == Kind::Global || entry.signature.dynamic_field) symbols.globals.insert(entry.link_name);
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
        std::optional<native_sdk::StartupPolicy> startup_override;
        bool sdk_exports_require_start = true;
        std::vector<std::string> requires_services{};
        std::vector<std::string> provides_services{};
    };

    struct ModuleInputs {
        native_sdk::ModuleSet roots;
        native_sdk::Providers providers;
        std::set<std::string> link_only;
        std::map<std::string, ModuleIssue> excluded;
        std::map<std::string, ModuleManifest> manifests;
        std::set<std::string> available_services;
    };

    struct ModuleAdmission {
        std::optional<native_sdk::BindingPlan> bindings;
        std::set<std::string> link_only;
        std::map<std::string, ModuleIssue> excluded;
        std::vector<std::string> startup_order;
        // Includes activation-only edges which are absent from the linker table.
        std::map<std::string, std::set<std::string>> dependencies{};
        std::map<std::string, std::set<std::string>> startup_dependencies{};
    };

    ModuleAdmission plan_available_modules(const native_sdk::BindingTable &table, const ModuleInputs &inputs,
                                           const std::string &platform, native_sdk::Image image,
                                           const native_sdk::Callbacks &callbacks = {},
                                           const std::optional<native_sdk::DatabaseInput> &database = std::nullopt);

    // Only pass host-approved files. An enabled root need not be authorized to supply symbols.
    template<class Authorize>
    ModuleInputs prepare_modules(const std::vector<native_sdk::DiscoveredModule> &modules, const ModuleContract &contract,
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
            const bool root = requested || policy.startup_override.value_or(module.startup) == native_sdk::StartupPolicy::Automatic;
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
            else inputs.manifests[id] = {policy.requires_services, policy.provides_services, policy.sdk_exports_require_start};
            if (!symbols.exports.empty()) {
                if (auto check = authorize(module)) {
                    inputs.providers.compiled.emplace(id, native_sdk::CompiledProvider{symbols.exports, std::move(check), symbols.imports});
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
}// namespace native_sdk::host
