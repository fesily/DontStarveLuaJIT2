#include "BindingRuntime.hpp"
#include "SymbolDatabase.hpp"

#include <algorithm>

namespace native_sdk {
    namespace {
        BindingState initialize(const std::string &key, const BindingEntry &entry, const std::string &platform,
                                Image image, const Callbacks &callbacks) {
            if (entry.host_only || !entry.signature.importable()) return {BindingStatus::Unsupported, {}};
            const auto rule = entry.rules.find(platform);
            const auto fixed = entry.bindings.find(platform);
            if (rule != entry.rules.end()) {
                if (fixed != entry.bindings.end() || rule->second.target != key || rule->second.platform != platform)
                    throw std::invalid_argument("inconsistent binding metadata: " + key);
                if (std::holds_alternative<CustomImplementation>(rule->second.implementation))
                    return {entry.signature.supports_adapter() ? BindingStatus::AwaitingCustom : BindingStatus::Unsupported, {}};
                auto result = entry.signature.dynamic_field ? resolve_field(rule->second, image, callbacks)
                                                            : resolve(rule->second, image, callbacks);
                const auto status = result.target() ? BindingStatus::Located : BindingStatus::Failed;
                return {status, std::move(result)};
            }
            if (fixed == entry.bindings.end()) {
                if (entry.bindings.empty() && entry.rules.empty()) return {BindingStatus::Unbound, {}};
                return {BindingStatus::NotApplicable, {}};
            }
            if (fixed->second == -2) return {BindingStatus::Unsupported, {}};
            if (fixed->second < 0 || static_cast<Position>(fixed->second) >= image.size())
                return {BindingStatus::Failed, Resolution{ResolutionStatus::OutOfRange, 0, {}, key + ": fixed offset outside image"}};
            return {BindingStatus::Located, Resolution{ResolutionStatus::Resolved, 0, {static_cast<Position>(fixed->second)}, {}}};
        }
    }// namespace

    bool BindingPlan::ready() const {
        return unknown_imports.empty() && unknown_dependencies.empty() && cycle.empty() &&
               std::all_of(required.begin(), required.end(), [](const auto &row) {
                   return row.second.provider == ProviderCheck::Verified;
               });
    }

    // An already planned symbol can still close a cycle between modules.
    static void order_providers(BindingPlan &plan) {
        std::set<std::string> finished;
        std::map<std::string, std::size_t> active;
        std::vector<std::string> path;
        std::vector<std::set<std::string>::const_iterator> cursors;
        auto enter = [&](const std::string &id) {
            active.emplace(id, path.size());
            path.push_back(id);
            cursors.push_back(plan.module_imports.at(id).begin());
        };
        for (const auto &[root, imports]: plan.module_imports) {
            if (finished.contains(root)) continue;
            enter(root);
            while (!path.empty()) {
                auto &next = cursors.back();
                if (next == plan.module_imports.at(path.back()).end()) {
                    plan.provider_order.push_back(path.back());
                    finished.insert(path.back());
                    active.erase(path.back());
                    path.pop_back();
                    cursors.pop_back();
                    continue;
                }
                const auto &target = plan.required.at(*next++).selected;
                if (!target || target->kind != ProviderKind::Compiled || finished.contains(target->provider_id)) continue;
                const auto &id = target->provider_id;
                if (auto it = active.find(id); it != active.end()) {
                    plan.provider_order.clear();
                    plan.cycle.assign(path.begin() + it->second, path.end());
                    plan.cycle.push_back(id);
                    return;
                }
                enter(id);
            }
        }
    }

    static void select_provider(PlannedBinding &row, const std::string &key, const BindingEntry &entry,
                                const Providers &providers, BindingPolicy policy) {
        const auto &state = row.state;
        if (entry.host_only) {
            if (!providers.host_exports.contains(key)) {
                row.provider = ProviderCheck::Missing;
                return;
            }
            for (const auto &[id, source]: providers.compiled) {
                if (source.exports.contains(entry.link_name)) {
                    row.provider = ProviderCheck::Ambiguous;
                    return;
                }
            }
            row.provider = ProviderCheck::Verified;
            row.candidates.push_back({ProviderKind::Host, "host", row.provider});
            row.selected = row.candidates.front();
            return;
        }
        if (state.status == BindingStatus::Failed) {
            const auto status = state.resolution->status;
            if (status != ResolutionStatus::Missing) {
                row.provider = status == ResolutionStatus::Ambiguous ? ProviderCheck::Ambiguous : ProviderCheck::Failed;
                return;
            }
        }
        if (state.status == BindingStatus::Located) {
            const auto verdict = providers.native ? providers.native(key, entry, state) : ProviderCheck::Unverified;
            row.candidates.push_back({ProviderKind::Native, "native", verdict});
        }
        if (!entry.signature.address_only && policy != BindingPolicy::NativeOnly) {
            for (const auto &[id, source]: providers.compiled) {
                if (!source.exports.contains(entry.link_name)) continue;
                const auto verdict = source.check ? source.check(key, entry) : ProviderCheck::Unverified;
                row.candidates.push_back({ProviderKind::Compiled, id, verdict});
            }
        }

        // A preference breaks ties between kinds, never between providers of the same kind.
        const Implementation *best = nullptr;
        bool tied = false;
        auto preferred = [policy](ProviderKind kind) {
            return (policy == BindingPolicy::PreferNative && kind == ProviderKind::Native) ||
                   (policy == BindingPolicy::PreferCompiled && kind == ProviderKind::Compiled);
        };
        for (const auto &candidate: row.candidates) {
            if (candidate.verdict == ProviderCheck::Missing) continue;
            if (candidate.verdict != ProviderCheck::Verified) {
                row.provider = candidate.verdict;
                return;
            }
            if (!best || preferred(candidate.kind) > preferred(best->kind)) {
                best = &candidate;
                tied = false;
            } else if (preferred(candidate.kind) == preferred(best->kind))
                tied = true;
        }
        if (!best) row.provider = ProviderCheck::Missing;
        else if (tied)
            row.provider = ProviderCheck::Ambiguous;
        else {
            row.selected = *best;
            row.provider = ProviderCheck::Verified;
        }
    }

    static BindingPlan plan(const BindingTable &table, std::span<const std::string_view> sdk_imports,
                            const std::string &platform, Image image, const Callbacks &callbacks,
                            const std::optional<DatabaseInput> &database, const CheckProvider &check, const Providers *providers,
                            const ModuleSet *modules = nullptr) {
        if (platform.empty()) throw std::invalid_argument("missing binding platform");
        BindingPlan plan;
        if (!modules && sdk_imports.empty()) return plan;
        std::map<std::string_view, const std::string *> index;
        for (const auto &[key, entry]: table) {
            if (entry.link_name.empty()) continue;
            if (!entry.signature.importable() || !index.emplace(entry.link_name, &key).second)
                throw std::invalid_argument("invalid or duplicate SDK link name: " + entry.link_name);
        }
        std::set<std::string> unknown;
        auto add_root = [&](const std::string &id, const auto &names) {
            auto &keys = id.empty() ? plan.direct : plan.module_imports[id];
            if (!id.empty()) plan.roots.insert(id);
            for (std::string_view name: names) {
                const auto it = index.find(name);
                if (it == index.end()) {
                    unknown.emplace(name);
                    if (!id.empty()) plan.unknown_dependencies[id].emplace(name);
                } else {
                    keys.insert(*it->second);
                }
            }
            if (!id.empty()) plan.direct.insert(keys.begin(), keys.end());
        };
        if (modules) {
            for (const auto &[id, names]: modules->plugins) {
                if (id.empty() || id == "native" || providers->compiled.contains(id))
                    throw std::invalid_argument("invalid or conflicting plugin id: " + id);
                add_root(id, names);
            }
            for (const auto &id: modules->active_providers) {
                if (id.empty() || id == "native" || !providers->compiled.contains(id))
                    throw std::invalid_argument("invalid active provider: " + id);
                add_root(id, providers->compiled.at(id).imports);
            }
            if (plan.roots.empty()) throw std::invalid_argument("missing root module");
        } else {
            add_root({}, sdk_imports);
        }
        plan.unknown_imports.assign(unknown.begin(), unknown.end());
        // Reject stale contracts before any resolver or provider side effects.
        if (!plan.unknown_imports.empty()) return plan;
        if (providers) {
            for (const auto &[id, source]: providers->compiled)
                if (id.empty() || id == "native") throw std::invalid_argument("invalid compiled provider id: " + id);
            for (const auto &[key, policy]: providers->policies) {
                if (!table.contains(key) || table.at(key).link_name.empty())
                    throw std::invalid_argument("unknown provider policy key: " + key);
                const auto &rules = table.at(key).rules;
                auto rule = rules.find(platform);
                if (policy == BindingPolicy::NativeOnly && rule != rules.end() &&
                    std::holds_alternative<CustomImplementation>(rule->second.implementation))
                    throw std::invalid_argument("native-only policy conflicts with custom(): " + key);
            }
        }
        auto policy_for = [&](const std::string &key) {
            return providers && providers->policies.contains(key) ? providers->policies.at(key) : BindingPolicy::Unique;
        };
        auto pending = plan.direct;
        std::vector<std::string> activated(plan.roots.begin(), plan.roots.end());
        auto include_module = [&](const std::string &id, const auto &names) {
            auto [module, first] = plan.module_imports.try_emplace(id);
            if (!first) return;
            if (modules) activated.push_back(id);
            for (const auto &name: names) {
                const auto it = index.find(name);
                if (it == index.end()) {
                    plan.unknown_dependencies[id].insert(name);
                    continue;
                }
                const auto &dependency = *it->second;
                module->second.insert(dependency);
                if (!plan.required.contains(dependency)) pending.insert(dependency);
            }
        };
        while (!pending.empty() || !activated.empty()) {
            while (!activated.empty()) {
                auto id = std::move(activated.back());
                activated.pop_back();
                auto dependencies = modules->activates.find(id);
                if (dependencies == modules->activates.end()) continue;
                for (const auto &extra: dependencies->second) {
                    if (!plan.roots.insert(extra).second) continue;
                    if (extra.empty() || extra == "native") throw std::invalid_argument("invalid activated module ID");
                    if (providers->compiled.contains(extra)) include_module(extra, providers->compiled.at(extra).imports);
                    else if (modules->on_demand_plugins.contains(extra)) include_module(extra, modules->on_demand_plugins.at(extra));
                    else throw std::invalid_argument("unknown activated module: " + extra);
                    const auto &keys = plan.module_imports.at(extra);
                    plan.direct.insert(keys.begin(), keys.end());
                }
            }
            if (pending.empty()) break;
            std::set<std::string> batch;
            batch.swap(pending);
            std::map<std::string, BindingState> supplements;
            if (database) {
                std::set<std::string> fallback;
                for (const auto &key: batch) {
                    const auto &entry = table.at(key);
                    if (!entry.host_only && policy_for(key) != BindingPolicy::CompiledOnly && !entry.bindings.contains(platform) &&
                        !entry.rules.contains(platform))
                        fallback.insert(key);
                }
                if (!fallback.empty()) supplements = load_symbols(*database, platform, image.size(), table, &fallback);
            }
            for (const auto &key: batch) {
                const auto policy = policy_for(key);
                const auto &entry = table.at(key);
                const auto rule = entry.rules.find(platform);
                const bool custom = rule != entry.rules.end() && std::holds_alternative<CustomImplementation>(rule->second.implementation);
                auto supplement = supplements.find(key);
                BindingState state{BindingStatus::Unbound, {}};
                if (supplement != supplements.end()) state = std::move(supplement->second);
                else if (!entry.host_only && (custom || policy != BindingPolicy::CompiledOnly))
                    state = initialize(key, entry, platform, image, callbacks);
                PlannedBinding row{entry.link_name, std::move(state)};
                row.kind = entry.signature.kind;
                if (providers) select_provider(row, key, entry, *providers, policy);
                else if (check && (row.state.status == BindingStatus::Located || row.state.status == BindingStatus::AwaitingCustom))
                    row.provider = check(key, entry, row.state);
                const auto &selected = plan.required.emplace(key, std::move(row)).first->second.selected;
                if (!selected || selected->kind != ProviderKind::Compiled) continue;
                include_module(selected->provider_id, providers->compiled.at(selected->provider_id).imports);
            }
            for (const auto &key: batch) pending.erase(key);
        }
        order_providers(plan);
        return plan;
    }

    BindingPlan plan_modules(const BindingTable &table, const ModuleSet &modules, const std::string &platform,
                             Image image, const Providers &providers, const Callbacks &callbacks,
                             const std::optional<DatabaseInput> &database) {
        return plan(table, {}, platform, image, callbacks, database, {}, &providers, &modules);
    }

    BindingPlan plan_imports(const BindingTable &table, std::span<const std::string_view> sdk_imports,
                             const std::string &platform, Image image, const Callbacks &callbacks,
                             const std::optional<DatabaseInput> &database, const CheckProvider &check) {
        return plan(table, sdk_imports, platform, image, callbacks, database, check, nullptr);
    }

    BindingPlan plan_providers(const BindingTable &table, std::span<const std::string_view> sdk_imports,
                               const std::string &platform, Image image, const Providers &providers,
                               const Callbacks &callbacks, const std::optional<DatabaseInput> &database) {
        return plan(table, sdk_imports, platform, image, callbacks, database, {}, &providers);
    }

    BindingRuntime::BindingRuntime(const BindingTable &table, const std::string &platform, Image image, const Callbacks &callbacks,
                                   const std::optional<DatabaseInput> &database) {
        if (platform.empty()) throw std::invalid_argument("missing binding platform");
        std::map<std::string, BindingState> supplements;
        if (database) supplements = load_symbols(*database, platform, image.size(), table);
        for (const auto &[key, entry]: table) {
            auto state = initialize(key, entry, platform, image, callbacks);
            if (state.status == BindingStatus::Unbound || state.status == BindingStatus::NotApplicable) {
                if (auto it = supplements.find(key); it != supplements.end()) state = std::move(it->second);
            }
            entries_.emplace(key, Entry{std::move(state), {}});
        }
    }

    const BindingState *BindingRuntime::find(std::string_view key) const {
        const auto it = entries_.find(key);
        return it == entries_.end() ? nullptr : &it->second.state;
    }

    bool BindingRuntime::callable(std::string_view key) const {
        const auto *state = find(key);
        return state && state->status == BindingStatus::Callable;
    }
}// namespace native_sdk
