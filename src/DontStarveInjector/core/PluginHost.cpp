#include "PluginHost.hpp"
#include "PluginOptionRules.hpp"
#include "PluginServices.hpp"
#include "GameInjectorLuaRegistry.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <functional>
#include <queue>
#include <stdexcept>
#include <string_view>
#include <unordered_set>

namespace ds::plugin {
namespace {

std::string join_cycle(const std::vector<std::string> &nodes) {
    std::string out;
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (i) {
            out += " -> ";
        }
        out += nodes[i];
    }
    if (!nodes.empty()) {
        out += " -> ";
        out += nodes.front();
    }
    return out;
}

struct PhaseList {
    PluginPhase phases[4] = {PluginPhase::EarlyNative, PluginPhase::AfterLuaBridge,
                             PluginPhase::AfterModMain, PluginPhase::OnDemand};
};

const PhaseList kPhaseList{};

// Structure-only validation: PluginHost must stay linkable without the
// Injector's SignatureManager (the standalone host tests compile this TU), so it
// never calls into ds::sig beyond the POD table. The Manager re-validates and is
// the only place that publishes a provider to consumers.
bool provider_well_formed(const ds::sig::ProviderV1 *provider) {
    if (!provider || provider->struct_size != sizeof(ds::sig::ProviderV1) ||
        provider->interface_version != ds::sig::kProviderInterfaceVersion) {
        return false;
    }
    if (!provider->entry_count || !provider->entry_at || !provider->get_cached ||
        !provider->extract_from_file || !provider->resolve) {
        return false;
    }
    return provider->entry_count(provider->self) != 0;
}

bool name_exists(const std::vector<::ds::sig::ProviderV1> &providers, const char *name, uint32_t mask) {
    for (const auto &provider : providers) {
        const uint32_t count = provider.entry_count(provider.self);
        for (uint32_t i = 0; i < count; ++i) {
            ds::sig::EntryView view{};
            if (!provider.entry_at(provider.self, i, &view)) {
                continue;
            }
            if (std::strcmp(view.name, name) == 0 && ds::sig::masks_overlap(view.platform_mask, mask)) {
                return true;
            }
        }
    }
    return false;
}

// The top-level dependency list of a package is the package id space; the native
// face's lists are the native id space. Both are merged into one edge set, and each
// edge keeps the scope that has to hold for it.
struct Edge {
    std::string target;
    bool native_scope = false; // target must be natively active, not merely successful
    bool soft = false;
};

std::vector<Edge> hard_edges(const PluginPackageSpec &spec) {
    std::vector<Edge> edges;
    for (const auto &id : spec.info.depends) {
        edges.push_back(Edge{id, false, false});
    }
    if (spec.info.native.has_value()) {
        for (const auto &id : spec.info.native->depends) {
            edges.push_back(Edge{id, true, false});
        }
    }
    return edges;
}

std::vector<Edge> soft_edges(const PluginPackageSpec &spec) {
    std::vector<Edge> edges;
    for (const auto &id : spec.info.soft_depends) {
        edges.push_back(Edge{id, false, true});
    }
    if (spec.info.native.has_value()) {
        for (const auto &id : spec.info.native->soft_depends) {
            edges.push_back(Edge{id, true, true});
        }
    }
    return edges;
}

} // namespace

// ---------------------------------------------------------------------------
// candidate registration
// ---------------------------------------------------------------------------

bool PluginHost::register_package(PluginPackageSpec spec) {
    if (planned_) {
        return false; // the plan is process-fixed: a restart is the only way in/out
    }
    if (!spec.info.ok || spec.info.plugin_id.empty() || index_.count(spec.info.plugin_id) != 0) {
        return false;
    }
    Entry e;
    e.spec = std::move(spec);
    const auto &plan = e.spec.info.phase_plan;
    for (const auto &row : plan) {
        if (row.native) {
            e.has_native = true;
            e.native_phases = e.native_phases | row.phase;
        }
        if (row.lua) {
            e.has_lua = true;
            e.lua_phases = e.lua_phases | row.phase;
        }
        if (row.phase != PluginPhase::EarlyNative && row.native) {
            e.missing_callbacks = e.missing_callbacks | row.phase;
        }
    }
    if (!e.has_native && !e.has_lua) {
        return false;
    }
    // Native projection: the manifest's native face when the package ships a module,
    // otherwise the shared projection (identity, order, gate) with no module data.
    if (e.spec.info.native.has_value()) {
        e.manifest = *e.spec.info.native;
    } else {
        e.manifest.id = e.spec.info.plugin_id;
        e.manifest.version = e.spec.info.version;
        e.manifest.phases = declared_phase_mask(e.spec.info);
        e.manifest.priority = static_cast<int>(e.spec.info.priority);
        e.manifest.support_reload = e.spec.info.support_reload;
        e.manifest.options = e.spec.info.options;
        e.manifest.role = e.spec.info.role;
    }
    index_[e.manifest.id] = entries_.size();
    entries_.push_back(std::move(e));
    return true;
}

size_t PluginHost::package_count() const {
    return entries_.size();
}

#if defined(DS_PLUGIN_HOST_STATIC)
bool PluginHost::register_test_plugin(IPlugin *plugin, PluginManifest manifest) {
    if (plugin == nullptr || !register_test_package(std::move(manifest))) {
        return false;
    }
    Entry &e = entries_[index_[entries_.back().manifest.id]];
    e.plugin = plugin;
    return true;
}

bool PluginHost::register_test_package(PluginManifest manifest) {
    if (manifest.id.empty() || index_.count(manifest.id) != 0) {
        return false;
    }
    PluginPackageSpec spec;
    spec.info.ok = true;
    spec.info.plugin_id = manifest.id;
    spec.info.version = manifest.version.empty() ? "test" : manifest.version;
    spec.info.priority = static_cast<double>(manifest.priority);
    spec.info.support_reload = manifest.support_reload;
    spec.info.role = manifest.role;
    spec.info.options = manifest.options;
    spec.info.native = manifest;
    // An in-process object has no module to map: every declared phase it can run is a
    // native face (its `load()` is the native body).
    for (const auto phase : kPhaseList.phases) {
        if (!has_phase(manifest.phases, phase)) {
            continue;
        }
        spec.info.phase_decls.push_back(PluginPhaseDecl{phase, PluginFace::Native});
        spec.info.phase_plan.push_back(PluginPhasePlan{phase, true, false});
    }
    const std::string id = spec.info.plugin_id;
    if (!register_package(std::move(spec))) {
        return false;
    }
    entries_[index_[id]].test_package = true;
    return true;
}

void PluginHost::set_startup_config_for_test(const ConfigView &config) {
    test_config_ = config;
}

bool PluginHost::is_test_package(std::string_view id) const {
    const Entry *e = find(id);
    return e != nullptr && e->test_package;
}
#endif

std::uint64_t PluginHost::allocate_registry_token() {
    static std::atomic<std::uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}

std::optional<PluginPackageSpec>
PluginHost::package_for_owner(std::string_view owner_modname) const {
    if (owner_modname.empty()) {
        return std::nullopt;
    }
    for (const auto &e : entries_) {
        if (e.spec.external && e.spec.owner_modname == owner_modname) {
            return e.spec;
        }
    }
    return std::nullopt;
}

std::optional<PluginPackageSpec> PluginHost::package(std::string_view id) const {
    const Entry *e = find(id);
    if (e == nullptr) {
        return std::nullopt;
    }
    return e->spec;
}

// ---------------------------------------------------------------------------
// module registration window
// ---------------------------------------------------------------------------

void PluginHost::register_plugin(IPlugin *plugin) {
    if (!registration_open_ || !staged_) {
        return;
    }
    // Exactly one plugin object per module; a second commit or a null commit is a
    // conflict that rejects the whole window at publish.
    if (plugin == nullptr || staged_->plugin != nullptr) {
        ++staged_->conflicts;
        return;
    }
    staged_->plugin = plugin;
}

bool PluginHost::register_service(const char *name, const GiType *types, size_t ntypes, void *fn) {
    if (!registration_open_) {
        return false;
    }
    if (staged_ && staged_->external) {
        if (name == nullptr || name[0] == '\0' || types == nullptr || ntypes < 1 ||
            ntypes > kGiMaxTypes || fn == nullptr ||
            ds::plugin::lookup_service(name) != nullptr) {
            ++staged_->conflicts;
            return false;
        }
        for (const auto &staged : staged_->services) {
            if (staged.name == name) {
                ++staged_->conflicts;
                return false;
            }
        }
        StagedService service;
        service.name = name;
        service.types.assign(types, types + ntypes);
        service.fn = fn;
        staged_->services.push_back(std::move(service));
        return true;
    }
    const bool ok = ds::plugin::register_service(name, types, ntypes, fn);
    if (staged_ && ok) {
        staged_->service_keys.emplace_back(name);
    }
    return ok;
}

bool PluginHost::register_game_injector_export(const char *name, const GiType *types, size_t ntypes, void *fn) {
    if (!registration_open_) {
        return false;
    }
    if (staged_ && staged_->external) {
        if (name == nullptr || name[0] == '\0' || types == nullptr || ntypes < 1 ||
            ntypes > kGiMaxTypes || fn == nullptr ||
            ds::plugin::game_injector_export_exists(name)) {
            ++staged_->conflicts;
            return false;
        }
        for (const auto &staged : staged_->exports) {
            if (staged.name == name) {
                ++staged_->conflicts;
                return false;
            }
        }
        StagedExport export_entry;
        export_entry.name = name;
        export_entry.types.assign(types, types + ntypes);
        export_entry.fn = fn;
        staged_->exports.push_back(std::move(export_entry));
        return true;
    }
    const bool ok = ds::plugin::register_game_injector_export(name, types, ntypes, fn);
    if (staged_ && ok) {
        staged_->export_keys.emplace_back(name);
    }
    return ok;
}

bool PluginHost::register_signature_provider(const ds::sig::ProviderV1 *provider) {
    if (!registration_open_ || !provider_well_formed(provider)) {
        if (staged_ && staged_->external) {
            ++staged_->conflicts;
        }
        return false;
    }
    // One all-or-nothing check: an empty/duplicate name rejects the whole
    // provider instead of publishing half of it.
    const uint32_t count = provider->entry_count(provider->self);
    for (uint32_t i = 0; i < count; ++i) {
        ds::sig::EntryView view{};
        if (!provider->entry_at(provider->self, i, &view)) {
            if (staged_ && staged_->external) {
                ++staged_->conflicts;
            }
            return false;
        }
        if (view.name[0] == '\0' || view.owner[0] == '\0') {
            if (staged_ && staged_->external) {
                ++staged_->conflicts;
            }
            return false;
        }
        if (name_exists(providers_, view.name, view.platform_mask) ||
            name_exists(pending_providers_, view.name, view.platform_mask)) {
            if (staged_ && staged_->external) {
                ++staged_->conflicts;
            }
            return false;
        }
    }
    pending_providers_.push_back(*provider);
    return true;
}

bool PluginHost::register_lua_phase_callback(PluginPhase phase, PluginLuaPhaseCallback cb) {
    if (!registration_open_ || !staged_ || cb == nullptr) {
        return false;
    }
    if (phase == PluginPhase::None || phase == PluginPhase::EarlyNative) {
        return false; // EarlyNative is a process phase with no lua_State
    }
    const auto it = index_.find(staged_->manifest.id);
    if (it == index_.end()) {
        ++staged_->conflicts;
        return false;
    }
    const Entry &entry = entries_[it->second];
    if ((entry.native_phases & phase) == PluginPhase::None) {
        // A phase the package did not declare with a native face has no native hook.
        return false;
    }
    const auto key = static_cast<std::uint32_t>(phase);
    if (staged_->lua_phase_callbacks.count(key) != 0) {
        ++staged_->conflicts;
        return false;
    }
    staged_->lua_phase_callbacks.emplace(key, cb);
    return true;
}

void PluginHost::rollback_staged(StagedModule &staged) {
    for (const auto &service : staged.services) {
        (void)ds::plugin::unregister_service(service.name);
    }
    for (const auto &name : staged.service_keys) {
        (void)ds::plugin::unregister_service(name);
    }
    for (const auto &export_entry : staged.exports) {
        (void)ds::plugin::unregister_game_injector_export(export_entry.name.c_str());
    }
    for (const auto &name : staged.export_keys) {
        (void)ds::plugin::unregister_game_injector_export(name.c_str());
    }
    staged.plugin = nullptr;
    staged.services.clear();
    staged.exports.clear();
    staged.service_keys.clear();
    staged.export_keys.clear();
    staged.lua_phase_callbacks.clear();
}

bool PluginHost::publish_module_registration() {
    bool ok = true;
    Entry *target = nullptr;
    if (staged_) {
        StagedModule &staged = *staged_;
        const auto it = index_.find(staged.manifest.id);
        if (it != index_.end()) {
            target = &entries_[it->second];
        }
        // The projection is the only identity: exactly one plugin object, no
        // conflicts, a registered package and no object committed yet.
        ok = staged.conflicts == 0 && staged.plugin != nullptr && target != nullptr &&
             target->plugin == nullptr;
        // Every declared native state phase must have its hook, and nothing may
        // register a hook the package did not declare.
        if (ok) {
            PluginPhase missing = PluginPhase::None;
            for (const auto phase : kPhaseList.phases) {
                if (phase == PluginPhase::EarlyNative || (target->native_phases & phase) == PluginPhase::None) {
                    continue;
                }
                if (staged.lua_phase_callbacks.count(static_cast<std::uint32_t>(phase)) == 0) {
                    missing = missing | phase;
                }
            }
            if (missing != PluginPhase::None) {
                ok = false;
                push_event(staged.manifest.id, PluginPhase::None, PluginStatus::Failed,
                           PluginFailReason::LoadThrew, "missing_lua_phase_callback");
            }
        }

        size_t services_done = 0;
        size_t exports_done = 0;
        if (ok && staged.external) {
            // Publish the staged registries as one unit. Everything was checked for
            // duplicates at registration time; a failure here still reverts the
            // entries already written in this loop.
            for (const auto &service : staged.services) {
                if (!ds::plugin::register_service(service.name, service.types.data(),
                                                  service.types.size(), service.fn)) {
                    ok = false;
                    break;
                }
                ++services_done;
            }
            if (ok) {
                for (const auto &export_entry : staged.exports) {
                    if (!ds::plugin::register_game_injector_export(
                            export_entry.name.c_str(), export_entry.types.data(),
                            export_entry.types.size(), export_entry.fn)) {
                        ok = false;
                        break;
                    }
                    ++exports_done;
                }
            }
        }
        if (ok) {
            target->plugin = staged.plugin;
            for (const auto &[phase, cb] : staged.lua_phase_callbacks) {
                target->lua_phase_callbacks[phase] = cb;
                target->missing_callbacks = static_cast<PluginPhase>(
                    static_cast<std::uint32_t>(target->missing_callbacks) &
                    ~static_cast<std::uint32_t>(phase));
            }
        } else {
            for (size_t i = 0; i < services_done; ++i) {
                (void)ds::plugin::unregister_service(staged.services[i].name);
            }
            for (size_t i = 0; i < exports_done; ++i) {
                (void)ds::plugin::unregister_game_injector_export(
                    staged.exports[i].name.c_str());
            }
            rollback_staged(staged);
        }
    }
    if (ok) {
        for (const auto &provider : pending_providers_) {
            providers_.push_back(provider);
            if (provider_sink_) {
                provider_sink_(&providers_.back());
            }
        }
    }
    pending_providers_.clear();
    staged_.reset();
    return ok;
}

void PluginHost::discard_module_registration() {
    if (staged_) {
        rollback_staged(*staged_);
    }
    pending_providers_.clear();
    staged_.reset();
}

size_t PluginHost::signature_provider_count() const {
    return providers_.size();
}

const ds::sig::ProviderV1 *PluginHost::signature_provider(size_t index) const {
    return index < providers_.size() ? &providers_[index] : nullptr;
}

void PluginHost::set_provider_sink(std::function<void(const ds::sig::ProviderV1 *)> sink) {
    provider_sink_ = std::move(sink);
}

bool PluginHost::begin_module_registration(PluginManifest manifest, bool external) {
    pending_providers_.clear();
    staged_.reset();
    registration_open_ = false;
    if (manifest.id.empty() || index_.count(manifest.id) == 0) {
        // A module whose package is not in the plan never gets a window: the plan is
        // the only way in.
        return false;
    }
    if (entries_[index_[manifest.id]].plugin != nullptr) {
        return false;
    }
    registration_open_ = true;
    staged_ = StagedModule{};
    staged_->external = external;
    staged_->manifest = std::move(manifest);
    return true;
}

void PluginHost::end_module_registration() {
    registration_open_ = false;
}

void PluginHost::set_native_module_loader(NativeModuleLoader loader) {
    native_loader_ = loader;
}

void PluginHost::set_lua_entry_runner(PluginLuaEntryRunner runner) {
    lua_runner_ = runner;
}

// ---------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------

PluginHost::Entry *PluginHost::find(std::string_view id) {
    auto it = index_.find(std::string(id));
    if (it == index_.end()) {
        return nullptr;
    }
    return &entries_[it->second];
}

const PluginHost::Entry *PluginHost::find(std::string_view id) const {
    auto it = index_.find(std::string(id));
    if (it == index_.end()) {
        return nullptr;
    }
    return &entries_[it->second];
}

void PluginHost::push_event(std::string_view id, PluginPhase phase, PluginStatus st, PluginFailReason reason,
                            std::string_view detail) {
    PluginEvent ev;
    ev.plugin_id = std::string(id);
    ev.phase = phase;
    ev.status = st;
    ev.reason = reason;
    ev.detail = std::string(detail);
    events_.push_back(std::move(ev));
}

PluginStatus PluginHost::status(std::string_view id) const {
    const Entry *e = find(id);
    return e ? e->status : PluginStatus::Registered;
}

PluginFailReason PluginHost::fail_reason(std::string_view id) const {
    const Entry *e = find(id);
    return e ? e->reason : PluginFailReason::None;
}

PluginStatus PluginHost::registry_status(std::uint64_t registry_token, std::string_view id,
                                        PluginPhase phase) const {
    const auto it = registries_.find(registry_token);
    if (it == registries_.end()) {
        return PluginStatus::Registered;
    }
    const auto entry = it->second.outcomes.find(std::string(id));
    if (entry == it->second.outcomes.end()) {
        return PluginStatus::Registered;
    }
    const auto outcome = entry->second.find(static_cast<std::uint32_t>(phase));
    return outcome == entry->second.end() ? PluginStatus::Registered : outcome->second.status;
}

std::vector<std::string> PluginHost::loaded_order(PluginPhase phase) const {
    std::vector<std::string> out;
    // Preserve load-event order among loaded entries of this phase.
    for (const auto &ev : events_) {
        if (ev.phase == phase && ev.status == PluginStatus::Loaded) {
            out.push_back(ev.plugin_id);
        }
    }
    return out;
}

void PluginHost::mark_failed(Entry &e, PluginFailReason reason, std::string_view detail) {
    if (e.status == PluginStatus::Failed) {
        return;
    }
    e.status = PluginStatus::Failed;
    e.reason = reason;
    e.fail_detail = std::string(detail);
    push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed, reason, detail);
}

PluginContext PluginHost::context_for(const Entry &e) const {
    PluginContext ctx;
    ctx.is_client = planned_is_client_;
    ctx.is_windows = planned_is_windows_;
    ctx.has_luajit = planned_has_luajit_;
    ctx.config = &e.spec.config;
    return ctx;
}

bool PluginHost::entry_gate_ok(const Entry &e, const PluginContext &ctx) const {
    if (!e.enabled) {
        return false;
    }
    // `requires` re-evaluated against the gate facts of this phase/registry.
    if (!e.manifest.role.satisfied_by(ctx)) {
        return false;
    }
    if (e.plugin != nullptr && !e.plugin->can_load(ctx)) {
        return false;
    }
    return true;
}

void PluginHost::build_order() {
    // Nodes: enabled entries (gate/role satisfied at plan time).
    std::vector<std::string> nodes;
    std::unordered_set<std::string> node_set;
    for (const auto &e : entries_) {
        if (e.status == PluginStatus::Registered) {
            nodes.push_back(e.manifest.id);
            node_set.insert(e.manifest.id);
        }
    }

    // Cycle detection over hard edges (both scopes), then order.
    enum class Color : std::uint8_t { White, Gray, Black };
    std::unordered_map<std::string, Color> color;
    for (const auto &id : nodes) {
        color[id] = Color::White;
    }
    std::vector<std::string> stack;
    std::vector<std::vector<std::string>> cycles;

    std::function<void(const std::string &)> dfs = [&](const std::string &u) {
        color[u] = Color::Gray;
        stack.push_back(u);
        Entry *e = find(u);
        if (e != nullptr) {
            for (const auto &edge : hard_edges(e->spec)) {
                if (!node_set.count(edge.target)) {
                    continue;
                }
                if (color[edge.target] == Color::Gray) {
                    auto it = std::find(stack.begin(), stack.end(), edge.target);
                    cycles.emplace_back(it, stack.end());
                } else if (color[edge.target] == Color::White) {
                    dfs(edge.target);
                }
            }
        }
        stack.pop_back();
        color[u] = Color::Black;
    };
    for (const auto &id : nodes) {
        if (color[id] == Color::White) {
            dfs(id);
        }
    }
    std::unordered_set<std::string> cycle_nodes;
    for (const auto &cyc : cycles) {
        for (const auto &n : cyc) {
            cycle_nodes.insert(n);
        }
    }
    for (const auto &id : cycle_nodes) {
        Entry *e = find(id);
        if (e != nullptr && e->status == PluginStatus::Registered) {
            std::vector<std::string> detail{id};
            for (const auto &cyc : cycles) {
                if (std::find(cyc.begin(), cyc.end(), id) != cyc.end()) {
                    detail = cyc;
                    break;
                }
            }
            mark_failed(*e, PluginFailReason::Cycle, join_cycle(detail));
        }
    }

    // Hard edges that cannot hold: a native-scope edge needs a native face on the
    // target, a package-scope edge needs the target to exist at all.
    bool changed = true;
    while (changed) {
        changed = false;
        for (auto &e : entries_) {
            if (e.status != PluginStatus::Registered) {
                continue;
            }
            for (const auto &edge : hard_edges(e.spec)) {
                const Entry *d = find(edge.target);
                const bool ok = d != nullptr && d->status == PluginStatus::Registered &&
                                (!edge.native_scope || d->has_native);
                if (!ok) {
                    mark_failed(e, PluginFailReason::MissingHardDep, edge.target);
                    changed = true;
                    break;
                }
            }
        }
    }

    // Topological order over the survivors: hard edges first, then soft edges that
    // do not close a cycle.
    std::unordered_set<std::string> live;
    for (const auto &e : entries_) {
        if (e.status == PluginStatus::Registered) {
            live.insert(e.manifest.id);
        }
    }
    std::unordered_map<std::string, int> indeg;
    std::unordered_map<std::string, std::vector<std::string>> adj;
    for (const auto &id : live) {
        indeg[id] = 0;
    }
    auto add_edge = [&](const std::string &from, const std::string &to) {
        if (from == to || !live.count(from) || !live.count(to)) {
            return;
        }
        adj[from].push_back(to);
        ++indeg[to];
    };
    for (const auto &id : live) {
        const Entry *e = find(id);
        for (const auto &edge : hard_edges(e->spec)) {
            add_edge(edge.target, id);
        }
    }
    // Soft edges: only when they keep the graph acyclic (reachability check).
    std::function<bool(const std::string &, const std::string &)> reaches =
        [&](const std::string &from, const std::string &to) {
            std::unordered_set<std::string> seen;
            std::vector<std::string> queue{from};
            while (!queue.empty()) {
                const auto current = queue.back();
                queue.pop_back();
                if (current == to) {
                    return true;
                }
                if (!seen.insert(current).second) {
                    continue;
                }
                for (const auto &next : adj[current]) {
                    queue.push_back(next);
                }
            }
            return false;
        };
    for (const auto &id : live) {
        const Entry *e = find(id);
        for (const auto &edge : soft_edges(e->spec)) {
            if (!live.count(edge.target)) {
                continue;
            }
            if (reaches(id, edge.target)) {
                continue; // would close a cycle: drop the soft edge
            }
            add_edge(edge.target, id);
        }
    }

    auto priority_of = [&](const std::string &id) {
        const Entry *e = find(id);
        return e != nullptr ? e->manifest.priority : 100;
    };
    using QItem = std::pair<int, std::string>;
    std::priority_queue<QItem, std::vector<QItem>, std::greater<QItem>> q;
    for (const auto &id : live) {
        if (indeg[id] == 0) {
            q.push({priority_of(id), id});
        }
    }
    order_.clear();
    while (!q.empty()) {
        auto [prio, id] = q.top();
        (void)prio;
        q.pop();
        order_.push_back(id);
        for (const auto &next : adj[id]) {
            if (--indeg[next] == 0) {
                q.push({priority_of(next), next});
            }
        }
    }
    if (order_.size() != live.size()) {
        // Should be impossible after cycle removal; keep the order complete anyway.
        std::vector<std::string> rest;
        std::unordered_set<std::string> seen(order_.begin(), order_.end());
        for (const auto &id : live) {
            if (!seen.count(id)) {
                rest.push_back(id);
            }
        }
        std::sort(rest.begin(), rest.end(), [&](const std::string &a, const std::string &b) {
            if (priority_of(a) != priority_of(b)) {
                return priority_of(a) < priority_of(b);
            }
            return a < b;
        });
        order_.insert(order_.end(), rest.begin(), rest.end());
    }
}

ResolveResult PluginHost::resolve_startup(bool is_client, bool is_windows, bool has_luajit) {
    planned_ = true;
    planned_is_client_ = is_client;
    planned_is_windows_ = is_windows;
    planned_has_luajit_ = has_luajit;
    events_.clear();
    order_.clear();

#if defined(DS_PLUGIN_HOST_STATIC)
    for (auto &e : entries_) {
        if (e.test_package) {
            e.spec.config = test_config_;
        }
    }
#endif
    ResolveResult result;
    for (auto &e : entries_) {
        e.status = PluginStatus::Registered;
        e.reason = PluginFailReason::None;
        e.fail_detail.clear();
        e.enabled = false;
    }

    // Phase 1: option gate + the process-fixed role fact. The VM fact is NOT frozen
    // here: it is per state (a runtime VM switch is legal), so `has_luajit` is left
    // unconstrained at plan time and re-evaluated by every state-phase gate against
    // that state's own VM.
    PluginContext gate_ctx;
    gate_ctx.is_client = is_client;
    gate_ctx.is_windows = is_windows;
    gate_ctx.has_luajit = has_luajit;
    for (auto &e : entries_) {
        PluginRequires plan_role = e.manifest.role;
        plan_role.has_luajit = -1;
        const bool options_ok = EvaluateOptionRule(e.manifest.options, e.spec.config);
        e.enabled = options_ok && plan_role.satisfied_by(gate_ctx);
        if (!e.enabled) {
            e.status = PluginStatus::Disabled;
            result.disabled.push_back(e.manifest.id);
            push_event(e.manifest.id, PluginPhase::None, PluginStatus::Disabled,
                       PluginFailReason::None, "options_or_gate");
        } else {
            result.enabled.push_back(e.manifest.id);
        }
    }

    // Phase 2: conflicts among enabled candidates. Both sides fail.
    std::unordered_set<std::string> conflict_dead;
    for (const auto &e : entries_) {
        if (e.status != PluginStatus::Registered) {
            continue;
        }
        std::vector<std::string> conflicts = e.spec.info.conflicts;
        if (e.spec.info.native.has_value()) {
            for (const auto &id : e.spec.info.native->conflicts) {
                conflicts.push_back(id);
            }
        }
        for (const auto &other : conflicts) {
            const Entry *o = find(other);
            if (o == nullptr || o->status != PluginStatus::Registered) {
                continue;
            }
            conflict_dead.insert(e.manifest.id);
            conflict_dead.insert(other);
        }
    }
    for (const auto &id : conflict_dead) {
        Entry *e = find(id);
        if (e != nullptr && e->status == PluginStatus::Registered) {
            mark_failed(*e, PluginFailReason::Conflict, "conflict");
        }
    }

    build_order();

    for (const auto &e : entries_) {
        if (e.status == PluginStatus::Failed) {
            result.failed.push_back(e.manifest.id);
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// execution
// ---------------------------------------------------------------------------

PluginHost::RegistryState &PluginHost::registry_state(std::uint64_t token) {
    return registries_[token];
}

bool PluginHost::activate_entry(Entry &e, const PluginContext &ctx) {
    if (e.native == NativeState::Active) {
        return true;
    }
    if (e.native == NativeState::Failed || e.native == NativeState::Activating) {
        return false; // re-entry (module init calling back into the host) is refused
    }
    // Hard native dependencies must already be active: their first native phase has
    // to be at or before this one.
    if (e.spec.info.native.has_value()) {
        for (const auto &dep : e.spec.info.native->depends) {
            const Entry *d = find(dep);
            if (d == nullptr || !d->has_native) {
                e.native = NativeState::Failed;
                e.status = PluginStatus::Failed;
                e.reason = PluginFailReason::MissingHardDep;
                e.fail_detail = dep;
                push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                           PluginFailReason::MissingHardDep, dep);
                return false;
            }
            if (d->native != NativeState::Active) {
                e.native = NativeState::Failed;
                e.status = PluginStatus::Failed;
                e.reason = PluginFailReason::MissingHardDep;
                e.fail_detail = dep;
                push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                           PluginFailReason::MissingHardDep, dep);
                return false;
            }
        }
        for (const auto &svc : e.spec.info.native->requires_services) {
            if (ds::plugin::lookup_service(svc) == nullptr) {
                e.native = NativeState::Failed;
                e.status = PluginStatus::Failed;
                e.reason = PluginFailReason::MissingService;
                e.fail_detail = svc;
                push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                           PluginFailReason::MissingService, svc);
                return false;
            }
        }
        for (const auto &svc : e.spec.info.native->soft_requires_services) {
            if (ds::plugin::lookup_service(svc) == nullptr) {
                push_event(e.manifest.id, PluginPhase::None, PluginStatus::Registered,
                           PluginFailReason::None, "soft_service_missing:" + svc);
            }
        }
    }

    e.native = NativeState::Activating;
    if (e.plugin == nullptr) {
        if (native_loader_ == nullptr || e.spec.module.empty() || !e.spec.info.native.has_value()) {
            e.native = NativeState::Failed;
            e.status = PluginStatus::Failed;
            e.reason = PluginFailReason::LoadThrew;
            e.fail_detail = "no_module";
            push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                       PluginFailReason::LoadThrew, "no_module");
            return false;
        }
        std::string reason;
        if (!native_loader_(*this, e.spec.module, e.spec.stem, *e.spec.info.native,
                            e.spec.external, &reason)) {
            e.native = NativeState::Failed;
            e.status = PluginStatus::Failed;
            e.reason = PluginFailReason::LoadThrew;
            e.fail_detail = reason.empty() ? "module_load_failed" : reason;
            push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                       PluginFailReason::LoadThrew, e.fail_detail);
            return false;
        }
    }
    if (e.plugin == nullptr) {
        e.native = NativeState::Failed;
        e.status = PluginStatus::Failed;
        e.reason = PluginFailReason::LoadThrew;
        e.fail_detail = "no_plugin_object";
        push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                   PluginFailReason::LoadThrew, "no_plugin_object");
        return false;
    }
    // The object decides last (e.g. an instruction-set requirement no manifest field
    // can express). This is the one place `IPlugin::can_load` still gates mapping.
    if (!e.plugin->can_load(ctx)) {
        e.native = NativeState::Failed;
        e.status = PluginStatus::Disabled;
        e.reason = PluginFailReason::None;
        e.fail_detail = "can_load";
        push_event(e.manifest.id, PluginPhase::None, PluginStatus::Disabled,
                   PluginFailReason::None, "can_load");
        return false;
    }
    try {
        PluginContext load_ctx = ctx;
        load_ctx.config = &e.spec.config;
        load_ctx.services.clear();
        if (e.spec.info.native.has_value()) {
            for (const auto &svc : e.spec.info.native->requires_services) {
                if (void *fn = ds::plugin::lookup_service(svc)) {
                    load_ctx.services.emplace(svc, fn);
                }
            }
            for (const auto &svc : e.spec.info.native->soft_requires_services) {
                if (void *fn = ds::plugin::lookup_service(svc)) {
                    load_ctx.services.emplace(svc, fn);
                }
            }
        }
        e.plugin->load(load_ctx);
    } catch (const std::exception &ex) {
        e.native = NativeState::Failed;
        e.status = PluginStatus::Failed;
        e.reason = PluginFailReason::LoadThrew;
        e.fail_detail = ex.what();
        push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                   PluginFailReason::LoadThrew, ex.what());
        return false;
    } catch (...) {
        e.native = NativeState::Failed;
        e.status = PluginStatus::Failed;
        e.reason = PluginFailReason::LoadThrew;
        e.fail_detail = "unknown";
        push_event(e.manifest.id, PluginPhase::None, PluginStatus::Failed,
                   PluginFailReason::LoadThrew, "unknown");
        return false;
    }
    e.native = NativeState::Active;
    e.status = PluginStatus::Loaded;
    e.reason = PluginFailReason::None;
    return true;
}

LoadResult PluginHost::run_phase(PluginPhase phase, lua_State *L, std::uint64_t token,
                                 RegistryState *registry, PluginContext base_ctx) {
    LoadResult result;
    if (!planned_) {
        result.ok = false;
        return result;
    }
    RegistryState scratch;
    RegistryState &reg = registry != nullptr ? *registry : scratch;

    // Pass 1: the declarative gates for this phase/registry. A package with no
    // executable face in this phase is simply not part of it.
    std::unordered_map<std::string, PluginContext> contexts;
    std::unordered_set<std::string> runnable;
    for (const auto &id : order_) {
        Entry *e = find(id);
        if (e == nullptr) {
            continue;
        }
        const bool native_face = has_phase(e->native_phases, phase);
        const bool lua_face = has_phase(e->lua_phases, phase);
        if (!native_face && !lua_face) {
            continue;
        }
        PluginContext ctx = base_ctx;
        ctx.config = &e->spec.config;
        contexts.emplace(id, ctx);
        if (!entry_gate_ok(*e, ctx)) {
            EntryOutcome outcome;
            outcome.status = PluginStatus::Disabled;
            outcome.detail = "options_or_gate";
            reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
            if (e->status != PluginStatus::Failed) {
                e->status = PluginStatus::Disabled;
                e->fail_detail = "options_or_gate";
            }
            push_event(id, phase, PluginStatus::Disabled, PluginFailReason::None, "options_or_gate");
            continue;
        }
        runnable.insert(id);
    }

    // Conflicts are decided between the packages that are runnable in this phase.
    std::unordered_set<std::string> conflict_dead;
    for (const auto &id : runnable) {
        Entry *e = find(id);
        std::vector<std::string> conflicts = e->spec.info.conflicts;
        if (e->spec.info.native.has_value()) {
            for (const auto &other : e->spec.info.native->conflicts) {
                conflicts.push_back(other);
            }
        }
        for (const auto &other : conflicts) {
            if (runnable.count(other) == 0) {
                continue;
            }
            conflict_dead.insert(id);
            conflict_dead.insert(other);
        }
    }
    for (const auto &id : conflict_dead) {
        Entry *e = find(id);
        if (e == nullptr) {
            continue;
        }
        EntryOutcome outcome;
        outcome.status = PluginStatus::Failed;
        outcome.reason = PluginFailReason::Conflict;
        outcome.detail = "conflict";
        reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
        if (e->native == NativeState::Active) {
            e->status = PluginStatus::Failed;
            e->reason = PluginFailReason::Conflict;
        }
        push_event(id, phase, PluginStatus::Failed, PluginFailReason::Conflict, "conflict");
    }

    // Pass 2: dependencies, services and execution in the frozen order.
    auto outcome_failed = [&](const std::string &id) {
        const auto entry = reg.outcomes.find(id);
        if (entry == reg.outcomes.end()) {
            return false;
        }
        const auto it = entry->second.find(static_cast<std::uint32_t>(phase));
        return it != entry->second.end() && it->second.status == PluginStatus::Failed;
    };
    for (const auto &id : order_) {
        Entry *e = find(id);
        if (e == nullptr) {
            continue;
        }
        const bool native_face = has_phase(e->native_phases, phase);
        const bool lua_face = has_phase(e->lua_phases, phase);
        if (!native_face && !lua_face) {
            continue;
        }
        if (conflict_dead.count(id) != 0) {
            continue;
        }
        if (runnable.count(id) == 0) {
            continue;
        }
        const PluginContext &ctx = contexts.at(id);

        // Hard dependencies of this phase: a package-scope edge needs the target's
        // applicable entry in this or an earlier phase; a native-scope edge needs it
        // natively active. A target that only declares a later phase is a hard
        // failure here.
        bool blocked = false;
        std::string blocked_by;
        for (const auto &edge : hard_edges(e->spec)) {
            const Entry *d = find(edge.target);
            if (d == nullptr) {
                blocked = true;
                blocked_by = edge.target;
                break;
            }
            if (edge.native_scope) {
                if (d->native != NativeState::Active) {
                    blocked = true;
                    blocked_by = edge.target;
                    break;
                }
                continue;
            }
            if (outcome_failed(edge.target)) {
                blocked = true;
                blocked_by = edge.target;
                break;
            }
            // The target participates in this phase (native or lua) or already ran.
            const bool target_here = has_phase(d->native_phases, phase) || has_phase(d->lua_phases, phase);
            if (!target_here) {
                if (d->has_native && d->native != NativeState::Active) {
                    blocked = true;
                    blocked_by = edge.target;
                    break;
                }
                if (d->native != NativeState::Active && !has_phase(d->lua_phases, phase)) {
                    blocked = true;
                    blocked_by = edge.target;
                    break;
                }
            }
        }
        if (blocked) {
            EntryOutcome outcome;
            outcome.status = PluginStatus::Failed;
            outcome.reason = PluginFailReason::MissingHardDep;
            outcome.detail = blocked_by;
            reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
            if (e->status != PluginStatus::Disabled) {
                e->status = PluginStatus::Failed;
                e->reason = PluginFailReason::MissingHardDep;
                e->fail_detail = blocked_by;
            }
            push_event(id, phase, PluginStatus::Failed, PluginFailReason::MissingHardDep, blocked_by);
            result.ok = false;
            continue;
        }

        if (native_face) {
            if (!activate_entry(*e, ctx)) {
                EntryOutcome outcome;
                outcome.status = e->status == PluginStatus::Disabled ? PluginStatus::Disabled
                                                                    : PluginStatus::Failed;
                outcome.reason = e->reason;
                outcome.detail = e->fail_detail;
                reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
                result.ok = false;
                continue; // the same package's Lua face is blocked by its native failure
            }
        }
        bool succeeded = true;
        // The native face of the phase runs first (inside the current state's VM API),
        // then the package's Lua face, in the same package.
        if (native_face && e->native != NativeState::Failed) {
            const auto hook = e->lua_phase_callbacks.find(static_cast<std::uint32_t>(phase));
            if (hook != e->lua_phase_callbacks.end()) {
                try {
                    succeeded = hook->second(ctx, L);
                } catch (...) {
                    succeeded = false;
                    e->fail_detail = "native_phase_threw";
                }
                if (!succeeded) {
                    e->fail_detail = e->fail_detail.empty() ? "native_phase_failed" : e->fail_detail;
                }
            }
        }
        bool skipped = false;
        if (succeeded && lua_face) {
            if (e->native == NativeState::Failed) {
                succeeded = false;
            } else if (L != nullptr && lua_runner_ != nullptr) {
                PluginLuaEntryRequest request;
                request.id = e->manifest.id;
                request.owner_modname = e->spec.owner_modname;
                request.root = &e->spec.root;
                request.lua_entry = &e->spec.lua_entry;
                request.root_id = &e->spec.root_id;
                request.external = e->spec.external;
                request.info = &e->spec.info;
                request.config = &e->spec.config;
                request.phase = phase;
                request.ctx = &ctx;
                std::string error;
                switch (lua_runner_(request, L, &error)) {
                case PluginLuaFaceResult::Ran:
                    break;
                case PluginLuaFaceResult::Skipped:
                    skipped = true;
                    break;
                case PluginLuaFaceResult::Failed:
                default:
                    succeeded = false;
                    e->fail_detail = error;
                    break;
                }
            }
        }
        if (skipped) {
            EntryOutcome outcome;
            outcome.status = PluginStatus::Disabled;
            outcome.detail = "predicate";
            reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
            if (e->status != PluginStatus::Failed) {
                e->status = PluginStatus::Disabled;
                e->fail_detail = "predicate";
            }
            push_event(id, phase, PluginStatus::Disabled, PluginFailReason::None, "predicate");
            continue;
        }
        EntryOutcome outcome;
        if (succeeded) {
            outcome.status = PluginStatus::Loaded;
            reg.loaded[static_cast<std::uint32_t>(phase)].push_back(id);
            result.loaded_order.push_back(id);
            push_event(id, phase, PluginStatus::Loaded, PluginFailReason::None, {});
        } else {
            outcome.status = PluginStatus::Failed;
            outcome.reason = PluginFailReason::LoadThrew;
            outcome.detail = e->fail_detail;
            push_event(id, phase, PluginStatus::Failed, PluginFailReason::LoadThrew,
                       e->fail_detail);
            e->status = PluginStatus::Failed;
            e->reason = PluginFailReason::LoadThrew;
            result.ok = false;
            // Poison this phase's hard dependents immediately; the order guarantees
            // they come later.
            for (auto &other : entries_) {
                if (other.manifest.id == id) {
                    continue;
                }
                for (const auto &edge : hard_edges(other.spec)) {
                    if (edge.target != id) {
                        continue;
                    }
                    EntryOutcome failed;
                    failed.status = PluginStatus::Failed;
                    failed.reason = PluginFailReason::MissingHardDep;
                    failed.detail = id;
                    reg.outcomes[other.manifest.id][static_cast<std::uint32_t>(phase)] = failed;
                    other.status = PluginStatus::Failed;
                    other.reason = PluginFailReason::MissingHardDep;
                    push_event(other.manifest.id, phase, PluginStatus::Failed,
                               PluginFailReason::MissingHardDep, id);
                }
            }
        }
        reg.outcomes[id][static_cast<std::uint32_t>(phase)] = outcome;
    }
    return result;
}

LoadResult PluginHost::activate_native(PluginPhase phase) {
    if (phase != PluginPhase::EarlyNative) {
        LoadResult result;
        result.ok = false;
        return result; // state phases need a registry: dispatch_lua_phase
    }
    PluginContext ctx;
    ctx.is_client = planned_is_client_;
    ctx.is_windows = planned_is_windows_;
    ctx.has_luajit = planned_has_luajit_;
    auto result = run_phase(phase, nullptr, 0, nullptr, ctx);
    loaded_native_order_ = result.loaded_order;
    return result;
}

LoadResult PluginHost::dispatch_lua_phase(PluginPhase phase, lua_State *L,
                                          std::uint64_t registry_token,
                                          const PluginStateFacts &facts) {
    LoadResult result;
    if (phase == PluginPhase::EarlyNative) {
        result.ok = false;
        return result;
    }
    RegistryState &reg = registry_state(registry_token);
    const auto key = static_cast<std::uint32_t>(phase);
    if (reg.latched.count(key) != 0 && reg.latched[key]) {
        // Each registry runs one phase once; re-entry returns the recorded outcome.
        for (const auto &id : reg.loaded[key]) {
            result.loaded_order.push_back(id);
        }
        return result;
    }
    reg.latched[key] = true;
    PluginContext ctx;
    ctx.is_client = planned_is_client_;
    ctx.is_windows = planned_is_windows_;
    // The state's own VM, never the boot copy: a VM switch between states is legal.
    ctx.has_luajit = facts.has_luajit;
    return run_phase(phase, L, registry_token, &reg, ctx);
}

void PluginHost::release_registry(std::uint64_t registry_token) {
    registries_.erase(registry_token);
}

bool PluginHost::unload_plugin(std::string_view id, PluginContext &ctx) {
    Entry *e = find(id);
    if (e == nullptr || e->native != NativeState::Active || e->plugin == nullptr) {
        return false;
    }
    if (!e->manifest.support_reload) {
        return false;
    }
    e->plugin->unload(ctx);
    e->native = NativeState::Pending;
    e->status = PluginStatus::Registered;
    push_event(id, PluginPhase::None, PluginStatus::Registered, PluginFailReason::None, "unloaded");
    return true;
}

} // namespace ds::plugin
