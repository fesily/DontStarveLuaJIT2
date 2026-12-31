#include "GameInjectorLuaRegistry.hpp"
#include "PluginRegistryTransaction.hpp"

#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace {

struct Entry {
    std::string name;
    ds::plugin::GiType types[ds::plugin::kGiMaxTypes]{};
    uint8_t ntypes = 0;
    void *fn = nullptr;
    ds_plugin_invoke_fn invoke = nullptr;
};

std::vector<Entry> g_exports;

} // namespace

namespace ds::plugin {

namespace detail {
bool register_game_injector_export_locked(const char *name, const GiType *types, size_t ntypes, void *fn,
                                          ds_plugin_invoke_fn invoke) {
    if (!name || !name[0] || !fn || !types || ntypes < 1 || ntypes > kGiMaxTypes) {
        return false;
    }
    if (types[0] == GiType::LuaCFunction && ntypes != 1) return false;
    for (const auto &e : g_exports) {
        if (e.name == name) return false;
    }
    Entry ent;
    ent.name = name;
    ent.ntypes = static_cast<uint8_t>(ntypes);
    ent.fn = fn;
    ent.invoke = invoke;
    std::memcpy(ent.types, types, ntypes * sizeof(GiType));
    g_exports.push_back(std::move(ent));
    return true;
}

bool unregister_game_injector_export_locked(const char *name) {
    if (name == nullptr || name[0] == '\0') return false;
    for (auto it = g_exports.begin(); it != g_exports.end(); ++it) {
        if (it->name == name) {
            g_exports.erase(it);
            return true;
        }
    }
    return false;
}

bool game_injector_export_exists_locked(const char *name) {
    if (name == nullptr || name[0] == '\0') return false;
    for (const auto &e : g_exports)
        if (e.name == name) return true;
    return false;
}
} // namespace detail

bool register_game_injector_export(const char *name, const GiType *types, size_t ntypes, void *fn,
                                  ds_plugin_invoke_fn invoke) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return detail::register_game_injector_export_locked(name, types, ntypes, fn, invoke);
}

bool unregister_game_injector_export(const char *name) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return detail::unregister_game_injector_export_locked(name);
}

bool game_injector_export_exists(const char *name) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return detail::game_injector_export_exists_locked(name);
}

int copy_game_injector_exports(GameInjectorExport *out, int max) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    const int n = static_cast<int>(g_exports.size());
    if (!out || max <= 0) {
        return n;
    }
    const int write = n < max ? n : max;
    for (int i = 0; i < write; ++i) {
        const auto &e = g_exports[static_cast<size_t>(i)];
        out[i].name = e.name.c_str();
        out[i].ntypes = e.ntypes;
        out[i].fn = e.fn;
        out[i].invoke = e.invoke;
        std::memcpy(out[i].types, e.types, e.ntypes * sizeof(GiType));
    }
    return n;
}

} // namespace ds::plugin

DONTSTARVEINJECTOR_API int ds_copy_game_injector_exports(ds::plugin::GameInjectorExport *out, int max) {
    return ds::plugin::copy_game_injector_exports(out, max);
}
