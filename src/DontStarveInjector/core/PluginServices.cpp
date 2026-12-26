#include "PluginServices.hpp"
#include "PluginRegistryTransaction.hpp"

#include <cstring>
#include <set>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct ServiceEntry {
    void *fn = nullptr;
    ds::plugin::GiType types[ds::plugin::kGiMaxTypes]{};
    uint8_t ntypes = 0;
};

std::unordered_map<std::string, ServiceEntry> g_services;

bool register_service_locked(std::string_view name, const ds::plugin::GiType *types, size_t ntypes, void *fn) {
    if (name.empty() || !fn || !types || ntypes < 1 || ntypes > ds::plugin::kGiMaxTypes) return false;
    auto [it, inserted] = g_services.try_emplace(std::string(name));
    if (!inserted) return false;
    it->second.fn = fn;
    it->second.ntypes = static_cast<uint8_t>(ntypes);
    std::memcpy(it->second.types, types, ntypes * sizeof(ds::plugin::GiType));
    return true;
}

bool unregister_service_locked(std::string_view name) {
    if (name.empty()) return false;
    return g_services.erase(std::string(name)) != 0;
}

void *lookup_service_locked(std::string_view name) {
    if (name.empty()) return nullptr;
    auto it = g_services.find(std::string(name));
    return it == g_services.end() ? nullptr : it->second.fn;
}

bool types_equal(const ds::plugin::GiType *a, size_t na, const ds::plugin::GiType *b, size_t nb) {
    if (na != nb) {
        return false;
    }
    return std::memcmp(a, b, na * sizeof(ds::plugin::GiType)) == 0;
}

} // namespace

namespace ds::plugin {

std::mutex &plugin_registry_transaction_mutex() {
    static std::mutex mutex;
    return mutex;
}

bool register_service(std::string_view name, const GiType *types, size_t ntypes, void *fn) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return register_service_locked(name, types, ntypes, fn);
}

bool unregister_service(std::string_view name) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return unregister_service_locked(name);
}

void *lookup_service(std::string_view name) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    return lookup_service_locked(name);
}

void *lookup_service_typed(std::string_view name, const GiType *types, size_t ntypes) {
    if (name.empty() || !types || ntypes < 1 || ntypes > kGiMaxTypes) return nullptr;
    std::lock_guard lock(plugin_registry_transaction_mutex());
    auto it = g_services.find(std::string(name));
    if (it == g_services.end()) return nullptr;
    if (!types_equal(it->second.types, it->second.ntypes, types, ntypes)) return nullptr;
    return it->second.fn;
}

bool commit_native_module_publications(const std::vector<NativeModuleServicePublication> &publications,
                                       const std::vector<std::string> &lua_exports) {
    std::lock_guard lock(plugin_registry_transaction_mutex());
    std::set<std::string> seen;
    std::set<std::string> lua_set(lua_exports.begin(), lua_exports.end());
    for (const auto &pub : publications) {
        if (!pub.name || !pub.name[0] || !pub.types || pub.count < 1 || pub.count > kGiMaxTypes || !pub.fn)
            return false;
        if (!seen.emplace(pub.name).second) return false;
        if (g_services.contains(pub.name)) return false;
        if (lua_set.contains(pub.name)) {
            if (pub.types[0] == GiType::LuaCFunction && pub.count != 1) return false;
            if (pub.types[0] != GiType::LuaCFunction && !pub.invoke) return false;
            if (detail::game_injector_export_exists_locked(pub.name)) return false;
        }
        if (pub.count > 1 && pub.types[0] == GiType::LuaCFunction) return false;
    }
    for (const auto &name : lua_set) {
        if (!seen.contains(name)) return false;
    }
    std::vector<std::string> committed;
    std::vector<std::string> exported;
    auto rollback = [&] {
        for (const auto &name : exported) detail::unregister_game_injector_export_locked(name.c_str());
        for (const auto &name : committed) unregister_service_locked(name);
    };
    for (const auto &pub : publications) {
        if (!register_service_locked(pub.name, pub.types, pub.count, pub.fn)) {
            rollback();
            return false;
        }
        committed.emplace_back(pub.name);
        if (lua_set.contains(pub.name)) {
            if (!detail::register_game_injector_export_locked(pub.name, pub.types, pub.count, pub.fn, pub.invoke)) {
                rollback();
                return false;
            }
            exported.emplace_back(pub.name);
        }
    }
    return true;
}

} // namespace ds::plugin

DONTSTARVEINJECTOR_API void *ds_host_lookup_service(const char *name) {
    if (!name) {
        return nullptr;
    }
    return ds::plugin::lookup_service(name);
}

DONTSTARVEINJECTOR_API void *ds_host_lookup_service_typed(const char *name,
                                                          const ds::plugin::GiType *types,
                                                          size_t ntypes) {
    if (!name) {
        return nullptr;
    }
    return ds::plugin::lookup_service_typed(name, types, ntypes);
}
