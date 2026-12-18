// Discover and run Lua entries for the engine's completed mod batch.
#include "PluginStageDispatch.hpp"

#include "GameInjectorApply.hpp"
#include "GameLua.hpp"
#include "PluginPackageLoader.c" // generated from Mod/plugins/package_load.lua

#include "core/EnabledDstMods.hpp"
#include "core/PluginPath.hpp"
#include "core/PluginServiceGraph.hpp"
#include "core/PluginServiceManifest.hpp"
#include "ctx.hpp"
#include "util/PathText.hpp"

#include <spdlog/spdlog.h>
#include <zlib.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

namespace ds::core_vm::detail {
namespace {

LuaApis &A() {
    return GetGameLuaContext().api;
}

std::mutex g_mu;

std::atomic<std::uint32_t> g_next_state_id = 0;

// One read permission per package root the plan admitted. A Lua closure carries the
// index, never a pointer: the vector only ever grows.
struct ReadSpec {
    bool external = false;
    std::string root; // UTF-8, no trailing separator
    ds::plugin::PackRootIdentity root_id{};
    std::string modname;
};
std::vector<ReadSpec> g_read_specs;

constexpr std::size_t kReadMaxBytes = 8u * 1024u * 1024u;

std::string decompress_resource(const unsigned char *buffer, unsigned int compressed_len,
                                unsigned int original_len, const char *name) {
    if (buffer == nullptr || compressed_len == 0 || original_len == 0) {
        spdlog::error("{} buffer is empty", name);
        return {};
    }
    std::string output;
    output.resize(original_len);
    uLongf decompressed_len = original_len;
    const auto ret = uncompress(reinterpret_cast<Bytef *>(output.data()), &decompressed_len,
                                reinterpret_cast<const Bytef *>(buffer), compressed_len);
    if (ret != Z_OK) {
        spdlog::error("Failed to decompress {}: zlib error {}", name, ret);
        return {};
    }
    output.resize(decompressed_len);
    return output;
}

void push_state(lua_State *L, bool create) {
    A().push_private_root(L);
    A()._lua_getfield(L, -1, "plugin_state");
    if (A()._lua_istable(L, -1)) {
        A()._lua_remove(L, -2);
        return;
    }
    A()._lua_pop(L, 1);
    if (!create) {
        A()._lua_pop(L, 1);
        A()._lua_pushnil(L);
        return;
    }
    A()._lua_newtable(L);
    A()._lua_pushvalue(L, -1);
    A()._lua_setfield(L, -3, "plugin_state");
    A()._lua_remove(L, -2);
}

// Pops `value` and stores it as state[field].
void state_set_value(lua_State *L, const char *field) {
    const int value = A()._lua_gettop(L);
    push_state(L, /*create=*/true);
    A()._lua_pushvalue(L, value);
    A()._lua_pushstring(L, field);
    A()._lua_insert(L, -2);
    A()._lua_rawset(L, -3);
    A()._lua_pop(L, 1); // state
    A()._lua_pop(L, 1); // value
}

// Pushes state[field]; false (nothing pushed) when absent.
bool state_get_value(lua_State *L, const char *field) {
    push_state(L, /*create=*/false);
    if (!A()._lua_istable(L, -1)) {
        A()._lua_pop(L, 1);
        return false;
    }
    A()._lua_pushstring(L, field);
    A()._lua_rawget(L, -2);
    A()._lua_remove(L, -2);
    if (A()._lua_isnoneornil(L, -1)) {
        A()._lua_pop(L, 1);
        return false;
    }
    return true;
}

void state_set_integer(lua_State *L, const char *field, lua_Integer value) {
    A()._lua_pushinteger(L, value);
    state_set_value(L, field);
}

lua_Integer state_get_integer(lua_State *L, const char *field) {
    if (!state_get_value(L, field)) {
        return 0;
    }
    const auto value = static_cast<lua_Integer>(A()._lua_tointeger(L, -1));
    A()._lua_pop(L, 1);
    return value;
}

// Monotonic id assigned at plugin_state_open; 0 when the state was never opened.
std::uint32_t state_id(lua_State *L) {
    return static_cast<std::uint32_t>(state_get_integer(L, "state_id"));
}

bool state_is_luajit() {
    const auto type = GetGameLuaContext().luaType;
    return type == GameLuaType::jit || type == GameLuaType::jit_gen;
}

// --- package file reads -------------------------------------------------------

bool read_package_file(const ReadSpec &spec, const std::string &relpath, std::string *bytes,
                       std::string *reason) {
    const auto read = ds::plugin::external_pack_read_file(
        ds::util::path_from_utf8(spec.root), relpath, kReadMaxBytes,
        spec.external ? &spec.root_id : nullptr);
    if (read.status != ds::plugin::PackFileStatus::Ok) {
        *reason = read.reason.empty() ? "pack_read_failed" : read.reason;
        return false;
    }
    *bytes = read.bytes;
    return true;
}

// upvalue 1: the ReadSpec index; arg 1: relpath. Returns (source) or nil, reason.
int read_closure(lua_State *L) {
    const auto index = static_cast<std::size_t>(A()._lua_tointeger(L, lua_upvalueindex(1)));
    const char *relpath = A()._luaL_checkstring(L, 1);
    ReadSpec spec;
    {
        std::lock_guard lock(g_mu);
        if (index >= g_read_specs.size()) {
            A()._lua_pushnil(L);
            A()._lua_pushstring(L, "no_permission");
            return 2;
        }
        spec = g_read_specs[index];
    }
    std::string bytes;
    std::string reason;
    if (!read_package_file(spec, relpath, &bytes, &reason)) {
        A()._lua_pushnil(L);
        A()._lua_pushstring(L, reason.empty() ? "no_permission" : reason.c_str());
        return 2;
    }
    if (!bytes.empty() && static_cast<unsigned char>(bytes[0]) == 0x1B) {
        A()._lua_pushnil(L);
        A()._lua_pushstring(L, "binary_chunk");
        return 2;
    }
    A()._lua_pushlstring(L, bytes.data(), bytes.size());
    return 1;
}

// --- the package loader chunk ------------------------------------------------

// Pushes the loader table for this state, loading the embedded chunk once.
bool push_loader(lua_State *L) {
    if (state_get_value(L, "loader")) {
        if (A()._lua_istable(L, -1)) {
            return true;
        }
        A()._lua_pop(L, 1);
    }
    const std::string source = decompress_resource(
        package_load, package_load_len, package_load_original_len, "PluginPackageLoader");
    if (source.empty()) {
        return false;
    }
    if (A()._luaL_loadbuffer(L, source.data(), source.size(), "@package_load.lua") != 0) {
        const char *message = A()._lua_tostring(L, -1);
        spdlog::error("[plugin] package loader load: {}", message ? message : "?");
        A()._lua_pop(L, 1);
        return false;
    }
    if (A()._lua_pcall(L, 0, 1, 0) != 0) {
        const char *message = A()._lua_tostring(L, -1);
        spdlog::error("[plugin] package loader run: {}", message ? message : "?");
        A()._lua_pop(L, 1);
        return false;
    }
    if (!A()._lua_istable(L, -1)) {
        spdlog::error("[plugin] package loader did not return a table");
        A()._lua_pop(L, 1);
        return false;
    }
    A()._lua_pushvalue(L, -1);
    state_set_value(L, "loader");
    return true;
}

std::size_t read_spec_index(const ds::plugin::PluginPackageSpec &package) {
    ReadSpec spec;
    spec.external = package.external;
    spec.root = ds::util::path_to_utf8_generic(package.root);
    while (!spec.root.empty() && (spec.root.back() == '/' || spec.root.back() == '\\')) {
        spec.root.pop_back();
    }
    spec.root_id = package.root_id;
    spec.modname = package.owner_modname;
    std::lock_guard lock(g_mu);
    for (std::size_t i = 0; i < g_read_specs.size(); ++i) {
        const auto &candidate = g_read_specs[i];
        if (candidate.external == spec.external && candidate.root == spec.root &&
            candidate.modname == spec.modname && candidate.root_id.device == spec.root_id.device &&
            candidate.root_id.file == spec.root_id.file) {
            return i;
        }
    }
    g_read_specs.push_back(std::move(spec));
    return g_read_specs.size() - 1;
}

// Pushes a plugin-state field, or nil when absent.
void push_state_field_or_nil(lua_State *L, const char *field) {
    if (!state_get_value(L, field)) {
        A()._lua_pushnil(L);
    }
}

// --- dispatch -----------------------------------------------------------------

struct DispatchOutcome {
    bool ok = true;
    std::vector<std::string> loaded;
    std::vector<std::string> failed;
    std::vector<std::string> skipped;
};

enum class PluginLuaFaceResult { Ran, Skipped, Failed };

PluginLuaFaceResult run_lua_face(const ds::plugin::PluginPackageSpec &package, bool is_client,
                                lua_State *L, std::string *error) {
    if (!push_loader(L)) {
        *error = "package_loader_unavailable";
        return PluginLuaFaceResult::Failed;
    }
    const int loader = A()._lua_gettop(L);
    A()._lua_getfield(L, loader, "run_lua_face");
    if (!A()._lua_isfunction(L, -1)) {
        A()._lua_pop(L, 2);
        *error = "run_lua_face_missing";
        return PluginLuaFaceResult::Failed;
    }
    const int fn = A()._lua_gettop(L);

    // descriptor --------------------------------------------------------------
    const auto spec_index = read_spec_index(package);
    A()._lua_newtable(L);
    const int descriptor = A()._lua_gettop(L);
    auto set_string = [&](const char *key, const std::string &value) {
        A()._lua_pushlstring(L, value.data(), value.size());
        A()._lua_setfield(L, descriptor, key);
    };
    set_string("id", package.info.plugin_id);
    set_string("root", ds::util::path_to_utf8_generic(package.root));
    set_string("entry_file", ds::util::path_to_utf8_generic(package.lua_entry.filename()));
    const auto set_service_ids = [&](const char *key, const auto &ids) {
        A()._lua_newtable(L);
        int index = 0;
        for (const auto &id : ids) {
            A()._lua_pushlstring(L, id.data(), id.size());
            A()._lua_rawseti(L, -2, ++index);
        }
        A()._lua_setfield(L, descriptor, key);
    };
    set_service_ids("provides", package.info.lua_services_provided);
    set_service_ids("requires", package.info.lua_services_required);
    A()._lua_pushboolean(L, is_client);
    A()._lua_setfield(L, descriptor, "is_client");
#ifdef _WIN32
    A()._lua_pushboolean(L, 1);
#else
    A()._lua_pushboolean(L, 0);
#endif
    A()._lua_setfield(L, descriptor, "is_windows");
    A()._lua_pushboolean(L, state_is_luajit());
    A()._lua_setfield(L, descriptor, "has_luajit");
    // config: the owner's frozen view (false values preserved).
    A()._lua_newtable(L);
    for (const auto &[key, value] : package.config) {
        switch (value.type) {
        case ds::plugin::ConfigValueType::Bool:
            A()._lua_pushboolean(L, value.b ? 1 : 0);
            break;
        case ds::plugin::ConfigValueType::Number:
            A()._lua_pushnumber(L, static_cast<lua_Number>(value.n));
            break;
        case ds::plugin::ConfigValueType::String:
            A()._lua_pushlstring(L, value.s.data(), value.s.size());
            break;
        case ds::plugin::ConfigValueType::None:
        default:
            A()._lua_pushnil(L);
            break;
        }
        A()._lua_setfield(L, -2, key.c_str());
    }
    A()._lua_setfield(L, descriptor, "config");

    // api ---------------------------------------------------------------------
    A()._lua_newtable(L);
    const int api = A()._lua_gettop(L);
    push_state_field_or_nil(L, "native_services");
    A()._lua_setfield(L, api, "native_services");
    A()._lua_pushinteger(L, static_cast<lua_Integer>(spec_index));
    A()._lua_pushcclosure(L, &read_closure, 1);
    A()._lua_setfield(L, api, "read");
    A().push_private_root(L);
    const int root = A()._lua_gettop(L);
    A()._lua_getfield(L, root, "GameInjector");
    A()._lua_setfield(L, api, "injector");
    A()._lua_getfield(L, root, "GameLuaInjector");
    A()._lua_setfield(L, api, "game_lua_injector");
    A()._lua_getfield(L, root, "surface");
    A()._lua_getfield(L, -1, "new_environment");
    A()._lua_setfield(L, api, "new_environment");
    A()._lua_pop(L, 2);

    // parent env --------------------------------------------------------------
    bool have_parent = false;
    if (package.external) {
        if (state_get_value(L, "owner_envs")) {
            A()._lua_getfield(L, -1, package.owner_modname.c_str());
            A()._lua_remove(L, -2);
            have_parent = !A()._lua_isnoneornil(L, -1);
            if (!have_parent) {
                A()._lua_pop(L, 1);
            }
        }
    } else {
        have_parent = state_get_value(L, "installer_env");
    }
    if (!have_parent) {
        A()._lua_settop(L, loader - 1);
        *error = package.external ? "owner_unavailable" : "no_parent_env";
        return PluginLuaFaceResult::Failed;
    }
    const int parent = A()._lua_gettop(L);

    // call run_lua_face(descriptor, parent, api)
    A()._lua_pushvalue(L, fn);
    A()._lua_pushvalue(L, descriptor);
    A()._lua_pushvalue(L, parent);
    A()._lua_pushvalue(L, api);
    const int status = A()._lua_pcall(L, 3, 2, 0);
    auto result = PluginLuaFaceResult::Failed;
    if (status != 0) {
        const char *message = A()._lua_tostring(L, -1);
        *error = message != nullptr ? message : "lua_error";
    } else if (A()._lua_isnoneornil(L, -2)) {
        const char *message = A()._lua_tostring(L, -1);
        *error = message != nullptr ? message : "runner_error";
    } else {
        const char *verdict = A()._lua_tostring(L, -2);
        if (verdict != nullptr && std::string_view{verdict} == "skipped") {
            result = PluginLuaFaceResult::Skipped;
            if (const char *message = A()._lua_tostring(L, -1)) {
                *error = message;
            }
        } else {
            result = PluginLuaFaceResult::Ran;
        }
    }
    A()._lua_settop(L, loader - 1);
    return result;
}

void run_service_lua_plugins(lua_State *L, DispatchOutcome &outcome) {
    using namespace ds::plugin;
    if (!plugin_host()) {
        return;
    }
    if (!state_get_value(L, "attempted_packages")) {
        A()._lua_newtable(L);
        A()._lua_pushvalue(L, -1);
        state_set_value(L, "attempted_packages");
    }
    const int attempts = A()._lua_gettop(L);
    const auto attempted = [&](const std::string &id) {
        A()._lua_getfield(L, attempts, id.c_str());
        const bool found = !A()._lua_isnoneornil(L, -1);
        A()._lua_pop(L, 1);
        return found;
    };
    const auto mark_attempt = [&](const std::string &id, const std::vector<std::string> &services) {
        A()._lua_newtable(L);
        for (const auto &service : services) {
            A()._lua_pushboolean(L, 1);
            A()._lua_setfield(L, -2, service.c_str());
        }
        A()._lua_setfield(L, attempts, id.c_str());
    };

    const bool is_client = InjectorCtx::instance()->DontStarveInjectorIsClient;
    std::map<std::string, PluginPackageSpec> packages;
    push_state_field_or_nil(L, "native_exports");
    const int injector = A()._lua_gettop(L);
    A()._lua_newtable(L);
    const int native_services = A()._lua_gettop(L);
    A().push_private_root(L);
    A()._lua_getfield(L, -1, "io2");
    A()._lua_remove(L, -2);
    if (A()._lua_istable(L, -1)) {
        A()._lua_pushcclosure(L, [](lua_State *state) {
            A()._lua_pushvalue(state, lua_upvalueindex(1));
            return 1;
        }, 1);
        A()._lua_setfield(L, native_services, kLuaIo2ServiceId);
    } else {
        A()._lua_pop(L, 1);
    }
    const bool have_installer = state_get_value(L, "installer_env");
    if (have_installer) {
        A()._lua_pop(L, 1);
    }
    std::set<std::string> native_ids{"vm.luajit", kLuaIo2ServiceId, "ds_core_vm_get_game_lua_context",
                                     "ds_register_lua_event_listener", "ds_lua_puc51_dump"};
    for (const auto &id : plugin_host()->package_ids()) {
        auto package = plugin_host()->package(id);
        if (!package) {
            continue;
        }
        if (package->info.native) {
            native_ids.insert(package->info.native->provides_services.begin(),
                              package->info.native->provides_services.end());
            if (plugin_host()->status(id) == PluginStatus::Loaded && A()._lua_istable(L, injector)) {
                for (const auto &service : package->info.native->provides_lua_services) {
                    A()._lua_pushstring(L, service.c_str());
                    A()._lua_rawget(L, injector);
                    A()._lua_setfield(L, native_services, service.c_str());
                }
            }
        }
        if (!package->external && have_installer && !package->lua_entry.empty() && !attempted(id)) {
            packages.emplace(id, std::move(*package));
        }
    }
    state_set_value(L, "native_services");
    A()._lua_pop(L, 1);
    std::set<std::string> duplicate_ids;
    const auto roots = default_dst_mod_roots(is_client);
    if (state_get_value(L, "owner_envs")) {
        const int owners = A()._lua_gettop(L);
        A()._lua_pushnil(L);
        while (A()._lua_next(L, owners)) {
            const char *name = A()._lua_type(L, -2) == LUA_TSTRING ? A()._lua_tostring(L, -2) : nullptr;
            A()._lua_pop(L, 1);
            if (!name) {
                continue;
            }
            const auto root = resolve_dst_mod_root(name, roots);
            if (root.empty()) {
                continue;
            }
            const auto root_id = external_pack_root_identity(root);
            if (!root_id.valid) {
                continue;
            }
            const auto file = external_pack_read_file(root, "plugin.json", kPluginModinfoMaxBytes,
                                                     &root_id);
            if (file.status != PackFileStatus::Ok) {
                continue;
            }
            PluginPackageSpec package;
            PluginServiceManifest manifest;
            std::string error;
            if (!parse_service_manifest(file.bytes, package.info, manifest, error, false)) {
                std::fprintf(stderr, "[plugin] %s: invalid plugin.json: %s\n", name, error.c_str());
                outcome.ok = false;
                continue;
            }
            if (!manifest.lua_entry) {
                continue;
            }
            package.root = root;
            package.lua_entry = root / *manifest.lua_entry;
            package.owner_modname = name;
            package.external = true;
            package.root_id = root_id;
            const auto id = package.info.plugin_id;
            if (auto registered = plugin_host()->package(id)) {
                // Native startup may already own this ID. Only its actual DST owner
                // can run the corresponding Lua face, with the frozen package config.
                if (!registered->external || registered->owner_modname != name ||
                    registered->root != root || registered->root_id.device != root_id.device ||
                    registered->root_id.file != root_id.file) {
                    std::fprintf(stderr, "[plugin] %s: package ID %s belongs to another package\n",
                                 name, id.c_str());
                    outcome.ok = false;
                    continue;
                }
                if (registered->lua_entry.empty()) {
                    continue;
                }
                package = std::move(*registered);
            }
            if (attempted(id)) {
                continue;
            }
            if (!packages.try_emplace(id, std::move(package)).second) {
                duplicate_ids.insert(id);
            }
        }
        A()._lua_pop(L, 1);
    }
    const auto fail = [&](const std::string &id, const std::string &reason) {
        std::fprintf(stderr, "[plugin] lua %s: %s\n", id.c_str(), reason.c_str());
        outcome.ok = false;
        outcome.failed.push_back(id);
    };
    for (const auto &id : duplicate_ids) {
        packages.erase(id);
        mark_attempt(id, {});
        fail(id, "duplicate package ID");
    }
    // Successful providers last for the VM's lifetime, across mod batches.
    A()._lua_pushnil(L);
    while (A()._lua_next(L, attempts)) {
        const int provided = A()._lua_gettop(L);
        A()._lua_pushnil(L);
        while (A()._lua_next(L, provided)) {
            native_ids.emplace(A()._lua_tostring(L, -2));
            A()._lua_pop(L, 1);
        }
        A()._lua_pop(L, 1);
    }
    std::vector<ServiceGraphEntry> entries;
    for (const auto &[id, package] : packages) {
        entries.push_back({id, &package.info.lua_services_provided,
                            &package.info.lua_services_required});
    }
    const auto order = order_service_entries(entries, native_ids);
    for (const auto &[id, detail] : order.conflicts) {
        mark_attempt(id, {});
        fail(id, detail);
    }
    for (const auto &id : order.blocked) {
        mark_attempt(id, {});
        fail(id, "service dependency cycle or blocked by cycle");
    }
    for (const auto &id : order.ready) {
        mark_attempt(id, {});
        const auto &package = packages.at(id);
        std::string detail;
        switch (run_lua_face(package, is_client, L, &detail)) {
        case PluginLuaFaceResult::Ran:
            mark_attempt(id, package.info.lua_services_provided);
            outcome.loaded.push_back(id);
            std::fprintf(stderr, "[plugin] lua %s loaded\n", id.c_str());
            break;
        case PluginLuaFaceResult::Skipped:
            outcome.skipped.push_back(id);
            std::fprintf(stderr, "[plugin] lua %s skipped: %s\n", id.c_str(), detail.c_str());
            break;
        case PluginLuaFaceResult::Failed:
            fail(id, detail);
            break;
        }
    }
    A()._lua_pop(L, 1); // attempts
}

} // namespace

void plugin_state_open(lua_State *L) {
    if (state_id(L) == 0) {
        state_set_integer(L, "state_id", ++g_next_state_id);
    }
    A()._lua_newtable(L);
    ds::core_vm::apply_game_injector_exports(L, A()._lua_gettop(L));
    state_set_value(L, "native_exports");
}

int dispatch_after_lua_bridge(lua_State *L) {
    A()._luaL_checktype(L, 1, LUA_TTABLE);
    std::fprintf(stderr, "[plugin] state id=%u bridge\n", state_id(L));
    std::fflush(stderr);
    A()._lua_newtable(L);
    A()._lua_pushboolean(L, 1);
    A()._lua_setfield(L, -2, "ok");
    return 1;
}

int get_native_plugin_service(lua_State *L) {
    const char *id = A()._luaL_checkstring(L, 1);
    if (!state_get_value(L, "native_exports")) {
        return 0;
    }
    A()._lua_pushstring(L, id);
    A()._lua_rawget(L, -2);
    return 1;
}

int dispatch_plugin_modmain(lua_State *L) {
    std::fprintf(stderr, "[plugin] state id=%u modmain\n", state_id(L));
    std::fflush(stderr);
    A()._lua_settop(L, 2);
    if (!A()._lua_isnoneornil(L, 1)) {
        A()._luaL_checktype(L, 1, LUA_TTABLE);
        if (const char *trace = std::getenv("DS_LUAJIT_PLUGIN_TRACE");
            trace != nullptr && trace[0] == '1') {
            std::fprintf(stderr, "[plugin] trace modmain owner_envs=%d\n",
                         static_cast<int>(A()._lua_objlen(L, 1)));
        }
    }
    if (!A()._lua_isnoneornil(L, 2)) {
        // Built-in Lua entries use the installer as their owner.
        A()._luaL_checktype(L, 2, LUA_TTABLE);
    }
    A()._lua_pushvalue(L, 1);
    state_set_value(L, "owner_envs");
    A()._lua_pushvalue(L, 2);
    state_set_value(L, "installer_env");
    DispatchOutcome outcome;
    run_service_lua_plugins(L, outcome);
    A()._lua_newtable(L);
    int index = 1;
    for (const auto &id : outcome.loaded) {
        A()._lua_pushlstring(L, id.data(), id.size());
        A()._lua_rawseti(L, -2, index++);
    }
    A()._lua_pushboolean(L, outcome.ok ? 1 : 0);
    A()._lua_setfield(L, -2, "ok");
    return 1;
}

} // namespace ds::core_vm::detail
