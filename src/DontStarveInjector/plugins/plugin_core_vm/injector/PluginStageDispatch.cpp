// PluginStageDispatch.cpp — the C++ side of the state-phase dispatch.
//
// The plan (packages, order, gates, per-owner configuration) lives in the Injector's
// PluginHost. What only core.vm can do is run it inside a live lua_State: mount the
// per-state hooks, replay Mod/plugins/package_load.lua for each Lua face, and append
// the exports modules publish later to the table this state already holds.
#include "PluginStageDispatch.hpp"

#include "GameInjectorApply.hpp"
#include "GameLua.hpp"
#include "PluginPackageLoader.c" // generated from Mod/plugins/package_load.lua

#include "core/ExternalPluginAdmission.hpp"
#include "core/ExternalPluginDiscovery.hpp"
#include "core/PluginPath.hpp"
#include "util/PathText.hpp"

#include <spdlog/spdlog.h>
#include <zlib.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace ds::core_vm::detail {
namespace {

LuaApis &A() {
    return GetGameLuaContext().api;
}

std::mutex g_mu;

struct StateRecord {
    std::uint64_t token = 0;
    // Monotonic per-process id: the harness pairs a state's bridge and modmain logs with
    // the same id, and the token is not printable as a stable small number on its own.
    std::uint32_t id = 0;
};
std::unordered_map<lua_State *, StateRecord> g_states;
std::uint32_t g_next_state_id = 0;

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

// --- per-state table (plain registry, one entry per lua_State) -----------------
//
// The state's plan bookkeeping lives in a table stored under a lightuserdata key in
// the ordinary registry: it dies with the state, needs no VM-specific root push, and
// is reachable from the framework event, modmain and the runner alike. The two
// injector tables are copied into it once (they are the private root's own objects).

char kStateKey = 'P';


void push_state(lua_State *L, bool create) {
    A()._lua_pushlightuserdata(L, &kStateKey);
    A()._lua_rawget(L, LUA_REGISTRYINDEX);
    if (A()._lua_istable(L, -1)) {
        return;
    }
    A()._lua_pop(L, 1);
    if (!create) {
        A()._lua_pushnil(L);
        return;
    }
    A()._lua_newtable(L);
    A()._lua_pushlightuserdata(L, &kStateKey);
    A()._lua_pushvalue(L, -2);
    A()._lua_rawset(L, LUA_REGISTRYINDEX);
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

// Copies a private-root field into the state table (used once, at state open).
void copy_root_field_into_state(lua_State *L, const char *field) {
    GetGameLuaContext()->push_private_root(L);
    if (!A()._lua_istable(L, -1)) {
        A()._lua_pop(L, 1);
        return;
    }
    A()._lua_pushstring(L, field);
    A()._lua_rawget(L, -2);
    A()._lua_remove(L, -2);
    if (A()._lua_isnoneornil(L, -1)) {
        A()._lua_pop(L, 1);
        return;
    }
    state_set_value(L, field);
}

bool world_is_mastersim(lua_State *L) {
    A()._lua_getglobal(L, "TheWorld");
    if (!A()._lua_istable(L, -1)) {
        A()._lua_pop(L, 1);
        return false; // no world yet reads false, exactly like the Lua host did
    }
    A()._lua_getfield(L, -1, "ismastersim");
    const bool master = A()._lua_toboolean(L, -1) != 0;
    A()._lua_pop(L, 2);
    return master;
}

bool state_is_luajit() {
    const auto type = GetGameLuaContext().luaType;
    return type == GameLuaType::jit || type == GameLuaType::jit_gen;
}

// --- package file reads -------------------------------------------------------

bool read_builtin_file(const ReadSpec &spec, const std::string &relpath, std::string *bytes,
                       std::string *reason) {
    const auto root = ds::util::path_from_utf8(spec.root);
    const auto candidate = root / ds::util::path_from_utf8(relpath);
    if (!ds::plugin::path_under_root(root, candidate)) {
        *reason = "outside_root";
        return false;
    }
    std::ifstream in(candidate, std::ios::binary);
    if (!in) {
        *reason = "open_failed";
        return false;
    }
    bytes->assign(std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{});
    if (in.bad()) {
        *reason = "read_failed";
        return false;
    }
    return true;
}

bool read_package_file(const ReadSpec &spec, const std::string &relpath, std::string *bytes,
                       std::string *reason) {
    if (!spec.external) {
        return read_builtin_file(spec, relpath, bytes, reason);
    }
    // External packs re-check the reviewed root identity on every read: a root that was
    // swapped after admission cannot feed the Lua face different bytes.
    const auto read = ds::plugin::external_pack_read_file(
        ds::util::path_from_utf8(spec.root), relpath, kReadMaxBytes, &spec.root_id);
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
        spdlog::error("[plugin] package loader load: {}", A()._lua_tostring(L, -1) ?: "?");
        A()._lua_pop(L, 1);
        return false;
    }
    if (A()._lua_pcall(L, 0, 1, 0) != 0) {
        spdlog::error("[plugin] package loader run: {}", A()._lua_tostring(L, -1) ?: "?");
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

std::size_t read_spec_index(const ds::plugin::PluginLuaEntryRequest &request) {
    ReadSpec spec;
    spec.external = request.external;
    spec.root = request.root != nullptr ? ds::util::path_to_utf8_generic(*request.root) : "";
    while (!spec.root.empty() && (spec.root.back() == '/' || spec.root.back() == '\\')) {
        spec.root.pop_back();
    }
    if (request.root_id != nullptr) {
        spec.root_id = *request.root_id;
    }
    spec.modname = std::string{request.owner_modname};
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

const char *phase_name(ds::plugin::PluginPhase phase) {
    return ds::plugin::plugin_phase_name(phase);
}

// Pushes root.GameInjector / root.GameLuaInjector (nil when absent is fine: the Lua
// side treats nil as "no grant").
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

std::uint64_t token_of(lua_State *L) {
    std::lock_guard lock(g_mu);
    const auto it = g_states.find(L);
    return it == g_states.end() ? 0 : it->second.token;
}

// Appends every export this state has not applied yet to root.GameInjector and
// remembers the new count (so a module that commits later becomes visible).
void append_new_exports(lua_State *L) {
    if (!state_get_value(L, "GameInjector")) {
        return;
    }
    if (A()._lua_istable(L, -1)) {
        const int table = A()._lua_gettop(L);
        const auto applied = static_cast<std::size_t>(state_get_integer(L, "exports_applied"));
        const auto now = ds::core_vm::apply_game_injector_exports_from(L, table, applied);
        if (now != applied) {
            state_set_integer(L, "exports_applied", static_cast<lua_Integer>(now));
        }
    }
    A()._lua_pop(L, 1);
}

DispatchOutcome run_stage(lua_State *L, ds::plugin::PluginPhase phase) {
    DispatchOutcome outcome;
    if (plugin_host() == nullptr) {
        std::fprintf(stderr, "[plugin] dispatch without a host (phase=%s)\n", phase_name(phase));
        outcome.ok = false;
        return outcome;
    }
    const std::uint64_t token = token_of(L);
    if (token == 0) {
        std::fprintf(stderr, "[plugin] dispatch without a registry token (phase=%s)\n",
                     phase_name(phase));
        outcome.ok = false;
        return outcome;
    }
    append_new_exports(L);

    ds::plugin::PluginStateFacts facts;
    facts.has_luajit = state_is_luajit();
    facts.is_mastersim = world_is_mastersim(L);
    const auto result = plugin_host()->dispatch_lua_phase(phase, L, token, facts);
    if (const char *trace = std::getenv("DS_LUAJIT_PLUGIN_TRACE"); trace != nullptr && trace[0] == '1') {
        for (const auto &id : plugin_host()->order()) {
            const auto status = plugin_host()->registry_status(token, id, phase);
            std::fprintf(stderr, "[plugin] trace phase=%s id=%s status=%d\n", phase_name(phase),
                         id.c_str(), static_cast<int>(status));
        }
    }
    outcome.ok = result.ok;
    outcome.loaded = result.loaded_order;
    // Per-registry outcomes (a state sees its own results, never another's).
    for (const auto &id : plugin_host()->order()) {
        switch (plugin_host()->registry_status(token, id, phase)) {
        case ds::plugin::PluginStatus::Failed:
            outcome.failed.push_back(id);
            break;
        case ds::plugin::PluginStatus::Disabled:
            outcome.skipped.push_back(id);
            break;
        case ds::plugin::PluginStatus::Loaded:
        case ds::plugin::PluginStatus::Registered:
        default:
            break;
        }
    }
    append_new_exports(L);
    return outcome;
}

// --- the host's Lua-face runner ----------------------------------------------

} // namespace

ds::plugin::PluginLuaFaceResult run_lua_face(const ds::plugin::PluginLuaEntryRequest &request,
                                             lua_State *L, std::string *error) {
    if (L == nullptr || request.info == nullptr || request.ctx == nullptr) {
        *error = "invalid_request";
        return ds::plugin::PluginLuaFaceResult::Failed;
    }
    // A package activated earlier in this phase may have committed exports; they must
    // be on the table this state already holds before any face can consume them.
    append_new_exports(L);
    if (!push_loader(L)) {
        *error = "package_loader_unavailable";
        return ds::plugin::PluginLuaFaceResult::Failed;
    }
    const int loader = A()._lua_gettop(L);
    A()._lua_getfield(L, loader, "run_lua_face");
    if (!A()._lua_isfunction(L, -1)) {
        A()._lua_pop(L, 2);
        *error = "run_lua_face_missing";
        return ds::plugin::PluginLuaFaceResult::Failed;
    }
    const int fn = A()._lua_gettop(L);

    // descriptor --------------------------------------------------------------
    const auto spec_index = read_spec_index(request);
    A()._lua_newtable(L);
    const int descriptor = A()._lua_gettop(L);
    auto set_string = [&](const char *key, const std::string &value) {
        A()._lua_pushlstring(L, value.data(), value.size());
        A()._lua_setfield(L, descriptor, key);
    };
    set_string("id", std::string{request.id});
    set_string("plugin_id", request.info->plugin_id);
    set_string("stem", std::string{request.id});
    set_string("modname", std::string{request.owner_modname});
    set_string("root", request.root != nullptr ? ds::util::path_to_utf8_generic(*request.root) : "");
    set_string("entry_file", request.lua_entry != nullptr && !request.lua_entry->empty()
                                 ? ds::util::path_to_utf8_generic(request.lua_entry->filename())
                                 : std::string{"modmain.lua"});
    set_string("phase", phase_name(request.phase));
    A()._lua_pushboolean(L, request.external ? 1 : 0);
    A()._lua_setfield(L, descriptor, "external");
    A()._lua_pushboolean(L, request.ctx->is_client ? 1 : 0);
    A()._lua_setfield(L, descriptor, "is_client");
    A()._lua_pushboolean(L, request.ctx->is_windows ? 1 : 0);
    A()._lua_setfield(L, descriptor, "is_windows");
    A()._lua_pushboolean(L, request.ctx->has_luajit ? 1 : 0);
    A()._lua_setfield(L, descriptor, "has_luajit");
    A()._lua_pushboolean(L, request.ctx->is_mastersim ? 1 : 0);
    A()._lua_setfield(L, descriptor, "is_mastersim");
    const bool has_predicates = request.info->has_when || request.info->has_can_load;
    A()._lua_pushboolean(L, has_predicates ? 1 : 0);
    A()._lua_setfield(L, descriptor, "has_predicates");
    if (has_predicates && !request.info->source_bytes.empty()) {
        set_string("source", request.info->source_bytes);
    }
    // config: the owner's frozen view (false values preserved).
    A()._lua_newtable(L);
    if (request.config != nullptr) {
        for (const auto &[key, value] : *request.config) {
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
    }
    A()._lua_setfield(L, descriptor, "config");

    // api ---------------------------------------------------------------------
    A()._lua_newtable(L);
    const int api = A()._lua_gettop(L);
    push_state_field_or_nil(L, "GameInjector");
    A()._lua_setfield(L, api, "injector");
    push_state_field_or_nil(L, "GameLuaInjector");
    A()._lua_setfield(L, api, "game_lua_injector");
    push_state_field_or_nil(L, "hooks");
    A()._lua_setfield(L, api, "hooks");
    A()._lua_getglobal(L, "print");
    A()._lua_setfield(L, api, "print");
    A()._lua_pushinteger(L, static_cast<lua_Integer>(spec_index));
    A()._lua_pushcclosure(L, &read_closure, 1);
    A()._lua_setfield(L, api, "read");

    // parent env --------------------------------------------------------------
    bool have_parent = false;
    if (request.phase == ds::plugin::PluginPhase::AfterLuaBridge) {
        have_parent = state_get_value(L, "bridge_env");
    } else if (request.external && !request.owner_modname.empty()) {
        if (state_get_value(L, "owner_envs")) {
            A()._lua_getfield(L, -1, std::string{request.owner_modname}.c_str());
            A()._lua_remove(L, -2);
            have_parent = !A()._lua_isnoneornil(L, -1);
            if (!have_parent) {
                A()._lua_pop(L, 1);
            }
        }
    } else {
        // A built-in package's state face runs in this state's installer env (its `require`
        // overlay, MODROOT and deferred hooks live there); the framework env is the fallback
        // for a state whose installer env was never handed over.
        have_parent = state_get_value(L, "installer_env");
        if (!have_parent) {
            have_parent = state_get_value(L, "bridge_env");
        }
    }
    if (!have_parent) {
        A()._lua_settop(L, loader - 1);
        *error = request.external ? "owner_unavailable" : "no_parent_env";
        return ds::plugin::PluginLuaFaceResult::Failed;
    }
    const int parent = A()._lua_gettop(L);

    // call run_lua_face(descriptor, parent, api)
    A()._lua_pushvalue(L, fn);
    A()._lua_pushvalue(L, descriptor);
    A()._lua_pushvalue(L, parent);
    A()._lua_pushvalue(L, api);
    const int status = A()._lua_pcall(L, 3, 2, 0);
    ds::plugin::PluginLuaFaceResult result = ds::plugin::PluginLuaFaceResult::Failed;
    if (status != 0) {
        const char *message = A()._lua_tostring(L, -1);
        *error = message != nullptr ? message : "lua_error";
    } else if (A()._lua_isnoneornil(L, -2)) {
        const char *message = A()._lua_tostring(L, -1);
        *error = message != nullptr ? message : "runner_error";
    } else {
        const char *verdict = A()._lua_tostring(L, -2);
        if (verdict != nullptr && std::string_view{verdict} == "skipped") {
            result = ds::plugin::PluginLuaFaceResult::Skipped;
        } else {
            result = ds::plugin::PluginLuaFaceResult::Ran;
        }
    }
    A()._lua_settop(L, loader - 1);
    if (result == ds::plugin::PluginLuaFaceResult::Failed) {
        std::fprintf(stderr, "[plugin] face failed id=%.*s phase=%s err=%s\n",
                     static_cast<int>(request.id.size()), request.id.data(),
                     phase_name(request.phase), error->c_str());
    }
    return result;
}


void plugin_state_open(lua_State *L) {
    // luaL_openlibs may run more than once on one state; the registry identity is the
    // state's, so the second call reuses the token it already has.
    std::uint64_t token = 0;
    StateRecord record{};
    {
        std::lock_guard lock(g_mu);
        const auto it = g_states.find(L);
        if (it != g_states.end()) {
            token = it->second.token;
            record = it->second;
        } else {
            token = ds::plugin::PluginHost::allocate_registry_token();
            record = StateRecord{token, ++g_next_state_id};
            g_states[L] = record;
        }
    }
    state_set_integer(L, "token", static_cast<lua_Integer>(token));
    state_set_integer(L, "state_id", static_cast<lua_Integer>(record.id));
    // Everything already published is part of this state's table from the start.
    state_set_integer(L, "exports_applied", 0);
    state_set_integer(L, "token", static_cast<lua_Integer>(token));
    copy_root_field_into_state(L, "GameInjector");
    copy_root_field_into_state(L, "GameLuaInjector");
    append_new_exports(L);
}

void plugin_state_close(lua_State *L) {
    std::uint64_t token = 0;
    {
        std::lock_guard lock(g_mu);
        const auto it = g_states.find(L);
        if (it != g_states.end()) {
            token = it->second.token;
            g_states.erase(it);
        }
    }
    if (token != 0 && plugin_host() != nullptr) {
        plugin_host()->release_registry(token);
    }
}

int dispatch_after_lua_bridge(lua_State *L) {
    A()._luaL_checktype(L, 1, LUA_TTABLE);
    std::fprintf(stderr, "[plugin] state id=%u bridge\n", state_id(L));
    std::fflush(stderr);
    A()._lua_pushvalue(L, 1);
    state_set_value(L, "bridge_env");
    const auto outcome = run_stage(L, ds::plugin::PluginPhase::AfterLuaBridge);
    // (summary table: loaded ids)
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

int dispatch_plugin_modmain(lua_State *L) {
    std::fprintf(stderr, "[plugin] state id=%u modmain\n", state_id(L));
    std::fflush(stderr);
    if (!A()._lua_isnoneornil(L, 1)) {
        A()._luaL_checktype(L, 1, LUA_TTABLE);
        if (const char *trace = std::getenv("DS_LUAJIT_PLUGIN_TRACE");
            trace != nullptr && trace[0] == '1') {
            std::fprintf(stderr, "[plugin] trace modmain owner_envs=%d\n",
                         static_cast<int>(A()._lua_objlen(L, 1)));
        }
        A()._lua_pushvalue(L, 1);
        state_set_value(L, "owner_envs");
    }
    if (!A()._lua_isnoneornil(L, 2)) {
        // The installer env of this state: built-in packages run their Lua faces in it
        // (their `require`/package overlay and deferred hooks live there).
        A()._luaL_checktype(L, 2, LUA_TTABLE);
        A()._lua_pushvalue(L, 2);
        state_set_value(L, "installer_env");
    }
    if (!A()._lua_isnoneornil(L, 3)) {
        // Deferred engine hooks (AddGamePostInit & co) this mod's env provides.
        A()._luaL_checktype(L, 3, LUA_TTABLE);
        A()._lua_pushvalue(L, 3);
        state_set_value(L, "hooks");
    } else if (const char *trace = std::getenv("DS_LUAJIT_PLUGIN_TRACE");
               trace != nullptr && trace[0] == '1') {
        std::fprintf(stderr, "[plugin] trace modmain without owner_envs\n");
    }
    const auto outcome = run_stage(L, ds::plugin::PluginPhase::AfterModMain);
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

int dispatch_plugin_on_demand(lua_State *L) {
    if (plugin_host() == nullptr) {
        A()._lua_pushnil(L);
        A()._lua_pushstring(L, "no_host");
        return 2;
    }
    const std::uint64_t token = token_of(L);
    // OnDemand is only meaningful after this state ran AfterModMain.
    bool modmain_ran = false;
    for (const auto &id : plugin_host()->order()) {
        if (plugin_host()->registry_status(token, id, ds::plugin::PluginPhase::AfterModMain) !=
            ds::plugin::PluginStatus::Registered) {
            modmain_ran = true;
            break;
        }
    }
    if (!modmain_ran) {
        A()._lua_pushnil(L);
        A()._lua_pushstring(L, "after_mod_main_required");
        return 2;
    }
    const auto outcome = run_stage(L, ds::plugin::PluginPhase::OnDemand);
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
