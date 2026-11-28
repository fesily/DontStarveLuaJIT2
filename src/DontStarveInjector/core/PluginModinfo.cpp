#include "PluginModinfo.hpp"

#include "util/PathText.hpp"

#include <cstdio>
#include <cstring>
#include <cmath>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
}

namespace ds::plugin {
namespace {

constexpr std::size_t kSandboxMemoryBytes = 16u * 1024u * 1024u;
constexpr std::uint64_t kSandboxStepLimit = 2'000'000;
constexpr int kSandboxHookCount = 1000;

struct SandboxBudget {
    std::size_t remaining = kSandboxMemoryBytes;
    std::uint64_t steps = 0;
    std::uint64_t step_limit = kSandboxStepLimit;
};

void *sandbox_alloc(void *ud, void *ptr, std::size_t osize, std::size_t nsize) {
    auto *budget = static_cast<SandboxBudget *>(ud);
    if (nsize == 0) {
        if (ptr != nullptr) {
            budget->remaining += osize;
        }
        std::free(ptr);
        return nullptr;
    }
    const std::size_t grow = nsize > osize ? nsize - osize : 0;
    if (grow > budget->remaining) {
        return nullptr; // Lua raises "not enough memory".
    }
    void *next = std::realloc(ptr, nsize);
    if (next == nullptr) {
        return nullptr;
    }
    budget->remaining -= grow;
    if (osize > nsize) {
        budget->remaining += osize - nsize;
    }
    return next;
}

void sandbox_hook(lua_State *L, lua_Debug * /*ar*/) {
    void *ud = nullptr;
    (void)lua_getallocf(L, &ud);
    auto *budget = static_cast<SandboxBudget *>(ud);
    if (budget == nullptr) {
        return;
    }
    budget->steps += static_cast<std::uint64_t>(kSandboxHookCount);
    if (budget->steps > budget->step_limit) {
        // No pcall/xpcall is exposed to the chunk, so a script cannot swallow this.
        luaL_error(L, "instruction budget exceeded");
    }
}

int choose_translation_table(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    lua_rawgeti(L, 1, 1);
    return 1;
}

// Manifests build their option labels with `translate{ en = ..., zh = ... }`.
// The parser only ever needs the English text (the baked option table and the
// Lua host keep the localized views).
int translate_en(lua_State *L) {
    if (lua_type(L, 1) == LUA_TTABLE) {
        lua_pushliteral(L, "en");
        lua_rawget(L, 1);
        return 1;
    }
    lua_settop(L, 1);
    return 1;
}

// `AddSection(label, hover)` returns a section marker row; only the shape (a
// section_start row with no gate) is observable to the parser.
int add_section(lua_State *L) {
    lua_Integer counter = lua_tointeger(L, lua_upvalueindex(1)) + 1;
    lua_pushinteger(L, counter);
    lua_replace(L, lua_upvalueindex(1));

    lua_settop(L, 2); // label, hover (absent -> nil)
    lua_newtable(L);  // result (index 3)
    lua_pushliteral(L, "section_start");
    lua_pushboolean(L, 1);
    lua_rawset(L, 3);
    lua_pushliteral(L, "name");
    lua_pushfstring(L, "SECTION_%d", static_cast<int>(counter));
    lua_rawset(L, 3);
    lua_pushliteral(L, "label");
    lua_pushvalue(L, 1);
    lua_rawset(L, 3);
    lua_pushliteral(L, "hover");
    lua_pushvalue(L, 2);
    lua_rawset(L, 3);
    lua_newtable(L); // 4: options array
    lua_newtable(L); // 5: placeholder row
    lua_pushliteral(L, "description");
    lua_pushliteral(L, "");
    lua_rawset(L, 5);
    lua_pushliteral(L, "data");
    lua_pushliteral(L, "");
    lua_rawset(L, 5);
    lua_rawseti(L, 4, 1);
    lua_pushliteral(L, "options");
    lua_pushvalue(L, 4);
    lua_rawset(L, 3);
    lua_pushliteral(L, "default");
    lua_pushliteral(L, "");
    lua_rawset(L, 3);
    lua_settop(L, 3);
    return 1;
}

void push_toggle_table(lua_State *L) {
    lua_newtable(L); // 1: toggle
    for (int i = 0; i < 2; ++i) {
        lua_newtable(L);
        lua_pushliteral(L, "description");
        lua_pushstring(L, i == 0 ? "On" : "Off");
        lua_rawset(L, -3);
        lua_pushliteral(L, "data");
        lua_pushboolean(L, i == 0 ? 1 : 0);
        lua_rawset(L, -3);
        lua_rawseti(L, 1, i + 1);
    }
}

// Opens only the libraries whose pure helpers a DST manifest needs. Nothing is
// handed to the chunk yet: the chunk environment is a fresh table below.
void open_restricted_libs(lua_State *L) {
    // luaL_openlibs-style call: base takes an ignored string argument.
    lua_pushcfunction(L, luaopen_base);
    lua_pushliteral(L, "");
    lua_call(L, 1, 0);
    for (lua_CFunction opener : {luaopen_string, luaopen_table, luaopen_math}) {
        lua_pushcfunction(L, opener);
        lua_call(L, 0, 0);
    }
}

// Copies `libname` into the environment as a fresh table, optionally omitting
// one key (string.dump). The chunk then cannot reach the real global table.
bool copy_lib(lua_State *L, int env, const char *libname, const char *skip_key) {
    lua_getglobal(L, libname);
    if (lua_type(L, -1) != LUA_TTABLE) {
        lua_pop(L, 1);
        return false;
    }
    const int src = lua_gettop(L);
    lua_newtable(L);
    const int dst = lua_gettop(L);
    lua_pushnil(L);
    while (lua_next(L, src) != 0) {
        const char *key = lua_type(L, -2) == LUA_TSTRING ? lua_tostring(L, -2) : nullptr;
        if (key == nullptr || skip_key == nullptr || std::strcmp(key, skip_key) != 0) {
            lua_pushvalue(L, -2);
            lua_pushvalue(L, -2);
            lua_settable(L, dst);
        }
        lua_pop(L, 1);
    }
    lua_setfield(L, env, libname);
    lua_pop(L, 1);
    return true;
}

struct RestrictedChunk {
    lua_State *L = nullptr;
    SandboxBudget budget{};
    int env = 1;
    std::string error;
    bool ok = false;

    RestrictedChunk() = default;
    RestrictedChunk(const RestrictedChunk &) = delete;
    RestrictedChunk &operator=(const RestrictedChunk &) = delete;
    ~RestrictedChunk() {
        if (L != nullptr) {
            lua_close(L);
        }
    }
};

std::string_view strip_bom(std::string_view bytes) {
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB && static_cast<unsigned char>(bytes[2]) == 0xBF) {
        bytes.remove_prefix(3);
    }
    return bytes;
}

// A manifest helper table that only has to exist with the right shape: the
// parser reads the option rows' `host_gate` marker, never these payloads. The
// baked option table (tools/bake_plugin_options.lua) and the Lua host keep the
// real localized values.
void push_disable_by(lua_State *L, const char *option, bool values_table) {
    lua_newtable(L);
    lua_pushliteral(L, "option");
    lua_pushstring(L, option);
    lua_rawset(L, -3);
    if (values_table) {
        lua_pushliteral(L, "values");
        lua_newtable(L);
        lua_pushliteral(L, "lua51");
        lua_rawseti(L, -2, 1);
        lua_pushliteral(L, "game");
        lua_rawseti(L, -2, 2);
        lua_rawset(L, -3);
    } else {
        lua_pushliteral(L, "value");
        lua_pushboolean(L, 1);
        lua_rawset(L, -3);
    }
    lua_pushliteral(L, "reason");
    lua_pushliteral(L, "");
    lua_rawset(L, -3);
}

// Compiles and runs `bytes` inside the sandbox. On success `chunk.env` is the
// environment table and the chunk's return value sits at stack index 2.
bool run_restricted(RestrictedChunk &chunk, std::string_view raw_bytes, const std::string &chunk_name,
                    const std::string &folder_name) {
    const std::string_view bytes = strip_bom(raw_bytes);
    // Any bytecode (PUC "\x1bLua", LuaJIT "\x1bLJ", ...) is refused: a manifest
    // must be readable source.
    if (!bytes.empty() && static_cast<unsigned char>(bytes[0]) == 0x1B) {
        chunk.error = "binary_chunk";
        return false;
    }
    if (bytes.size() > kPluginModinfoMaxBytes) {
        chunk.error = "too_large";
        return false;
    }

    chunk.L = lua_newstate(&sandbox_alloc, &chunk.budget);
    if (chunk.L == nullptr) {
        chunk.error = "sandbox_alloc";
        return false;
    }
    lua_State *L = chunk.L;

    open_restricted_libs(L);

    lua_newtable(L); // index 1: chunk environment
    for (const char *name : {"tostring", "tonumber", "type", "ipairs", "pairs", "next", "select",
                             "unpack"}) {
        lua_getglobal(L, name);
        lua_setfield(L, chunk.env, name);
    }
    if (!copy_lib(L, chunk.env, "string", "dump") || !copy_lib(L, chunk.env, "table", nullptr) ||
        !copy_lib(L, chunk.env, "math", nullptr)) {
        chunk.error = "sandbox_libs";
        return false;
    }
    lua_pushlstring(L, folder_name.data(), folder_name.size());
    lua_setfield(L, chunk.env, "folder_name");
    lua_pushliteral(L, "");
    lua_setfield(L, chunk.env, "locale");
    lua_pushcfunction(L, &choose_translation_table);
    lua_setfield(L, chunk.env, "ChooseTranslationTable");
    lua_pushcfunction(L, &translate_en);
    lua_setfield(L, chunk.env, "translate");
    push_toggle_table(L);
    lua_setfield(L, chunk.env, "toggle");
    lua_pushinteger(L, 0);
    lua_pushcclosure(L, &add_section, 1);
    lua_setfield(L, chunk.env, "AddSection");
    push_disable_by(L, "EnabledGenGC", false);
    lua_setfield(L, chunk.env, "disable_by_gen_gc");
    push_disable_by(L, "LuaVmType", true);
    lua_setfield(L, chunk.env, "disable_by_lua51");
    // No platform: the platform-specific helpers resolve to false exactly like
    // the Lua loader's `platform_info and ... or false`.
    lua_pushboolean(L, 0);
    lua_setfield(L, chunk.env, "disable_by_non_win");
    lua_pushboolean(L, 0);
    lua_setfield(L, chunk.env, "disable_by_non_x64");

    lua_sethook(L, &sandbox_hook, LUA_MASKCOUNT, kSandboxHookCount);

    const int load_status = luaL_loadbuffer(L, bytes.data(), bytes.size(), chunk_name.c_str());
    if (load_status != 0) {
        const char *message = lua_tostring(L, -1);
        chunk.error = std::string{"compile: "} + (message != nullptr ? message : "unknown");
        return false;
    }
    lua_pushvalue(L, chunk.env);
    lua_setfenv(L, -2);

    const int status = lua_pcall(L, 0, 1, 0);
    if (status != 0) {
        const char *message = lua_tostring(L, -1);
        chunk.error = std::string{"runtime: "} + (message != nullptr ? message : "unknown");
        return false;
    }
    chunk.ok = true;
    return true;
}

bool raw_field_bool(lua_State *L, int table, const char *key, bool *out) {
    lua_pushstring(L, key);
    lua_rawget(L, table);
    const bool present = lua_type(L, -1) == LUA_TBOOLEAN;
    if (present) {
        *out = lua_toboolean(L, -1) != 0;
    }
    lua_pop(L, 1);
    return present;
}

bool raw_field_string(lua_State *L, int table, const char *key, std::string *out,
                      bool *present_out = nullptr) {
    lua_pushstring(L, key);
    lua_rawget(L, table);
    const int type = lua_type(L, -1);
    if (present_out != nullptr) {
        *present_out = type != LUA_TNIL;
    }
    bool ok = false;
    if (type == LUA_TSTRING) {
        std::size_t len = 0;
        const char *text = lua_tolstring(L, -1, &len);
        out->assign(text, len);
        ok = true;
    }
    lua_pop(L, 1);
    return ok;
}

// Pushes `table[key]`; returns true when the field is a table (left on the stack).
bool raw_field_table(lua_State *L, int table, const char *key) {
    lua_pushstring(L, key);
    lua_rawget(L, table);
    if (lua_type(L, -1) == LUA_TTABLE) {
        return true;
    }
    lua_pop(L, 1);
    return false;
}

bool valid_utf8(std::string_view text) {
    std::size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t extra = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
        } else {
            return false;
        }
        if (i + extra >= text.size()) {
            return false;
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            const unsigned char cc = static_cast<unsigned char>(text[i + k]);
            if ((cc & 0xC0) != 0x80) {
                return false;
            }
        }
        i += extra + 1;
    }
    return true;
}

bool entry_enabled(lua_State *L, int entry, EnabledEntryFilter filter) {
    bool enabled = false;
    if (!raw_field_bool(L, entry, "enabled", &enabled) || !enabled) {
        return false;
    }
    if (filter == EnabledEntryFilter::ClientIndexEntry) {
        for (const char *flag : {"temp_disabled", "disabled_bad", "disabled_incompatible_with_mode"}) {
            bool set = false;
            if (raw_field_bool(L, entry, flag, &set) && set) {
                return false;
            }
        }
    }
    return true;
}

// --- native = { ... } projection -------------------------------------------

std::string join_path(const char *prefix, const char *field) {
    return prefix == nullptr || prefix[0] == '\0' ? std::string{field}
                                                   : std::string{prefix} + "." + field;
}

// Dense array of strings (no holes, no non-sequence keys).
bool read_string_array(lua_State *L, int table, const char *field, bool allow_empty,
                       std::vector<std::string> *out, std::string *error,
                       const char *prefix = nullptr) {
    lua_pushstring(L, field);
    lua_rawget(L, table);
    const int type = lua_type(L, -1);
    if (type == LUA_TNIL) {
        lua_pop(L, 1);
        return true;
    }
    if (type != LUA_TTABLE) {
        lua_pop(L, 1);
        *error = std::string{join_path(prefix, field)} + ": expected array of strings";
        return false;
    }
    const int arr = lua_gettop(L);
    const size_t len = lua_objlen(L, arr);
    std::vector<std::string> values;
    values.reserve(len);
    for (size_t i = 1; i <= len; ++i) {
        lua_rawgeti(L, arr, static_cast<int>(i));
        if (lua_type(L, -1) != LUA_TSTRING) {
            lua_pop(L, 2);
            *error = std::string{join_path(prefix, field)} + ": expected array of strings";
            return false;
        }
        std::size_t n = 0;
        const char *text = lua_tolstring(L, -1, &n);
        if (!allow_empty && n == 0) {
            lua_pop(L, 2);
            *error = std::string{join_path(prefix, field)} + ": empty string entry";
            return false;
        }
        values.emplace_back(text, n);
        lua_pop(L, 1);
    }
    // Reject holes / non-integer keys: the table must be a dense sequence.
    size_t seen = 0;
    lua_pushnil(L);
    while (lua_next(L, arr) != 0) {
        const bool numeric = lua_type(L, -2) == LUA_TNUMBER;
        const double index = numeric ? static_cast<double>(lua_tonumber(L, -2)) : -1.0;
        const bool in_range = numeric && index == static_cast<double>(static_cast<int>(index)) &&
                              index >= 1.0 && index <= static_cast<double>(len);
        lua_pop(L, 1);
        if (!in_range) {
            lua_pop(L, 1);
            *error = std::string{join_path(prefix, field)} + ": expected dense array of strings";
            return false;
        }
        ++seen;
    }
    lua_pop(L, 1); // array
    if (seen != len) {
        *error = std::string{join_path(prefix, field)} + ": expected dense array of strings";
        return false;
    }
    *out = std::move(values);
    return true;
}

// One pass over `configuration_options` produces both halves of the package's
// option contract:
//
//   * the host gate (a row with `host_gate = true|"all_of"` joins the all_of set,
//     `host_gate = "any_of"` the any_of set; section rows carry no gate; no rows ->
//     AlwaysOn), shared with the Lua host so "turn this option off" means the same
//     thing on both faces;
//   * the scalar projection: `name`, a bool/number/string `default`, and the
//     `options[].data` strings in declaration order as the allowed set. Non-string
//     `data` adds nothing here: the client keeps its numeric-index interpretation
//     for those rows.
//
// A gated row that has no scalar definition cannot be read by either host, so it is
// a manifest error instead of a silently always-on gate.
bool project_configuration_options(lua_State *L, int env, std::vector<OptionSchemaEntry> *schema,
                                   OptionRule *rule, std::string *error) {
    if (!raw_field_table(L, env, "configuration_options")) {
        return true; // no rows: AlwaysOn, no options
    }
    const int rows = lua_gettop(L);
    const size_t len = lua_objlen(L, rows);
    std::vector<std::string> all_of;
    std::vector<std::string> any_of;
    for (size_t i = 1; i <= len; ++i) {
        lua_rawgeti(L, rows, static_cast<int>(i));
        if (lua_type(L, -1) != LUA_TTABLE) {
            lua_pop(L, 1);
            continue;
        }
        const int row = lua_gettop(L);
        bool section = false;
        if (raw_field_bool(L, row, "section_start", &section) && section) {
            lua_pop(L, 1);
            continue;
        }
        std::string name;
        raw_field_string(L, row, "name", &name);

        OptionSchemaEntry entry;
        bool scalar = false;
        if (!name.empty()) {
            lua_pushliteral(L, "default");
            lua_rawget(L, row);
            switch (lua_type(L, -1)) {
            case LUA_TBOOLEAN:
                entry.type = ConfigValueType::Bool;
                entry.default_value = ConfigValue::boolean(lua_toboolean(L, -1) != 0);
                scalar = true;
                break;
            case LUA_TNUMBER:
                entry.type = ConfigValueType::Number;
                entry.default_value = ConfigValue::number(static_cast<double>(lua_tonumber(L, -1)));
                scalar = true;
                break;
            case LUA_TSTRING: {
                std::size_t size = 0;
                const char *text = lua_tolstring(L, -1, &size);
                entry.type = ConfigValueType::String;
                entry.default_value = ConfigValue::string(std::string(text, size));
                scalar = true;
                break;
            }
            default:
                break;
            }
            lua_pop(L, 1); // default
        }
        if (scalar && raw_field_table(L, row, "options")) {
            const int options = lua_gettop(L);
            const size_t count = lua_objlen(L, options);
            for (size_t k = 1; k <= count; ++k) {
                lua_rawgeti(L, options, static_cast<int>(k));
                if (lua_type(L, -1) == LUA_TTABLE) {
                    lua_pushliteral(L, "data");
                    lua_rawget(L, -2);
                    if (lua_type(L, -1) == LUA_TSTRING) {
                        std::size_t size = 0;
                        const char *text = lua_tolstring(L, -1, &size);
                        entry.allowed.emplace_back(text, size);
                    }
                    lua_pop(L, 1); // data
                }
                lua_pop(L, 1); // choice
            }
            lua_pop(L, 1); // options
        }

        lua_pushliteral(L, "host_gate");
        lua_rawget(L, row);
        const int gate = lua_gettop(L);
        if (!name.empty()) {
            bool gated = false;
            if (lua_type(L, gate) == LUA_TBOOLEAN) {
                if (lua_toboolean(L, gate) != 0) {
                    all_of.push_back(name);
                    gated = true;
                }
            } else if (lua_type(L, gate) == LUA_TSTRING) {
                const char *text = lua_tostring(L, gate);
                if (std::strcmp(text, "all_of") == 0) {
                    all_of.push_back(name);
                    gated = true;
                } else if (std::strcmp(text, "any_of") == 0) {
                    any_of.push_back(name);
                    gated = true;
                } else {
                    lua_pop(L, 3);
                    *error = std::string{"host_gate: unknown value '"} + text + "' on row '" +
                             name + "'";
                    return false;
                }
            }
            if (gated && !scalar) {
                lua_pop(L, 3);
                *error = "host_gate: row '" + name + "' has no scalar default";
                return false;
            }
        }
        lua_pop(L, 1); // gate

        if (scalar) {
            for (const auto &seen : *schema) {
                if (seen.key == name) {
                    lua_pop(L, 2);
                    *error = "configuration_options: duplicate option '" + name + "'";
                    return false;
                }
            }
            entry.key = name;
            schema->push_back(std::move(entry));
        }
        lua_pop(L, 1); // row
    }
    lua_pop(L, 1); // configuration_options
    if (!all_of.empty() && !any_of.empty()) {
        *error = "host_gate: all_of and any_of rows in one package";
        return false;
    }
    if (!any_of.empty()) {
        rule->kind = OptionRuleKind::AnyOf;
        rule->keys = std::move(any_of);
    } else if (!all_of.empty()) {
        rule->kind = OptionRuleKind::AllOf;
        rule->keys = std::move(all_of);
    }
    return true;
}

PluginPhase phase_from_name(std::string_view name) {
    if (name == "EarlyNative") {
        return PluginPhase::EarlyNative;
    }
    if (name == "AfterLuaBridge") {
        return PluginPhase::AfterLuaBridge;
    }
    if (name == "AfterModMain") {
        return PluginPhase::AfterModMain;
    }
    if (name == "OnDemand") {
        return PluginPhase::OnDemand;
    }
    return PluginPhase::None;
}

// `phases` is one list for both hosts. A bare name leaves the face to the package
// layout (resolve_phase_plan); a table entry states the faces explicitly:
//   { phase = "AfterLuaBridge", native = true, lua = true }
// A name no host implements is a typo, not a silent no-op, and one phase may not
// be declared twice.
bool read_phase_decls(lua_State *L, int env, std::vector<PluginPhaseDecl> *out,
                      std::string *error) {
    lua_pushliteral(L, "phases");
    lua_rawget(L, env);
    const int value = lua_gettop(L);
    std::vector<PluginPhaseDecl> decls;
    auto append = [&](PluginPhase phase, PluginFace faces) -> bool {
        for (const auto &decl : decls) {
            if (decl.phase == phase) {
                *error = std::string{"phases: duplicate phase '"} + plugin_phase_name(phase) + "'";
                return false;
            }
        }
        decls.push_back(PluginPhaseDecl{phase, faces});
        return true;
    };

    if (lua_type(L, value) == LUA_TSTRING) {
        const char *text = lua_tostring(L, value);
        const PluginPhase phase = phase_from_name(text);
        if (phase == PluginPhase::None) {
            lua_pop(L, 1);
            *error = std::string{"phases: unknown phase '"} + text + "'";
            return false;
        }
        (void)append(phase, PluginFace::Unspecified);
    } else if (lua_type(L, value) == LUA_TTABLE) {
        const size_t len = lua_objlen(L, value);
        if (len == 0) {
            lua_pop(L, 1);
            *error = "phases: empty phase list";
            return false;
        }
        for (size_t i = 1; i <= len; ++i) {
            lua_rawgeti(L, value, static_cast<int>(i));
            if (lua_type(L, -1) == LUA_TSTRING) {
                const char *text = lua_tostring(L, -1);
                const PluginPhase phase = phase_from_name(text);
                lua_pop(L, 1);
                if (phase == PluginPhase::None) {
                    lua_pop(L, 1);
                    *error = std::string{"phases: unknown phase '"} + text + "'";
                    return false;
                }
                if (!append(phase, PluginFace::Unspecified)) {
                    lua_pop(L, 1);
                    return false;
                }
                continue;
            }
            if (lua_type(L, -1) != LUA_TTABLE) {
                lua_pop(L, 2);
                *error = "phases: expected a phase name or { phase = ..., native/lua = ... }";
                return false;
            }
            const int entry = lua_gettop(L);
            std::string name;
            if (!raw_field_string(L, entry, "phase", &name) || name.empty()) {
                lua_pop(L, 2);
                *error = "phases: entry without a phase name";
                return false;
            }
            const PluginPhase phase = phase_from_name(name);
            if (phase == PluginPhase::None) {
                lua_pop(L, 2);
                *error = std::string{"phases: unknown phase '"} + name + "'";
                return false;
            }
            bool native_want = false;
            bool lua_want = false;
            (void)raw_field_bool(L, entry, "native", &native_want);
            (void)raw_field_bool(L, entry, "lua", &lua_want);
            lua_pop(L, 1); // entry
            if (!native_want && !lua_want) {
                lua_pop(L, 1);
                *error = "phases." + name + ": entry selects no face (native/lua)";
                return false;
            }
            const auto faces = static_cast<PluginFace>((native_want ? 1u : 0u) | (lua_want ? 2u : 0u));
            if (!append(phase, faces)) {
                lua_pop(L, 1);
                return false;
            }
        }
    } else if (lua_type(L, value) == LUA_TNIL) {
        lua_pop(L, 1);
        // Lua-host default: the state phase every package runs.
        out->assign(1, PluginPhaseDecl{PluginPhase::AfterModMain, PluginFace::Unspecified});
        return true;
    } else {
        lua_pop(L, 1);
        *error = "phases: expected a phase name or an array of phase entries";
        return false;
    }
    lua_pop(L, 1);
    *out = std::move(decls);
    return true;
}

// One finite priority for both faces; a package with a native face additionally
// has to be an integer (checked where the native projection is built).
bool read_priority(lua_State *L, int env, double *out, std::string *error) {
    lua_pushliteral(L, "priority");
    lua_rawget(L, env);
    const int type = lua_type(L, -1);
    if (type == LUA_TNIL) {
        lua_pop(L, 1);
        *out = 100.0;
        return true;
    }
    if (type != LUA_TNUMBER) {
        lua_pop(L, 1);
        *error = "priority: expected a number";
        return false;
    }
    const double value = static_cast<double>(lua_tonumber(L, -1));
    lua_pop(L, 1);
    if (!std::isfinite(value)) {
        *error = "priority: not a finite number";
        return false;
    }
    *out = value;
    return true;
}

// `when` / `can_load` are Lua predicates. The native side only validates their
// type and records their presence: the state-phase runner restores the closures
// from the manifest source in the game VM.
bool read_predicate_field(lua_State *L, int env, const char *field, bool *present,
                          std::string *error) {
    lua_pushstring(L, field);
    lua_rawget(L, env);
    const int type = lua_type(L, -1);
    lua_pop(L, 1);
    if (type == LUA_TNIL) {
        return true;
    }
    if (type != LUA_TFUNCTION) {
        *error = std::string{field} + ": expected a function";
        return false;
    }
    *present = true;
    return true;
}

// `requires` is the declarative gate both hosts evaluate: keys whose value must
// match the host's runtime role. Portable keys only (is_client, is_windows,
// has_luajit); a key a host cannot know is not offered here.
bool read_requires(lua_State *L, int env, PluginRequires *out, std::string *error) {
    if (!raw_field_table(L, env, "requires")) {
        return true;
    }
    const int table = lua_gettop(L);
    size_t seen = 0;
    lua_pushnil(L);
    while (lua_next(L, table) != 0) {
        const bool key_is_string = lua_type(L, -2) == LUA_TSTRING;
        const char *key = key_is_string ? lua_tostring(L, -2) : nullptr;
        if (key == nullptr) {
            lua_pop(L, 2);
            *error = "requires: keys must be strings";
            return false;
        }
        if (lua_type(L, -1) != LUA_TBOOLEAN) {
            lua_pop(L, 3);
            *error = std::string{"requires."} + key + ": expected a boolean";
            return false;
        }
        const bool want = lua_toboolean(L, -1) != 0;
        if (std::strcmp(key, "is_client") == 0) {
            out->is_client = want ? 1 : 0;
        } else if (std::strcmp(key, "is_windows") == 0) {
            out->is_windows = want ? 1 : 0;
        } else if (std::strcmp(key, "has_luajit") == 0) {
            out->has_luajit = want ? 1 : 0;
        } else if (std::strcmp(key, "is_mastersim") == 0) {
            out->is_mastersim = want ? 1 : 0;
        } else {
            lua_pop(L, 3);
            *error = std::string{"requires: unknown key '"} + key + "'";
            return false;
        }
        ++seen;
        lua_pop(L, 1);
    }
    lua_pop(L, 1); // table
    if (seen == 0) {
        *error = "requires: empty table";
        return false;
    }
    return true;
}

// Fills `man` for a package that ships a module. Everything the two hosts share
// (`phases`, `priority`, `support_reload`, `requires`, the gate rows, and the
// package id space of `depends`/`soft_depends`/`conflicts`) was read from the TOP
// LEVEL by the caller; `native` keeps only what has no Lua counterpart — the native
// id space of the dependency lists and the service requirements.
bool read_native_face(lua_State *L, int native_table, const PluginModinfo &info,
                      PluginManifest *man, std::string *error) {
    man->id = info.plugin_id;
    man->version = info.version;
    man->phases = declared_phase_mask(info);
    man->support_reload = info.support_reload;
    man->role = info.role;
    man->options = info.options;

    // One priority for both faces. A value the native host cannot order
    // (`2e53`, 1.5, ...) is a manifest error, not a silent 100.
    const int truncated = static_cast<int>(info.priority);
    if (static_cast<double>(truncated) != info.priority ||
        info.priority < static_cast<double>(std::numeric_limits<int>::min()) ||
        info.priority > static_cast<double>(std::numeric_limits<int>::max())) {
        *error = "priority: not an integer (a package with a module must be orderable)";
        return false;
    }
    man->priority = truncated;

    // The native id space of the dependency lists (the top-level lists name
    // packages; see PluginModinfo::depends).
    if (!read_string_array(L, native_table, "depends", false, &man->depends, error,
                           "native") ||
        !read_string_array(L, native_table, "soft_depends", false, &man->soft_depends, error,
                           "native") ||
        !read_string_array(L, native_table, "conflicts", false, &man->conflicts, error,
                           "native") ||
        !read_string_array(L, native_table, "requires_services", false, &man->requires_services,
                           error, "native") ||
        !read_string_array(L, native_table, "soft_requires_services", false,
                           &man->soft_requires_services, error, "native")) {
        return false;
    }
    return true;
}

} // namespace

PluginModinfo parse_plugin_modinfo_bytes(std::string_view bytes, std::string_view folder_name) {
    PluginModinfo out;
    RestrictedChunk chunk;
    if (!run_restricted(chunk, bytes, "@modinfo.lua", std::string{folder_name})) {
        out.parse_error = chunk.error;
        return out;
    }
    lua_State *L = chunk.L;
    bool marker = false;
    if (raw_field_bool(L, chunk.env, "luajit_plugin_pack", &marker) && marker) {
        out.luajit_plugin_pack = true;
    }
    (void)raw_field_bool(L, chunk.env, "client_only_mod", &out.client_only_mod);
    (void)raw_field_string(L, chunk.env, "plugin_id", &out.plugin_id);
    (void)raw_field_string(L, chunk.env, "version", &out.version);
    std::string stamp;
    if (raw_field_string(L, chunk.env, "plugin_build_config", &stamp) && !stamp.empty()) {
        out.build_config = stamp;
    }

    if (!read_string_array(L, chunk.env, "depends", false, &out.depends, &out.parse_error) ||
        !read_string_array(L, chunk.env, "soft_depends", false, &out.soft_depends,
                           &out.parse_error)) {
        return out;
    }

    const bool declares_native = raw_field_table(L, chunk.env, "native");
    const bool declares_identity =
        out.luajit_plugin_pack || !out.plugin_id.empty() || declares_native;
    if (declares_identity) {
        if (!plugin_id_is_safe(out.plugin_id)) {
            if (out.plugin_id.empty()) {
                out.parse_error = "plugin_id: missing";
            } else {
                out.parse_error = "plugin_id: unsafe";
            }
            if (declares_native) {
                lua_pop(L, 1);
            }
            return out;
        }
        if (out.version.empty()) {
            out.parse_error = "version: missing";
            if (declares_native) {
                lua_pop(L, 1);
            }
            return out;
        }
        // A package carries the whole shared projection: the id spaces, the phase
        // declarations, one priority, the gate rows and their scalar values, and the
        // predicates the state phases will run. Plain DST mods stop above.
        out.source_bytes.assign(strip_bom(bytes));
        if (!read_string_array(L, chunk.env, "conflicts", false, &out.conflicts,
                               &out.parse_error) ||
            !read_phase_decls(L, chunk.env, &out.phase_decls, &out.parse_error) ||
            !read_priority(L, chunk.env, &out.priority, &out.parse_error) ||
            !read_requires(L, chunk.env, &out.role, &out.parse_error) ||
            !project_configuration_options(L, chunk.env, &out.configuration, &out.options,
                                           &out.parse_error) ||
            !read_predicate_field(L, chunk.env, "when", &out.has_when, &out.parse_error) ||
            !read_predicate_field(L, chunk.env, "can_load", &out.has_can_load,
                                  &out.parse_error)) {
            if (declares_native) {
                lua_pop(L, 1);
            }
            return out;
        }
        bool reload = false;
        out.support_reload = raw_field_bool(L, chunk.env, "support_reload", &reload) && reload;
        // `is_mastersim` reads TheWorld, which only exists at a state phase: a
        // process-only package would carry a condition nothing ever evaluates.
        if (out.role.constrains_state_phase()) {
            bool state_phase = false;
            for (const auto &decl : out.phase_decls) {
                if (decl.phase != PluginPhase::EarlyNative) {
                    state_phase = true;
                    break;
                }
            }
            if (!state_phase) {
                out.parse_error = "requires.is_mastersim: no state phase evaluates it";
                if (declares_native) {
                    lua_pop(L, 1);
                }
                return out;
            }
        }
    }
    if (declares_native) {
        PluginManifest man;
        std::string parse_error;
        const bool ok = read_native_face(L, lua_gettop(L), out, &man, &parse_error);
        lua_pop(L, 1);
        if (!ok) {
            out.parse_error = parse_error;
            return out;
        }
        out.native = std::move(man);
    }

    out.ok = true;
    return out;
}

const char *plugin_phase_name(PluginPhase phase) {
    switch (phase) {
    case PluginPhase::EarlyNative:
        return "EarlyNative";
    case PluginPhase::AfterLuaBridge:
        return "AfterLuaBridge";
    case PluginPhase::AfterModMain:
        return "AfterModMain";
    case PluginPhase::OnDemand:
        return "OnDemand";
    case PluginPhase::None:
    default:
        return "None";
    }
}

bool resolve_phase_plan(PluginModinfo *info, bool has_lua_entry, bool has_module) {
    if (info == nullptr) {
        return false;
    }
    info->phase_plan.clear();
    info->native_pruned = false;
    info->plan_error.clear();
    if (!info->ok) {
        return false;
    }

    const bool declares_native = info->native.has_value();
    auto reject = [info](std::string message) {
        info->phase_plan.clear();
        info->plan_error = std::move(message);
        return false;
    };

    for (const auto &decl : info->phase_decls) {
        const char *name = plugin_phase_name(decl.phase);
        const bool explicit_faces = decl.faces != PluginFace::Unspecified;
        bool native = explicit_faces ? face_has(decl.faces, PluginFace::Native)
                                     : decl.phase == PluginPhase::EarlyNative;
        bool lua = explicit_faces && face_has(decl.faces, PluginFace::Lua);

        if (decl.phase == PluginPhase::EarlyNative) {
            // A process phase runs before any Lua state exists.
            if (lua || (explicit_faces && !native)) {
                return reject(std::string{"phases."} + name + ": no Lua face");
            }
        } else if (!explicit_faces) {
            // A bare name means "this package's face": the Lua entry when it has
            // one, the native module when that is all it ships.
            if (has_lua_entry) {
                lua = true;
            } else if (declares_native && has_module) {
                native = true;
            } else {
                return reject(std::string{"phases."} + name +
                              ": no executable face (no Lua entry, no module for this platform)");
            }
        }

        if (native && !declares_native) {
            return reject(std::string{"phases."} + name + ": native face without a native manifest");
        }
        if (lua && !has_lua_entry) {
            return reject(std::string{"phases."} + name + ": lua face without a Lua entry");
        }
        if (native && !has_module) {
            // Declared for this platform but the package ships no module here: the
            // native face is cut from the plan, the Lua faces still run.
            native = false;
            info->native_pruned = true;
        }
        if (!native && !lua) {
            continue; // a pruned native-only phase
        }
        info->phase_plan.push_back(PluginPhasePlan{decl.phase, native, lua});
    }

    if (declares_native && has_module && native_phase_mask(*info) == PluginPhase::None) {
        return reject("phases: a package with a module needs a native phase");
    }
    if (info->role.constrains_state_phase()) {
        bool state_phase = false;
        for (const auto &row : info->phase_plan) {
            if (row.phase != PluginPhase::EarlyNative && (row.native || row.lua)) {
                state_phase = true;
                break;
            }
        }
        if (!state_phase) {
            return reject("requires.is_mastersim: no state phase evaluates it");
        }
    }
    return true;
}

PluginModinfo parse_plugin_modinfo(const std::filesystem::path &modinfo_path) {
    PluginModinfo out;
    std::ifstream in(modinfo_path, std::ios::binary);
    if (!in) {
        out.parse_error = "open_failed";
        return out;
    }
    std::string content;
    content.reserve(4096);
    char buffer[16384];
    while (in && content.size() <= kPluginModinfoMaxBytes) {
        in.read(buffer, static_cast<std::streamsize>(sizeof(buffer)));
        content.append(buffer, static_cast<std::size_t>(in.gcount()));
    }
    if (content.size() > kPluginModinfoMaxBytes) {
        out.parse_error = "too_large";
        return out;
    }
    const auto folder = modinfo_path.parent_path().filename();
    return parse_plugin_modinfo_bytes(content, util::path_to_utf8(folder));
}

bool plugin_id_is_safe(std::string_view plugin_id) {
    if (plugin_id.empty() || plugin_id.size() > 96 || !valid_utf8(plugin_id)) {
        return false;
    }
    if (plugin_id.find("..") != std::string_view::npos) {
        return false;
    }
    for (const unsigned char c : plugin_id) {
        if (c <= 0x20 || c == 0x7F) {
            return false;
        }
        if (c == '/' || c == '\\' || c == ':') {
            return false;
        }
    }
    return true;
}

std::string external_pack_stem(std::string_view plugin_id) {
    std::string stem;
    stem.reserve(plugin_id.size());
    for (const unsigned char c : plugin_id) {
        const bool keep = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '_';
        stem.push_back(keep ? static_cast<char>(c) : '_');
    }
    return stem;
}

bool plugin_pack_trust_ok(const PluginModinfo &info) {
    return info.ok && info.luajit_plugin_pack && plugin_id_is_safe(info.plugin_id);
}

std::vector<std::string> parse_enabled_mod_table(std::string_view bytes, std::string_view chunk_name,
                                                 EnabledEntryFilter filter, std::string *error) {
    std::vector<std::string> out;
    RestrictedChunk chunk;
    if (!run_restricted(chunk, bytes, std::string{"@"} + std::string{chunk_name}, std::string{})) {
        if (error != nullptr) {
            *error = chunk.error;
        }
        return out;
    }
    lua_State *L = chunk.L;
    if (lua_type(L, 2) != LUA_TTABLE) {
        if (error != nullptr) {
            *error = "result_not_table";
        }
        return out;
    }
    int table = 2;
    // The client modindex wraps the per-mod entries in `known_mods`; a
    // modoverrides.lua returns them at the top level. Accept both shapes.
    if (filter == EnabledEntryFilter::ClientIndexEntry) {
        lua_getfield(L, table, "known_mods");
        if (lua_type(L, -1) == LUA_TTABLE) {
            table = lua_gettop(L);
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pushnil(L);
    while (lua_next(L, table) != 0) {
        if (lua_type(L, -2) == LUA_TSTRING) {
            std::size_t len = 0;
            const char *name = lua_tolstring(L, -2, &len);
            if (name != nullptr && lua_type(L, -1) == LUA_TTABLE &&
                entry_enabled(L, lua_gettop(L), filter)) {
                out.emplace_back(name, len);
            }
        }
        lua_pop(L, 1);
    }
    return out;
}

} // namespace ds::plugin
