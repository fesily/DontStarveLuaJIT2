#include "ExternalPluginModinfo.hpp"

#include "util/PathText.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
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

// Compiles and runs `bytes` inside the sandbox. On success `chunk.env` is the
// environment table and the chunk's return value sits at stack index 2.
bool run_restricted(RestrictedChunk &chunk, std::string_view raw_bytes, const std::string &chunk_name,
                    const std::string &folder_name) {
    const std::string_view bytes = strip_bom(raw_bytes);
    if (bytes.size() >= 4 && bytes.substr(0, 4) == std::string_view("\x1bLua", 4)) {
        chunk.error = "binary_chunk";
        return false;
    }
    if (bytes.size() > kExternalModinfoMaxBytes) {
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

bool table_bool(lua_State *L, int table, const char *key, bool *out) {
    lua_getfield(L, table, key);
    const bool present = lua_type(L, -1) == LUA_TBOOLEAN;
    if (present) {
        *out = lua_toboolean(L, -1) != 0;
    } else {
        *out = false;
    }
    lua_pop(L, 1);
    return present;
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
    if (!table_bool(L, entry, "enabled", &enabled) || !enabled) {
        return false;
    }
    if (filter == EnabledEntryFilter::ClientIndexEntry) {
        for (const char *flag : {"temp_disabled", "disabled_bad", "disabled_incompatible_with_mode"}) {
            bool set = false;
            if (table_bool(L, entry, flag, &set) && set) {
                return false;
            }
        }
    }
    return true;
}

} // namespace

ExternalPluginModinfo parse_external_plugin_modinfo_bytes(std::string_view bytes,
                                                          std::string_view folder_name) {
    ExternalPluginModinfo out;
    RestrictedChunk chunk;
    if (!run_restricted(chunk, bytes, "@modinfo.lua", std::string{folder_name})) {
        out.parse_error = chunk.error;
        return out;
    }
    lua_State *L = chunk.L;
    bool marker = false;
    if (table_bool(L, chunk.env, "luajit_plugin_pack", &marker) && marker) {
        out.luajit_plugin_pack = true;
    }
    (void)table_bool(L, chunk.env, "client_only_mod", &out.client_only_mod);

    lua_getfield(L, chunk.env, "plugin_id");
    if (lua_type(L, -1) == LUA_TSTRING) {
        std::size_t len = 0;
        const char *id = lua_tolstring(L, -1, &len);
        out.plugin_id.assign(id, len);
    }
    lua_pop(L, 1);

    out.ok = true;
    return out;
}

ExternalPluginModinfo parse_external_plugin_modinfo(const std::filesystem::path &modinfo_path) {
    ExternalPluginModinfo out;
    std::ifstream in(modinfo_path, std::ios::binary);
    if (!in) {
        out.parse_error = "open_failed";
        return out;
    }
    std::string content{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    const auto folder = modinfo_path.parent_path().filename();
    return parse_external_plugin_modinfo_bytes(content, util::path_to_utf8(folder));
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

bool external_plugin_trust_ok(const ExternalPluginModinfo &info) {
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
