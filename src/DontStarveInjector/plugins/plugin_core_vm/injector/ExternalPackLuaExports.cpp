#include "ExternalPackLuaExports.hpp"

#include "PluginHostRef.hpp"
#include "core/ExternalPackFs.hpp"
#include "core/PluginHost.hpp"
#include "util/PathText.hpp"

#include <string>
#include <string_view>

// Inside plugin_core_vm every Lua entry point resolves through the GameDbg_*
// API shim (GameLuaModule.cpp defines this remap before including lua.hpp). This
// TU is separate, so it must apply the same remap before its own lua.h include;
// otherwise the definitions would reference lua_* symbols the plugin does not
// link on Windows. The PUC 5.1 host test links real lua_* and skips the remap.
#if !defined(DS_PLUGIN_HOST_STATIC)
#  define lua_getfield GameDbg_lua_getfield
#  define lua_gettop GameDbg_lua_gettop
#  define lua_pushboolean GameDbg_lua_pushboolean
#  define lua_pushinteger GameDbg_lua_pushinteger
#  define lua_pushlstring GameDbg_lua_pushlstring
#  define lua_pushnil GameDbg_lua_pushnil
#  define lua_setfield GameDbg_lua_setfield
#  define lua_settop GameDbg_lua_settop
#  define lua_tointeger GameDbg_lua_tointeger
#  define lua_tolstring GameDbg_lua_tolstring
#  define lua_type GameDbg_lua_type
#endif
extern "C" {
#include "lua.h"
#include "lauxlib.h"
}

namespace ds::core_vm::detail {
namespace {

constexpr std::size_t kReadMaxBytes = 8u * 1024u * 1024u;

} // namespace

int external_pack_root_export(lua_State *L) {
    if (lua_gettop(L) != 1 || lua_type(L, 1) != LUA_TSTRING) {
        lua_pushnil(L);
        lua_pushliteral(L, "bad_args");
        return 2;
    }
    std::size_t len = 0;
    const char *modname = lua_tolstring(L, 1, &len);
    auto *host = plugin_host();
    const auto spec = host != nullptr ? host->package_for_owner(std::string_view{modname, len})
                                      : std::nullopt;
    if (!spec.has_value()) {
        lua_pushnil(L);
        lua_pushliteral(L, "not_admitted");
        return 2;
    }
    const auto root = ds::util::path_to_utf8_generic(spec->root);
    lua_pushlstring(L, root.data(), root.size());
    lua_pushlstring(L, spec->info.plugin_id.data(), spec->info.plugin_id.size());
    lua_pushlstring(L, spec->stem.data(), spec->stem.size());
    lua_pushboolean(L, !spec->lua_entry.empty() ? 1 : 0);
    return 4;
}

int pack_readfile_export(lua_State *L) {
    if (lua_gettop(L) != 2 || lua_type(L, 1) != LUA_TSTRING ||
        lua_type(L, 2) != LUA_TSTRING) {
        lua_pushnil(L);
        lua_pushliteral(L, "bad_args");
        return 2;
    }
    std::size_t mod_len = 0;
    std::size_t rel_len = 0;
    const char *modname = lua_tolstring(L, 1, &mod_len);
    const char *relpath = lua_tolstring(L, 2, &rel_len);
    auto *host = plugin_host();
    const auto spec = host != nullptr ? host->package_for_owner(std::string_view{modname, mod_len})
                                      : std::nullopt;
    if (!spec.has_value()) {
        lua_pushnil(L);
        lua_pushliteral(L, "not_admitted");
        return 2;
    }
    const std::string_view relative{relpath, rel_len};
    if (relative == "modinfo.lua") {
        // The reviewed bytes: a read never runs the manifest again and never picks up
        // a later change.
        lua_pushlstring(L, spec->modinfo_bytes.data(), spec->modinfo_bytes.size());
        return 1;
    }
    const auto read = ds::plugin::external_pack_read_file(spec->root, relative, kReadMaxBytes,
                                                         &spec->root_id);
    if (read.status != ds::plugin::PackFileStatus::Ok) {
        lua_pushnil(L);
        lua_pushlstring(L, read.reason.data(), read.reason.size());
        return 2;
    }
    lua_pushlstring(L, read.bytes.data(), read.bytes.size());
    return 1;
}

} // namespace ds::core_vm::detail
