#include "ExternalPackLuaExports.hpp"

#include "core/ExternalPluginAdmission.hpp"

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

// 0 means "this state never bound an admission table".
ds::plugin::ExternalPackStateToken state_token(lua_State *L) {
    const int top = lua_gettop(L);
    lua_getfield(L, LUA_REGISTRYINDEX, kExternalPackStateTokenKey);
    const ds::plugin::ExternalPackStateToken token =
        lua_type(L, -1) == LUA_TNUMBER
            ? static_cast<decltype(token)>(lua_tointeger(L, -1))
            : 0;
    lua_settop(L, top);
    return token;
}

} // namespace

int external_pack_root_export(lua_State *L) {
    if (lua_gettop(L) != 1 || lua_type(L, 1) != LUA_TSTRING) {
        lua_pushnil(L);
        lua_pushliteral(L, "bad_args");
        return 2;
    }
    std::size_t len = 0;
    const char *modname = lua_tolstring(L, 1, &len);
    const auto token = state_token(L);
    ds::plugin::ExternalPackView view;
    std::string reason;
    if (!ds::plugin::external_pack_state_lookup(token, std::string_view{modname, len}, &view,
                                                &reason)) {
        lua_pushnil(L);
        lua_pushlstring(L, reason.data(), reason.size());
        return 2;
    }
    lua_pushlstring(L, view.root.data(), view.root.size());
    lua_pushlstring(L, view.plugin_id.data(), view.plugin_id.size());
    lua_pushlstring(L, view.stem.data(), view.stem.size());
    lua_pushboolean(L, view.has_lua_face ? 1 : 0);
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
    const auto read = ds::plugin::external_pack_state_read(
        state_token(L), std::string_view{modname, mod_len}, std::string_view{relpath, rel_len});
    if (read.status != ds::plugin::PackFileStatus::Ok) {
        lua_pushnil(L);
        lua_pushlstring(L, read.reason.data(), read.reason.size());
        return 2;
    }
    lua_pushlstring(L, read.bytes.data(), read.bytes.size());
    return 1;
}

} // namespace ds::core_vm::detail
