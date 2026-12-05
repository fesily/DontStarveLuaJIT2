#pragma once
#include "config/InjectorHostConfig.hpp"
#include "LuaApi.hpp"
#include "DontStarveSignature.hpp"
#include <string>
#include <vector>
#include <string_view>
#include <frida-gum.h>
#define LJ_DS_CHUNKNAME_MARKER 1
#include <lua.hpp>
#undef LJ_DS_CHUNKNAME_MARKER
#include "GameLuaType.hpp"
#include "LuaEvent.hpp"

class GameLuaContext;
/*
    this is a struct to hold all lua export functions
    so we can replace them with our own implementation
*/
struct LuaApis {
#define IMPORT_LUA_API(name) decltype(&name) _##name;

    LUA51_API_DEFINES(IMPORT_LUA_API);
    LUAJIT_API_DEFINES(IMPORT_LUA_API);
    LUAJIT_API_DEFINES_5_2(IMPORT_LUA_API);
    LUAJIT_API_DEFINES_5_3(IMPORT_LUA_API);
#undef IMPORT_LUA_API

    int _luaL_dostring(lua_State *L, const char *s) {
        return (_luaL_loadstring(L, s) || _lua_pcall(L, 0, 0, 0));
    }
    int _luaL_dostringex(lua_State *L, const char *s, const char *chunkname) {
        return (_luaL_loadbuffer(L, s, strlen(s), chunkname) || _lua_pcall(L, 0, 0, 0));
    }
    int _luaL_dofile(lua_State *L, const char *filename) {
        return (_luaL_loadfile(L, filename) || _lua_pcall(L, 0, 0, 0));
    }
    void _lua_getglobal(lua_State *L, const char *name) {
        _lua_getfield(L, LUA_GLOBALSINDEX, name);
    }
    bool _lua_istable(lua_State *L, int index) {
        return _lua_type(L, index) == LUA_TTABLE;
    }
    bool _lua_isfunction(lua_State *L, int index) {
        return _lua_type(L, index) == LUA_TFUNCTION;
    }
    const char *_lua_tostring(lua_State *L, int index) {
        return _lua_tolstring(L, index, nullptr);
    }
    void _lua_pop(lua_State *L, int n) {
        _lua_settop(L, -(n) -1);
    }
    void _lua_newtable(lua_State *L) {
        _lua_createtable(L, 0, 0);
    }
    void _lua_pushcfunction(lua_State *L, lua_CFunction f) {
        _lua_pushcclosure(L, f, 0);
    }
    const char *_luaL_checkstring(lua_State *L, int n) {
        return _luaL_checklstring(L, (n), NULL);
    }

    void _lua_setglobal(lua_State *L, const char *name) {
        _lua_setfield(L, LUA_GLOBALSINDEX, name);
    }

    const char *_luaL_optstring(lua_State *L, int n, const char *d) {
        return _luaL_optlstring(L, (n), (d), NULL);
    }
    void _luaL_getmetatable(lua_State *L, const char *name) {
        _lua_getfield(L, LUA_REGISTRYINDEX, name);
    }
    void _lua_pushliteral(lua_State *L, const char *s) {
        _lua_pushlstring(L, "", (sizeof(s) / sizeof(char)) - 1);
    }
    void _luaL_argcheck(lua_State *L, int cond, int numarg, const char *extramsg) {
        ((void) ((cond) || _luaL_argerror(L, (numarg), (extramsg))));
    }
    bool _lua_isnone(lua_State *L, int index) {
        return _lua_type(L, (index)) == LUA_TNONE;
    }
    bool _lua_isnoneornil(lua_State *L, int index) {
        return _lua_type(L, (index)) <= 0;
    }
    bool _lua_isnil(lua_State *L, int index) {
        return _lua_type(L, (index)) == LUA_TNIL;
    }
    int _lua_absindex(lua_State* L, int i) {
        if (i < 0 && i > LUA_REGISTRYINDEX)
            i += _lua_gettop(L) + 1;
        return i;
    }

    // Pushes this context's private root. A broken invariant terminates the process; Lua never
    // observes a partial root.
    void push_private_root(lua_State *L) {
        if (_push_private_root) {
            _push_private_root(*this, L);
        }
    }
    void push_game_injector(lua_State *L) {
        if (_push_game_injector) {
            _push_game_injector(*this, L);
        }
    }
    // Installs the private-root callbacks that use `context`'s registry. GameLuaContext's
    // constructor calls it; a host that reuses an existing LuaApis copy can call it again.
    void BindApiHooks(GameLuaContext &context);
protected:
    friend class GameLuaContext;
    void (*_push_private_root)(LuaApis &api, lua_State *L) = nullptr;
    void (*_push_game_injector)(LuaApis &api, lua_State *L) = nullptr;
    GameLuaContext *parentContext = nullptr;
};

namespace ds::core_vm::detail {
class GameLuaPrivateRegistry;
}

class GameLuaContext {
public:
    // Functions currently replaced through the Gum interceptor for this context. Reverting
    // exactly this list is how a VM switch tears the previous VM's hooks down.
    std::vector<void *> replacedTargets;
    // Api fields this context replaced; pair = (field address, value before hooking).
    std::vector<std::pair<void **, void *>> apiFieldOriginals;
    // VM-identity anchors (lua_newstate): deliberately kept hooked across VM switches so the
    // engine never sees the native entry in the middle of a switch.
    std::vector<void *> anchorTargets;


protected:
    std::string sharedlibraryName;
    GumModule *LuaModule = nullptr;
public:
    GameLuaType luaType;
    lua_State *luaState = nullptr;
    LuaApis api;
    ds::core_vm::detail::GameLuaPrivateRegistry *privateRegistry = nullptr;

    LuaApis *operator->() {
        return &api;
    }

    void SetLibraryName(const char *name) {
        if (sharedlibraryName == name) {
            return;
        }
        sharedlibraryName = name;
        LuaModule = nullptr;
    }
    std::string GetLibraryName() const {
        return sharedlibraryName;
    }

protected:
    GameLuaContext(const char *shared_library_name, GameLuaType type)
        : sharedlibraryName(shared_library_name ? shared_library_name : ""), luaType(type) {
        api.BindApiHooks(*this);
    }
    virtual ~GameLuaContext() = default;
};

// Implemented by plugin_core_vm only (optional module).
GameLuaContext &GetGameLuaContext();

// Stable C ABI published as host service "ds_core_vm_get_game_lua_context"
// (see VmServices.hpp / ds_host_lookup_service). Do not hard-link or GetProcAddress peer DLL.
extern "C" GameLuaContext &ds_core_vm_get_game_lua_context();

void ReplaceLuaApi(GameLuaType type, const char *shared_library_name);
// Returns what ReinitializeCurrentVm reported: false when the VM could not be
// re-initialized (the module then stays on the engine VM).
bool ReplaceLuaModule(const std::string &mainPath, const Signatures &signatures,
                      const ListExports_t &exports, bool use_game_vm);
