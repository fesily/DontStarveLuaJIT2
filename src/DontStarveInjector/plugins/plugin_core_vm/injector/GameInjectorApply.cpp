#include "GameInjectorApply.hpp"
#include "GameLua.hpp"
#include "core/GameInjectorLuaRegistry.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

// NetSimStats layout must match plugin_network_sim (C ABI).
struct NetSimStats {
    bool     enabled;
    uint32_t delay_ms;
    uint32_t jitter_ms;
    uint32_t loss_pct;
    uint64_t packets_total;
    uint64_t packets_delayed;
    uint64_t packets_dropped;
    uint64_t packets_released;
    uint32_t queue_depth;
};

namespace {

using ds::plugin::GiType;
using ds::plugin::kGiMaxTypes;

LuaApis &A() {
    return GetGameLuaContext().api;
}

struct SigBlob {
    GiType types[kGiMaxTypes]{};
    uint8_t ntypes = 0;
    ds_plugin_invoke_fn invoke = nullptr;
};

void *up_fn(lua_State *L) {
    return A()._lua_touserdata(L, lua_upvalueindex(1));
}

const SigBlob *up_sig(lua_State *L) {
    return static_cast<const SigBlob *>(A()._lua_touserdata(L, lua_upvalueindex(2)));
}

using U64 = uint64_t;

static U64 read_arg(lua_State *L, int idx, GiType t, int *opt_storage) {
    switch (t) {
    case GiType::Bool:
        return A()._lua_toboolean(L, idx) ? 1 : 0;
    case GiType::I8:
        return static_cast<U64>(static_cast<int8_t>(A()._luaL_checkinteger(L, idx)));
    case GiType::I32:
        return static_cast<U64>(static_cast<int32_t>(A()._luaL_checkinteger(L, idx)));
    case GiType::U32:
        return static_cast<U64>(static_cast<uint32_t>(A()._luaL_checkinteger(L, idx)));
    case GiType::I64:
        return static_cast<U64>(static_cast<int64_t>(A()._luaL_checknumber(L, idx)));
    case GiType::F32: {
        float f = static_cast<float>(A()._luaL_checknumber(L, idx));
        U64 bits = 0;
        std::memcpy(&bits, &f, sizeof(f));
        return bits;
    }
    case GiType::F64: {
        double d = A()._luaL_checknumber(L, idx);
        U64 bits = 0;
        static_assert(sizeof(double) == sizeof(U64));
        std::memcpy(&bits, &d, sizeof(d));
        return bits;
    }
    case GiType::CString:
        return reinterpret_cast<U64>(A()._luaL_checkstring(L, idx));
    case GiType::LightUserdata:
        return reinterpret_cast<U64>(A()._lua_touserdata(L, idx));
    case GiType::OptI32:
        // Native ABI: const int* (null if nil). Storage must outlive call.
        if (A()._lua_isnoneornil(L, idx)) {
            return 0;
        }
        *opt_storage = static_cast<int>(A()._luaL_checkinteger(L, idx));
        return reinterpret_cast<U64>(opt_storage);
    case GiType::Void:
    case GiType::NetSimStats:
    case GiType::LuaCFunction:
    default:
        return 0;
    }
}

static int push_ret(lua_State *L, GiType ret, U64 r) {
    switch (ret) {
    case GiType::Void:
        return 0;
    case GiType::Bool:
        A()._lua_pushboolean(L, r ? 1 : 0);
        return 1;
    case GiType::I8:
        A()._lua_pushinteger(L, static_cast<lua_Integer>(static_cast<int8_t>(r)));
        return 1;
    case GiType::I32:
        A()._lua_pushinteger(L, static_cast<lua_Integer>(static_cast<int32_t>(r)));
        return 1;
    case GiType::U32:
        A()._lua_pushinteger(L, static_cast<lua_Integer>(static_cast<uint32_t>(r)));
        return 1;
    case GiType::I64:
        A()._lua_pushnumber(L, static_cast<double>(static_cast<int64_t>(r)));
        return 1;
    case GiType::F32: {
        float f = 0;
        std::memcpy(&f, &r, sizeof(f));
        A()._lua_pushnumber(L, static_cast<double>(f));
        return 1;
    }
    case GiType::F64: {
        double d = 0;
        std::memcpy(&d, &r, sizeof(d));
        A()._lua_pushnumber(L, d);
        return 1;
    }
    case GiType::CString: {
        const char *s = reinterpret_cast<const char *>(r);
        if (s) A()._lua_pushstring(L, s); else A()._lua_pushnil(L);
        return 1;
    }
    case GiType::LightUserdata: {
        void *p = reinterpret_cast<void *>(r);
        if (p) A()._lua_pushlightuserdata(L, p); else A()._lua_pushnil(L);
        return 1;
    }
    case GiType::NetSimStats: {
        const NetSimStats *s = reinterpret_cast<const NetSimStats *>(r);
        A()._lua_newtable(L);
        if (!s) return 1;
        auto seti = [&](const char *k, lua_Integer v) {
            A()._lua_pushinteger(L, v);
            A()._lua_setfield(L, -2, k);
        };
        A()._lua_pushboolean(L, s->enabled ? 1 : 0);
        A()._lua_setfield(L, -2, "enabled");
        seti("delay_ms", s->delay_ms);
        seti("jitter_ms", s->jitter_ms);
        seti("loss_pct", s->loss_pct);
        seti("packets_total", (lua_Integer)s->packets_total);
        seti("packets_delayed", (lua_Integer)s->packets_delayed);
        seti("packets_dropped", (lua_Integer)s->packets_dropped);
        seti("packets_released", (lua_Integer)s->packets_released);
        seti("queue_depth", (lua_Integer)s->queue_depth);
        return 1;
    }
    case GiType::OptI32:
    case GiType::LuaCFunction:
    default:
        return 0;
    }
}

static int generic_trampoline(lua_State *L) {
    void *fn = up_fn(L);
    const SigBlob *sig = up_sig(L);
    if (!fn || !sig || !sig->invoke || sig->ntypes < 1) {
        return 0;
    }
    const GiType ret = sig->types[0];
    const int argc = static_cast<int>(sig->ntypes) - 1;

    U64 args[kGiMaxTypes - 1]{};
    int opt_store[kGiMaxTypes - 1]{};
    for (int i = 0; i < argc; ++i) {
        args[i] = read_arg(L, i + 1, sig->types[static_cast<size_t>(i + 1)], &opt_store[i]);
    }
    U64 result = 0;
    sig->invoke(fn, args, &result);
    return push_ret(L, ret, result);
}

} // namespace

namespace ds::core_vm {

void apply_game_injector_exports(lua_State *L, int table_idx) {
    (void)apply_game_injector_exports_from(L, table_idx, 0);
}

std::size_t apply_game_injector_exports_from(lua_State *L, int table_idx, std::size_t start) {
    auto &api = GetGameLuaContext().api;
    table_idx = api._lua_absindex(L, table_idx);

    const int n = ds_copy_game_injector_exports(nullptr, 0);
    if (n <= 0) {
        return start;
    }
    std::vector<ds::plugin::GameInjectorExport> exports(static_cast<size_t>(n));
    ds_copy_game_injector_exports(exports.data(), n);

    for (std::size_t i = start; i < exports.size(); ++i) {
        const auto &e = exports[i];
        if (!e.name || !e.fn || e.ntypes < 1) {
            continue;
        }
        if (e.types[0] == GiType::LuaCFunction) {
            api._lua_pushcfunction(L, reinterpret_cast<lua_CFunction>(e.fn));
            api._lua_setfield(L, table_idx, e.name);
            continue;
        }
        if (!e.invoke) {
            continue;
        }
        api._lua_pushlightuserdata(L, e.fn);
        auto *blob = new (api._lua_newuserdata(L, sizeof(SigBlob))) SigBlob{};
        blob->ntypes = e.ntypes;
        blob->invoke = e.invoke;
        std::memcpy(blob->types, e.types, e.ntypes * sizeof(GiType));
        api._lua_pushcclosure(L, &generic_trampoline, 2);
        api._lua_setfield(L, table_idx, e.name);
    }
    return exports.size();
}

} // namespace ds::core_vm
