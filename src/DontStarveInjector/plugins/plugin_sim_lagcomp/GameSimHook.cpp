#include "config/InjectorHostConfig.hpp"
#include "GameLua.hpp"
#include "SimLagCompSdk.hpp"
#include "plugins/plugin_core_vm/VmServices.hpp"

#include <cstdint>
#include <cmath>
#include <cstring>
#include <chrono>

// Entity layout and Lua userdata unwrap are provided by SimLagCompSdk.

static SimLagCompSdk::ISimLagComp *sim_lagcomp() {
    return SimLagCompSdk::GetSimLagComp();
}

struct Vec3 {
    float x = 0, y = 0, z = 0;
};

struct EntitySnapshot {
    Vec3   pos;
    Vec3   vel;
    Vec3   extrapolated;
    Vec3   saved_pos;
    double last_time = 0.0;
    float  half_rtt  = 0.0f;
    void*  entity    = nullptr;
    bool   valid     = false;
    bool   has_saved = false;
};

static int             g_max_slots = 0;
static EntitySnapshot* g_snapshots = nullptr;
static int             g_apply_depth = 0;

static double now_seconds() {
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

static constexpr float MAX_EXTRAP_DIST = 1.5f;

static void* UnwrapEntity(void* ud) {
    auto *api = sim_lagcomp();
    return api ? api->UnwrapEntity(ud) : nullptr;
}

DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_entity_get_raw_ptr(lua_State* L) {
    auto *ctx = ds::core_vm::TryGetGameLuaContext();
    if (!ctx) {
        // core.vm not loaded — no-op (cannot push via Lua API without context).
        return 0;
    }
    auto& api = ctx->api;
    if (api._lua_type(L, 1) != LUA_TUSERDATA) {
        api._lua_pushnil(L);
        return 1;
    }
    void* ud = api._lua_touserdata(L, 1);
    void* ent = UnwrapEntity(ud);
    if (ent) {
        api._lua_pushlightuserdata(L, ent);
    } else {
        api._lua_pushnil(L);
    }
    return 1;
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_lag_comp_init(int max_slots) {
    delete[] g_snapshots;
    g_max_slots = max_slots > 0 ? max_slots : 0;
    g_snapshots = g_max_slots > 0 ? new EntitySnapshot[g_max_slots]{} : nullptr;
    g_apply_depth = 0;
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_lag_comp_clear_slot(int slot) {
    if (g_snapshots && slot >= 0 && slot < g_max_slots) {
        std::memset(&g_snapshots[slot], 0, sizeof(EntitySnapshot));
    }
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_lag_comp_update_snapshot(
    void* entity_ptr, int slot, float half_rtt_s)
{
    auto *ent = entity_ptr;
    auto *api = sim_lagcomp();
    if (!ent || !api || !g_snapshots || slot < 0 || slot >= g_max_slots) return;

    float cx = 0.0f, cy = 0.0f, cz = 0.0f;
    api->ReadWorldPos(ent, &cx, &cy, &cz);

    auto& snap = g_snapshots[slot];
    const double now = now_seconds();

    if (snap.last_time > 0.0) {
        const double dt = now - snap.last_time;
        if (dt > 0.001) {
            snap.vel.x = (cx - snap.pos.x) / static_cast<float>(dt);
            snap.vel.z = (cz - snap.pos.z) / static_cast<float>(dt);
        }
    }
    snap.pos = {cx, cy, cz};
    snap.last_time = now;
    snap.half_rtt  = half_rtt_s;
    snap.entity    = ent;

    float ex = cx + snap.vel.x * half_rtt_s;
    float ez = cz + snap.vel.z * half_rtt_s;

    const float dx = ex - cx;
    const float dz = ez - cz;
    const float dist2 = dx * dx + dz * dz;
    if (dist2 > MAX_EXTRAP_DIST * MAX_EXTRAP_DIST) {
        const float inv = MAX_EXTRAP_DIST / std::sqrt(dist2);
        ex = cx + dx * inv;
        ez = cz + dz * inv;
    }

    snap.extrapolated = {ex, cy, ez};
    snap.valid = (half_rtt_s > 0.0f && (snap.vel.x != 0.0f || snap.vel.z != 0.0f));
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_lag_comp_apply_all() {
    auto *api = sim_lagcomp();
    if (!g_snapshots || !api) return;
    ++g_apply_depth;
    for (int i = 0; i < g_max_slots; ++i) {
        auto& snap = g_snapshots[i];
        if (!snap.valid || !snap.entity) continue;
        if (!snap.has_saved) {
            api->ReadWorldPos(snap.entity, &snap.saved_pos.x, &snap.saved_pos.y, &snap.saved_pos.z);
            snap.has_saved = true;
        }
        api->WriteWorldPosXZ(snap.entity, snap.extrapolated.x, snap.extrapolated.z);
    }
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_lag_comp_restore_all() {
    if (!g_snapshots) return;
    if (g_apply_depth > 0) --g_apply_depth;
    if (g_apply_depth > 0) return;
    auto *api = sim_lagcomp();
    if (!api) return;
    for (int i = 0; i < g_max_slots; ++i) {
        auto& snap = g_snapshots[i];
        if (!snap.entity || !snap.has_saved) continue;
        api->WriteWorldPos(snap.entity, snap.saved_pos.x, snap.saved_pos.y, snap.saved_pos.z);
        snap.has_saved = false;
    }
}
