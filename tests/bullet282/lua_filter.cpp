#include "btLuaContactFilter282.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <thread>

namespace {
    constexpr std::uint64_t kEvenIdKey = 1;
    constexpr std::uint64_t kLifetimeKey = 2;
    constexpr std::uint64_t kUncertainKey = 3;
    constexpr std::uint64_t kUnknownKey = 0xffff;

    void check(bool condition, const char *message) {
        if (!condition) {
            std::fprintf(stderr, "lua_filter: %s\n", message);
            std::exit(1);
        }
    }

    btLuaContactFilter282::Decision evenId(std::uint32_t idA, std::uint32_t,
                                           const btManifoldPoint &, void *) {
        return (idA & 1u) == 0 ? btLuaContactFilter282::Decision::Invoke
                               : btLuaContactFilter282::Decision::Skip;
    }

    btLuaContactFilter282::Decision oddId(std::uint32_t idA, std::uint32_t,
                                          const btManifoldPoint &, void *) {
        return (idA & 1u) ? btLuaContactFilter282::Decision::Invoke
                          : btLuaContactFilter282::Decision::Skip;
    }

    btLuaContactFilter282::Decision maturePoint(std::uint32_t, std::uint32_t,
                                                const btManifoldPoint &point, void *) {
        return point.getLifeTime() >= 10 ? btLuaContactFilter282::Decision::Invoke
                                         : btLuaContactFilter282::Decision::Skip;
    }

    btLuaContactFilter282::Decision uncertain(std::uint32_t, std::uint32_t,
                                              const btManifoldPoint &, void *) {
        return btLuaContactFilter282::Decision::Uncertain;
    }

    int addLua(lua_State *state) {
        auto *filter = static_cast<btLuaContactFilter282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        const std::uint64_t key = static_cast<std::uint64_t>(luaL_optinteger(state, 2, 0));
        const auto id = filter->addLua(1, key);
        if (!id) return luaL_error(state, "callback registration failed");
        lua_pushnumber(state, static_cast<lua_Number>(id));
        return 1;
    }

    int removeLua(lua_State *state) {
        auto *filter = static_cast<btLuaContactFilter282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        const auto id = static_cast<btLuaContactFilter282::Registration>(luaL_checknumber(state, 1));
        lua_pushboolean(state, filter->removeLua(id));
        return 1;
    }

    int activateEven(lua_State *state) {
        auto *filter = static_cast<btLuaContactFilter282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        lua_pushboolean(state, filter->trustNative(kEvenIdKey, evenId));
        return 1;
    }

    int revokeEven(lua_State *state) {
        auto *filter = static_cast<btLuaContactFilter282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        lua_pushboolean(state, filter->revokeNative(kEvenIdKey));
        return 1;
    }

    void setFilterFunction(lua_State *state, const char *name, lua_CFunction function,
                           btLuaContactFilter282 &filter) {
        lua_pushlightuserdata(state, &filter);
        lua_pushcclosure(state, function, 1);
        lua_setglobal(state, name);
    }

    void runLua(lua_State *state, const char *source) {
        check(luaL_loadstring(state, source) == 0, "Lua source did not compile");
        if (lua_pcall(state, 0, 0, 0)) check(false, lua_tostring(state, -1));
    }

    void dispatch(btLuaContactFilter282 &filter, std::uint32_t idA, std::uint32_t idB,
                  const btManifoldPoint &point, const char *message) {
        if (!filter.dispatch(idA, idB, point)) {
            std::fprintf(stderr, "lua_filter: %s: %s\n", message, filter.errorMessage().c_str());
            std::exit(1);
        }
    }

    void checkTrace(lua_State *state, const char *expected, const char *message) {
        lua_getglobal(state, "trace");
        const char *actual = lua_tostring(state, -1);
        if (!actual || std::strcmp(actual, expected) != 0) {
            std::fprintf(stderr, "lua_filter: %s: expected '%s', got '%s'\n", message,
                         expected, actual ? actual : "<nil>");
            std::exit(1);
        }
        lua_pop(state, 1);
    }

    btManifoldPoint samplePoint(int lifetime = 19) {
        btManifoldPoint point(btVector3(0, 0, 0), btVector3(0, 0, 0),
                              btVector3(7, -8, 9), btScalar(-1));
        point.m_positionWorldOnA.setValue(1, 2, 3);
        point.m_positionWorldOnB.setValue(4, 5, 6);
        point.m_lifeTime = lifetime;
        return point;
    }

    void installLuaRegistry(lua_State *state, btLuaContactFilter282 &filter) {
        setFilterFunction(state, "filter_add", addLua, filter);
        setFilterFunction(state, "filter_remove", removeLua, filter);
        setFilterFunction(state, "activate_even", activateEven, filter);
        setFilterFunction(state, "revoke_even", revokeEven, filter);
    }

    void verifyRegistrationAndOrdering(lua_State *state) {
        btLuaContactFilter282 filter(state);
        installLuaRegistry(state, filter);
        check(filter.trustNative(kLifetimeKey, maturePoint), "trust lifetime selector");
        check(filter.trustNative(kUncertainKey, uncertain), "trust uncertain selector");
        const int top = lua_gettop(state);
        runLua(state, R"(
            trace = ""
            a = filter_add(function(a,b,x,y,z,u,v,w,nx,ny,nz,life)
                assert(a == 1 or a == 2 or a == 3 or a == 4)
                assert(b == 4294967295 and x == 1 and y == 2 and z == 3)
                assert(u == 4 and v == 5 and w == 6 and nx == 7 and ny == -8 and nz == 9)
                assert(life == 19)
                trace = trace .. "A" .. a .. ","
            end, 1)
            b = filter_add(function(a,b,x,y,z,u,v,w,nx,ny,nz,life)
                trace = trace .. "B" .. a .. ","
                if a == 1 then assert(activate_even()) end
            end, 65535)
            c = filter_add(function(a,b,x,y,z,u,v,w,nx,ny,nz,life)
                trace = trace .. "C" .. a .. ","
            end, 2)
            r = filter_add(function(a)
                trace = trace .. "R" .. a .. ","
                if a == 2 then assert(revoke_even()) end
            end, 1)
            s = filter_add(function(a) trace = trace .. "S" .. a .. "," end, 1)
            u = filter_add(function(a) trace = trace .. "U" .. a .. "," end, 3)
        )");
        auto point = samplePoint();
        dispatch(filter, 1, UINT32_MAX, point, "first dispatch");
        checkTrace(state, "A1,B1,C1,U1,", "unknown and uncertain callback forwarding order");
        dispatch(filter, 2, UINT32_MAX, point, "second dispatch");
        checkTrace(state, "A1,B1,C1,U1,A2,B2,C2,R2,S2,U2,", "immediate callback trust change");

        runLua(state, "assert(filter_remove(c)); d=filter_add(function(a) trace=trace..'D'..a..',' end, 0)");
        dispatch(filter, 4, UINT32_MAX, point, "dispatch after Lua registration change");
        checkTrace(state, "A1,B1,C1,U1,A2,B2,C2,R2,S2,U2,A4,B4,R4,S4,U4,D4,",
                   "Lua registration removal/addition order");
        check(lua_gettop(state) == top, "Lua stack changed during contact dispatch");

        dispatch(filter, 3, UINT32_MAX, point, "dispatch unknown after revoke");
        checkTrace(state,
                   "A1,B1,C1,U1,A2,B2,C2,R2,S2,U2,A4,B4,R4,S4,U4,D4,A3,B3,R3,S3,U3,D3,",
                   "revoked selector conservative forwarding");
    }

    void verifyFallbacksAndStress(lua_State *state, bool stress) {
        btLuaContactFilter282 filter(state);
        installLuaRegistry(state, filter);
        check(filter.trustNative(kEvenIdKey, evenId), "trust stress selector");
        runLua(state, R"(
            selected, ordinary = 0, 0
            selected_id = filter_add(function(a) selected=selected+1 end, 1)
            ordinary_id = filter_add(function(a) ordinary=ordinary+1 end, 999)
        )");
        const auto iterations = stress ? 200000u : 256u;
        std::uint64_t expectedSelected = 0;
        std::uint64_t expectedOrdinary = 0;
        auto point = samplePoint();
        for (std::uint32_t i = 0; i < iterations; ++i) {
            if (i != 0 && i % 127 == 0) {
                if ((i / 127) & 1u) check(filter.revokeNative(kEvenIdKey), "stress revoke");
                else
                    check(filter.trustNative(kEvenIdKey, evenId), "stress trust");
            }
            const bool trusted = ((i / 127) & 1u) == 0;
            const std::uint32_t idA = i * 2654435761u;
            if (!trusted || !(idA & 1u)) ++expectedSelected;
            ++expectedOrdinary;
            const int top = lua_gettop(state);
            dispatch(filter, idA, UINT32_MAX - i, point, "stress dispatch");
            check(lua_gettop(state) == top, "stress dispatch stack balance");
            if ((i & 1023u) == 1023u || i + 1 == iterations) {
                lua_getglobal(state, "selected");
                lua_getglobal(state, "ordinary");
                check(static_cast<std::uint64_t>(lua_tonumber(state, -2)) == expectedSelected,
                      "trusted callback count or event freshness");
                check(static_cast<std::uint64_t>(lua_tonumber(state, -1)) == expectedOrdinary,
                      "unknown callback was not immediately forwarded");
                lua_pop(state, 2);
            }
        }
        std::printf("Lua registration stress: %u events, %llu selected, %llu unknown\n",
                    iterations, static_cast<unsigned long long>(expectedSelected),
                    static_cast<unsigned long long>(expectedOrdinary));
    }

    void verifyErrorAndOwnership(lua_State *state) {
        btLuaContactFilter282 filter(state);
        installLuaRegistry(state, filter);
        const auto point = samplePoint();
        const int top = lua_gettop(state);
        runLua(state, R"(
            before, after = 0, 0
            filter_add(function() before=before+1 end)
            bad = filter_add(function() error("stop dispatch") end)
            filter_add(function() after=after+1 end)
        )");
        std::thread foreign([&] { check(!filter.dispatch(1, 2, point), "foreign thread entered Lua"); });
        foreign.join();
        check(!filter.dispatch(1, 2, point) && lua_gettop(state) == top &&
                      filter.errorMessage().find("stop dispatch") != std::string::npos,
              "Lua callback failure was lost or left the stack unbalanced");
        runLua(state, "assert(before==1 and after==0 and filter_remove(bad))");
        dispatch(filter, 2, 3, point, "next event after error");
        runLua(state, "assert(before==2 and after==1)");
    }

    void verifyEmpty() {
        btLuaContactFilter282 empty(nullptr);
        auto point = samplePoint();
        check(!empty.dispatch(1, 2, point), "empty VM accepted dispatch");
        check(empty.addLua(1) == 0, "empty VM accepted registration");
        check(!empty.trustNative(1, evenId), "empty VM accepted selector");
        lua_State *state = luaL_newstate();
        check(state != nullptr, "cannot create empty Lua state");
        {
            btLuaContactFilter282 filter(state);
            check(filter.dispatch(1, 2, point), "empty registration set should be a no-op");
        }
        lua_close(state);
    }

    void verifyBenchmark(lua_State *state) {
        constexpr int count = 50000;
        auto point = samplePoint();
        std::array<double, 7> directSamples{}, filteredSamples{};
        for (int round = 0; round != 7; ++round) {
            for (int order = 0; order != 2; ++order) {
                const bool filtered = (round + order) % 2 == 0;
                btLuaContactFilter282 filter(state);
                installLuaRegistry(state, filter);
                check(!filtered || filter.trustNative(kEvenIdKey, oddId), "bench selector");
                lua_pushinteger(state, 0);
                lua_setglobal(state, "bench_calls");
                runLua(state, filtered
                                      ? "bench_id=filter_add(function(a) if a%2==0 then error('filtered call') end bench_calls=bench_calls+1 end,1)"
                                      : "bench_id=filter_add(function(a) if a%2==0 then return end bench_calls=bench_calls+1 end,65535)");
                const auto start = std::chrono::steady_clock::now();
                for (std::uint32_t i = 0; i != count; ++i)
                    dispatch(filter, i, 7, point, "bench dispatch");
                const double elapsed = std::chrono::duration<double, std::nano>(
                                               std::chrono::steady_clock::now() - start)
                                               .count() /
                                       count;
                lua_getglobal(state, "bench_calls");
                check(lua_tointeger(state, -1) == count / 2, "bench semantic checksum");
                lua_pop(state, 1);
                (filtered ? filteredSamples : directSamples)[round] = elapsed;
                runLua(state, "assert(filter_remove(bench_id))");
            }
        }
        std::sort(directSamples.begin(), directSamples.end());
        std::sort(filteredSamples.begin(), filteredSamples.end());
        std::printf("Lua callback ns/event: conservative %.2f trusted-filter %.2f\n",
                    directSamples[3], filteredSamples[3]);
    }
}// namespace

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    if (argc > 2 || (!mode.empty() && mode != "--stress" && mode != "--bench")) return 2;
    verifyEmpty();
    lua_State *state = luaL_newstate();
    check(state != nullptr, "cannot create Lua state");
    luaL_openlibs(state);
    lua_pushinteger(state, 73);
    verifyRegistrationAndOrdering(state);
    verifyErrorAndOwnership(state);
    verifyFallbacksAndStress(state, mode == "--stress");
    if (mode == "--bench") verifyBenchmark(state);
    check(lua_gettop(state) == 1 && lua_tointeger(state, 1) == 73, "stack sentinel");
    lua_close(state);
    return 0;
}
