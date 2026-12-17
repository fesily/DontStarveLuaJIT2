#include "btLuaContactBatch282.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>

#ifdef BULLET282_PARALLEL_NARROWPHASE
bool testLuaContactWorld282(bool stress);
#endif

namespace {
    void check(bool ok, const char *what) {
        if (!ok) {
            std::fprintf(stderr, "lua_batch: %s\n", what);
            std::exit(1);
        }
    }

    int compile(lua_State *state, const char *text) {
        if (luaL_loadstring(state, text) || lua_pcall(state, 0, 1, 0))
            check(false, lua_tostring(state, -1));
        return luaL_ref(state, LUA_REGISTRYINDEX);
    }

    btManifoldPoint sample() {
        btManifoldPoint point(btVector3(0, 0, 0), btVector3(0, 0, 0), btVector3(7, -8, 9), -1);
        point.m_positionWorldOnA.setValue(1, 2, 3);
        point.m_positionWorldOnB.setValue(4, 5, 6);
        point.m_lifeTime = 19;
        return point;
    }

    int reenter(lua_State *state) {
        auto *batch = static_cast<btLuaContactBatch282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        check(!batch->flush() && !batch->append(1, 2, sample()), "reentrant submit");
        return 0;
    }

    void verify(lua_State *state, bool stress) {
        const int ref = compile(state, R"(
            calls, events = 0, 0
            return function(n, ...)
                calls = calls + 1
                assert(n >= 1 and n <= 8 and select('#', ...) == n * 12)
                for i = 1, n do
                    local a,b,x,y,z,u,v,w,r,s,t,life = select(12*(i-1)+1, ...)
                    assert(a == events and b == 4294967295 and life == 19)
                    assert(x==1 and y==2 and z==3 and u==4 and v==5 and w==6 and r==7 and s==-8 and t==9)
                    events = events + 1
                end
            end)");
        btLuaContactBatch282 batch(state, ref);
        const int top = lua_gettop(state);
        std::thread other([&] { check(!batch.append(0, 0, sample()) && !batch.flush(), "foreign thread"); });
        other.join();
        int total = 0, calls = 0;
        for (int n = 0; n <= (stress ? 1025 : 33); ++n) {
            auto point = sample();
            for (int i = 0; i < n; ++i)
                check(batch.append(total++, UINT32_MAX, point), "append or automatic flush");
            point.m_lifeTime = 77;
            check(batch.flush() && batch.flush(), "tail or empty flush");
            calls += (n + 7) / 8;
            lua_getglobal(state, "events");
            lua_getglobal(state, "calls");
            check(lua_tointeger(state, -2) == total && lua_tointeger(state, -1) == calls, "event or entry count");
            lua_pop(state, 2);
            check(lua_gettop(state) == top, "stack balance");
        }
        luaL_unref(state, LUA_REGISTRYINDEX, ref);
        const int failure = compile(state, "return function() reenter() error('observer failed') end");
        btLuaContactBatch282 failed(state, failure);
        lua_pushlightuserdata(state, &failed);
        lua_pushcclosure(state, reenter, 1);
        lua_setglobal(state, "reenter");
        check(failed.append(1, 2, sample()) && !failed.flush(), "Lua error was lost");
        check(!failed.append(3, 4, sample()) && !failed.flush() && lua_gettop(state) == top, "failed batch retried");
        lua_pushnil(state);
        lua_setglobal(state, "reenter");
        luaL_unref(state, LUA_REGISTRYINDEX, failure);
        std::printf("Lua 5.1: %d ordered contacts, %d batch entries\n", total, calls);
    }

    void bench(lua_State *state) {
        // Generate a fixed-arity Lua adapter once, avoiding a table per contact.
        const int direct = compile(state, "total=0; function visit(a,b,x,y,z,u,v,w,r,s,t,l) total=total+a+l end return visit");
        std::string signature = "local f=visit; return function(n";
        std::string body, consume = "local sum=total\n";
        for (int i = 0; i < 8; ++i) {
            std::string arguments;
            for (int j = 0; j < 12; ++j) {
                const auto name = "p" + std::to_string(12 * i + j);
                signature += "," + name;
                arguments += (j ? "," : "") + name;
            }
            body += "if n>" + std::to_string(i) + " then f(" + arguments + ") end\n";
            consume += "if n>" + std::to_string(i) + " then sum=sum+p" + std::to_string(12 * i) +
                       "+p" + std::to_string(12 * i + 11) + " end\n";
        }
        const int grouped = compile(state, (signature + ")\n" + body + "end").c_str());
        const int native = compile(state, (signature + ")\n" + consume + "total=sum end").c_str());
        constexpr int count = 65536;
        const auto point = sample();
        std::array<std::array<double, 9>, 3> samples{};
        for (int run = 0; run < 27; ++run) {
            const int mode = (run + run / 3) % 3;
            lua_pushinteger(state, 0);
            lua_setglobal(state, "total");
            btLuaContactBatch282 batch(state, mode == 1 ? grouped : native);
            const auto start = std::chrono::steady_clock::now();
            for (int i = 0; i < count; ++i) {
                if (mode != 0) {
                    check(batch.append(i, 2, point), "benchmark append");
                } else {
                    lua_rawgeti(state, LUA_REGISTRYINDEX, direct);
                    lua_pushnumber(state, i);
                    lua_pushnumber(state, 2);
                    for (auto *v: {&point.m_positionWorldOnA, &point.m_positionWorldOnB, &point.m_normalWorldOnB})
                        for (int j = 0; j < 3; ++j) lua_pushnumber(state, (*v)[j]);
                    lua_pushnumber(state, point.getLifeTime());
                    check(!lua_pcall(state, 12, 0, 0), "direct benchmark");
                }
            }
            check(batch.flush(), "benchmark flush");
            const auto elapsed = std::chrono::steady_clock::now() - start;
            samples[mode][run / 3] = std::chrono::duration<double, std::nano>(elapsed).count() / count;
            lua_getglobal(state, "total");
            check(lua_tonumber(state, -1) == double(count) * ((count - 1) * 0.5 + 19), "benchmark checksum");
            lua_pop(state, 1);
        }
        for (auto &row: samples) std::sort(row.begin(), row.end());
        std::printf("Lua 5.1 ns/event: direct %.2f batch forwarding %.2f batch consumer %.2f\n",
                    samples[0][4], samples[1][4], samples[2][4]);
        luaL_unref(state, LUA_REGISTRYINDEX, direct);
        luaL_unref(state, LUA_REGISTRYINDEX, grouped);
        luaL_unref(state, LUA_REGISTRYINDEX, native);
    }
}// namespace

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    if (argc > 2 || (!mode.empty() && mode != "--stress" && mode != "--bench")) return 2;
    lua_State *state = luaL_newstate();
    check(state != nullptr, "cannot create Lua state");
    luaL_openlibs(state);
    lua_pushinteger(state, 73);
    verify(state, mode == "--stress");
    if (mode == "--bench") bench(state);
    check(lua_gettop(state) == 1 && lua_tointeger(state, 1) == 73, "stack sentinel");
    lua_close(state);
#ifdef BULLET282_PARALLEL_NARROWPHASE
    check(testLuaContactWorld282(mode == "--stress"), "world contacts");
#endif
}
