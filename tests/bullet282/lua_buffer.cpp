#include "btLuaContactBuffer282.h"
#include "btLuaContactBatch282.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

namespace {
    lua_Number checksumFormula(int count);

    void check(bool ok, const char *message) {
        if (!ok) {
            std::fprintf(stderr, "lua_buffer: %s\n", message);
            std::exit(EXIT_FAILURE);
        }
    }

    int loadRef(lua_State *state, const char *source) {
        if (luaL_loadstring(state, source) || lua_pcall(state, 0, 1, 0)) {
            const char *error = lua_tostring(state, -1);
            check(false, error ? error : "Lua compilation failed");
        }
        return luaL_ref(state, LUA_REGISTRYINDEX);
    }

    btManifoldPoint sample(int i) {
        const btScalar n = static_cast<btScalar>(i);
        btManifoldPoint point(btVector3(0, 0, 0), btVector3(0, 0, 0), btVector3(btScalar(0.1), btScalar(-0.2), btScalar(0.3)), -1);
        point.m_positionWorldOnA.setValue(n + btScalar(0.125), n + btScalar(0.25), n + btScalar(0.5));
        point.m_positionWorldOnB.setValue(-n + btScalar(1), -n + btScalar(2), -n + btScalar(3));
        point.m_lifeTime = i % 101;
        return point;
    }

    using Values = std::array<lua_Number, 12>;
    Values values(int i) {
        const auto point = sample(i);
        return {lua_Number(i), lua_Number(i * 3 + 1),
                point.getPositionWorldOnA().x(), point.getPositionWorldOnA().y(), point.getPositionWorldOnA().z(),
                point.getPositionWorldOnB().x(), point.getPositionWorldOnB().y(), point.getPositionWorldOnB().z(),
                point.m_normalWorldOnB.x(), point.m_normalWorldOnB.y(), point.m_normalWorldOnB.z(),
                lua_Number(point.getLifeTime())};
    }

    void reset(lua_State *state) {
        lua_pushnumber(state, 0);
        lua_setglobal(state, "checksum");
        lua_pushinteger(state, 0);
        lua_setglobal(state, "next_id");
    }

    lua_Number checksum(lua_State *state) {
        lua_getglobal(state, "checksum");
        const lua_Number result = lua_tonumber(state, -1);
        lua_pop(state, 1);
        return result;
    }

    void invoke(lua_State *state, int ref, const Values &v) {
        lua_rawgeti(state, LUA_REGISTRYINDEX, ref);
        for (lua_Number x: v) lua_pushnumber(state, x);
        check(lua_pcall(state, 12, 0, 0) == 0, "scalar observer failed");
    }

    int reenter(lua_State *state) {
        auto *buffer = static_cast<btLuaContactBuffer282 *>(lua_touserdata(state, lua_upvalueindex(1)));
        auto point = sample(0);
        check(buffer && !buffer->append(0, 1, point) && !buffer->flush(), "reentrant buffer call was accepted");
        return 0;
    }

    const char *consumerScript = R"(
        checksum, next_id = 0, 0
        local function consume(a,b,x1,y1,z1,x2,y2,z2,nx,ny,nz,life)
            assert(a == next_id and b == next_id*3+1, 'IDs/order differ')
            local scale = (math.abs(a)+1)*0.000001
            assert(math.abs(x1-(a+0.125)) < scale and math.abs(y1-(a+0.25)) < scale and
                   math.abs(z1-(a+0.5)) < scale, 'position A differs')
            assert(math.abs(x2-(-a+1)) < scale and math.abs(y2-(-a+2)) < scale and
                   math.abs(z2-(-a+3)) < scale, 'position B differs')
            assert(math.abs(nx-0.1) < 0.000001 and math.abs(ny+0.2) < 0.000001 and
                   math.abs(nz-0.3) < 0.000001 and life == a%101, 'normal/lifetime differs')
            next_id = next_id + 1
            checksum = checksum + a + b + x1 + y1 + z1 + x2 + y2 + z2 + nx + ny + nz + life
        end
        scalar = function(...) assert(select('#', ...) == 12); consume(...) end
        variadic = function(count, ...)
            assert(count >= 1 and count <= 8 and select('#', ...) == 12*count)
            for i=1,count do consume(select((i-1)*12+1, ...)) end
        end
        ffi = require('ffi')
        ffi.cdef[[
            typedef struct btLuaContactEvent282 {
                uint32_t proxyA;
                uint32_t proxyB;
                double positionA[3];
                double positionB[3];
                double normalOnB[3];
                double lifetime;
            } btLuaContactEvent282;
        ]]
        ffi_consumer = function(pointer, count)
            assert(count >= 1 and count <= 32)
            local events = ffi.cast('const btLuaContactEvent282 *', pointer)
            for i=0,count-1 do
                local e = events[i]
                consume(e.proxyA,e.proxyB,e.positionA[0],e.positionA[1],e.positionA[2],
                        e.positionB[0],e.positionB[1],e.positionB[2],
                        e.normalOnB[0],e.normalOnB[1],e.normalOnB[2],e.lifetime)
            end
        end
    )";

    void runComparison(lua_State *state, int count) {
        const int scalarRef = loadRef(state, "return scalar");
        const int variadicRef = loadRef(state, "return variadic");
        const int ffiRef = loadRef(state, "return ffi_consumer");

        reset(state);
        for (int i = 0; i < count; ++i) invoke(state, scalarRef, values(i));
        const lua_Number scalarSum = checksum(state);
        check(lua_gettop(state) == 0, "scalar Lua stack imbalance");

        reset(state);
        {
            btLuaContactBatch282 batch(state, variadicRef);
            for (int i = 0; i < count; ++i) {
                btManifoldPoint point = sample(i);
                check(batch.append(static_cast<std::uint32_t>(i), static_cast<std::uint32_t>(i * 3 + 1), point),
                      "existing Lua batch append failed");
            }
            check(batch.flush(), "existing Lua batch flush failed");
        }
        const lua_Number batchSum = checksum(state);
        check(batchSum == scalarSum && lua_gettop(state) == 0,
              "existing Lua batch differs from scalar callbacks");

        reset(state);
        {
            btLuaContactBuffer282 buffer(state, ffiRef);
            for (int i = 0; i < count; ++i) {
                auto point = sample(i);
                check(buffer.append(static_cast<std::uint32_t>(i), static_cast<std::uint32_t>(i * 3 + 1), point),
                      "FFI buffer append failed");
                // The event owns copied POD values, independent of manifold lifetime.
                point.m_lifeTime = 999;
            }
            check(buffer.flush(), "FFI buffer flush failed");
            check(buffer.pendingCount() == 0 && !buffer.failed(), "buffer state after flush is invalid");
        }
        const lua_Number ffiSum = checksum(state);
        check(ffiSum == scalarSum && lua_gettop(state) == 0,
              "FFI POD events differ from scalar callbacks");

        luaL_unref(state, LUA_REGISTRYINDEX, scalarRef);
        luaL_unref(state, LUA_REGISTRYINDEX, variadicRef);
        luaL_unref(state, LUA_REGISTRYINDEX, ffiRef);
    }

    void safetyChecks(lua_State *state) {
        const int ref = loadRef(state, "return ffi_consumer");
        reset(state);
        btLuaContactBuffer282 buffer(state, ref);
        auto point = sample(0);
        std::thread foreign([&] {
            check(!buffer.append(0, 1, point) && !buffer.flush(), "foreign thread reached Lua");
        });
        foreign.join();
        check(buffer.append(0, 1, point), "owner thread rejected append");
        point.m_lifeTime = 555;
        check(buffer.flush(), "copied event did not survive source mutation");
        check(buffer.pendingCount() == 0, "flush did not release pending events");

        const int failureRef = loadRef(state, "return function() reenter(); error('observer failure') end");
        btLuaContactBuffer282 failed(state, failureRef);
        lua_pushlightuserdata(state, &failed);
        lua_pushcclosure(state, reenter, 1);
        lua_setglobal(state, "reenter");
        check(failed.append(0, 1, sample(0)), "failed callback setup append");
        const int top = lua_gettop(state);
        check(!failed.flush() && failed.failed() && failed.pendingCount() == 0,
              "Lua failure did not latch and discard pending events");
        check(!failed.append(1, 4, sample(1)) && !failed.flush() && lua_gettop(state) == top,
              "failed batch retried or unbalanced the Lua stack");
        lua_pushnil(state);
        lua_setglobal(state, "reenter");
        luaL_unref(state, LUA_REGISTRYINDEX, failureRef);
        luaL_unref(state, LUA_REGISTRYINDEX, ref);
    }

    void benchmark(lua_State *state) {
        constexpr int count = 32768;
        std::array<std::array<double, 7>, 4> samples{};
        // All four consumers sum the same fields in the same order.
        // Field-by-field validation runs before the timed passes.
        const int scalarRef = loadRef(state, R"(
            function accumulate(a,b,x,y,z,u,v,w,nx,ny,nz,life)
                checksum = checksum + (a+b+x+y+z+u+v+w+nx+ny+nz+life)
            end
            return accumulate
        )");
        const int batchRef = loadRef(state, R"(
            return function(n,...)
                for i=1,n do accumulate(select((i-1)*12+1,...)) end
            end
        )");
        const int ffiRef = loadRef(state, R"(
            local ptr = ffi.typeof('const btLuaContactEvent282 *')
            return function(p,n)
                local events = ffi.cast(ptr,p)
                for i=0,n-1 do
                    local e = events[i]
                    accumulate(e.proxyA,e.proxyB,e.positionA[0],e.positionA[1],e.positionA[2],
                               e.positionB[0],e.positionB[1],e.positionB[2],
                               e.normalOnB[0],e.normalOnB[1],e.normalOnB[2],e.lifetime)
                end
            end
        )");
        const int directRef = loadRef(state, R"(
            local ptr = ffi.typeof('const btLuaContactEvent282 *')
            return function(p,n)
                local events, total = ffi.cast(ptr,p), checksum
                for i=0,n-1 do
                    local e = events[i]
                    total = total + (e.proxyA+e.proxyB+e.positionA[0]+e.positionA[1]+e.positionA[2]+
                                     e.positionB[0]+e.positionB[1]+e.positionB[2]+
                                     e.normalOnB[0]+e.normalOnB[1]+e.normalOnB[2]+e.lifetime)
                end
                checksum = total
            end
        )");
        check(luaL_dostring(state, "print('JIT enabled', (jit.status()))") == 0, "cannot query JIT");
        const lua_Number expected = checksumFormula(count);
        for (int run = 0; run < 28; ++run) {
            const int mode = (run + run / 4) % 4;
            reset(state);
            const auto start = std::chrono::steady_clock::now();
            if (mode == 0) {
                for (int i = 0; i < count; ++i) invoke(state, scalarRef, values(i));
            } else if (mode == 1) {
                btLuaContactBatch282 batch(state, batchRef);
                for (int i = 0; i < count; ++i) {
                    auto point = sample(i);
                    check(batch.append(i, i * 3 + 1, point), "benchmark Lua batch append");
                }
                check(batch.flush(), "benchmark Lua batch flush");
            } else {
                btLuaContactBuffer282 buffer(state, mode == 2 ? ffiRef : directRef);
                for (int i = 0; i < count; ++i) {
                    auto point = sample(i);
                    check(buffer.append(i, i * 3 + 1, point), "benchmark FFI append");
                }
                check(buffer.flush(), "benchmark FFI flush");
            }
            const auto elapsed = std::chrono::steady_clock::now() - start;
            samples[mode][run / 4] = std::chrono::duration<double, std::nano>(elapsed).count() / count;
            const lua_Number actual = checksum(state);
            check(actual == expected, "benchmark checksum differs");
        }
        for (auto &row: samples) std::sort(row.begin(), row.end());
        std::printf("LuaJIT ns/event: scalar %.2f existing batch %.2f FFI forward %.2f FFI direct %.2f\n",
                    samples[0][3], samples[1][3], samples[2][3], samples[3][3]);
        luaL_unref(state, LUA_REGISTRYINDEX, directRef);
        luaL_unref(state, LUA_REGISTRYINDEX, scalarRef);
        luaL_unref(state, LUA_REGISTRYINDEX, batchRef);
        luaL_unref(state, LUA_REGISTRYINDEX, ffiRef);
    }

    lua_Number checksumFormula(int count) {
        lua_Number sum = 0;
        for (int i = 0; i < count; ++i) {
            lua_Number eventSum = 0;
            for (lua_Number value: values(i)) eventSum += value;
            sum += eventSum;
        }
        return sum;
    }
}// namespace

int main(int argc, char **argv) {
    const std::string mode = argc == 2 ? argv[1] : "";
    if (argc > 2 || (!mode.empty() && mode != "--stress" && mode != "--bench")) {
        std::fprintf(stderr, "usage: lua_buffer [--stress|--bench]\n");
        return EXIT_FAILURE;
    }
    lua_State *state = luaL_newstate();
    check(state != nullptr, "cannot create LuaJIT state");
    luaL_openlibs(state);
    check(luaL_dostring(state, consumerScript) == 0, "cannot initialize LuaJIT FFI consumers");
    const int count = mode == "--stress" ? 131072 : 4099;
    runComparison(state, count);
    safetyChecks(state);
    if (mode == "--bench") benchmark(state);
    std::printf("LuaJIT FFI POD differential passed: %d events\n", count);
    lua_close(state);
    return EXIT_SUCCESS;
}
