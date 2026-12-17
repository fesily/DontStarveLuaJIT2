#include "btLuaContactBatch282.h"
#ifdef BULLET282_TEST_LUAJIT_BUFFER
#include "btLuaContactBuffer282.h"
#endif

#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btParallelNarrowphase.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <random>
#include <thread>
#include <vector>

extern int bt282LastParallelPairs();

namespace {
    constexpr int kSide = 42;
    constexpr int kObjects = kSide * kSide;
    using Contact = std::array<lua_Number, 12>;

    struct Run {
        lua_State *L = nullptr;
        int callback = LUA_NOREF;
        std::thread::id thread;
        bool failed = false;
        int submitted = 0;
        int threadChecks = 0;
        btLuaContactBatch282 *batch = nullptr;
#ifdef BULLET282_TEST_LUAJIT_BUFFER
        int bufferCallback = LUA_NOREF;
        btLuaContactBuffer282 *buffer = nullptr;
#endif
        ~Run() {
            if (L) lua_close(L);
        }
    };

    Run *activeRun;
    std::vector<Contact> *baseline;
    std::thread::id baselineThread;
    bool baselineThreadError;

    Contact contact(std::uint32_t a, std::uint32_t b, const btManifoldPoint &p) {
        const btVector3 &wa = p.getPositionWorldOnA();
        const btVector3 &wb = p.getPositionWorldOnB();
        const btVector3 &n = p.m_normalWorldOnB;
        return {lua_Number(a), lua_Number(b), wa.x(), wa.y(), wa.z(), wb.x(), wb.y(), wb.z(),
                n.x(), n.y(), n.z(), lua_Number(p.getLifeTime())};
    }

    bool recordBaseline(btManifoldPoint &p, void *a, void *b) {
        if (!baseline || std::this_thread::get_id() != baselineThread) {
            baselineThreadError = true;
            return false;
        }
        baseline->push_back(contact(
                static_cast<std::uint32_t>(static_cast<btCollisionObject *>(a)->getUserIndex()),
                static_cast<std::uint32_t>(static_cast<btCollisionObject *>(b)->getUserIndex()), p));
        return false;
    }

    int checkThread(lua_State *L) {
        auto *run = static_cast<Run *>(lua_touserdata(L, lua_upvalueindex(1)));
        const bool ok = run && std::this_thread::get_id() == run->thread;
        if (run) {
            ++run->threadChecks;
            run->failed |= !ok;
        }
        lua_pushboolean(L, ok);
        return 1;
    }

    bool callLua(Run &run, int count, const Contact *contacts) {
        if (run.failed) return false;
        lua_State *L = run.L;
        const int top = lua_gettop(L);
        lua_rawgeti(L, LUA_REGISTRYINDEX, run.callback);
        lua_pushinteger(L, count);
        for (int i = 0; i < count; ++i)
            for (lua_Number value: contacts[i]) lua_pushnumber(L, value);
        const int status = lua_pcall(L, 1 + 12 * count, 0, 0);
        if (status != 0) {
            const char *message = lua_tostring(L, -1);
            std::fprintf(stderr, "Lua contact check failed: %s\n",
                         message ? message : "unknown Lua error");
            run.failed = true;
        }
        lua_settop(L, top);
        return status == 0 && !run.failed;
    }

    bool serialCallback(btManifoldPoint &p, void *a, void *b) {
        Run *run = activeRun;
        if (!run || run->failed || std::this_thread::get_id() != run->thread) {
            if (run) run->failed = true;
            return false;
        }
        const Contact item = contact(
                static_cast<std::uint32_t>(static_cast<btCollisionObject *>(a)->getUserIndex()),
                static_cast<std::uint32_t>(static_cast<btCollisionObject *>(b)->getUserIndex()), p);
        ++run->submitted;
        callLua(*run, 1, &item);
        return false;
    }

    bool batchCallback(btManifoldPoint &p, void *a, void *b) {
        Run *run = activeRun;
        if (!run || run->failed || std::this_thread::get_id() != run->thread) {
            if (run) run->failed = true;
            return false;
        }
        ++run->submitted;
        const auto idA = static_cast<std::uint32_t>(static_cast<btCollisionObject *>(a)->getUserIndex());
        const auto idB = static_cast<std::uint32_t>(static_cast<btCollisionObject *>(b)->getUserIndex());
#ifdef BULLET282_TEST_LUAJIT_BUFFER
        if (run->buffer) {
            run->failed = !run->buffer->append(idA, idB, p);
            return false;
        }
#endif
        run->failed = !run->batch || !run->batch->append(idA, idB, p);
        return false;
    }

    class Scene {
    public:
        Scene() : dispatcher(&config), world(&dispatcher, &broadphase, &config) {
            objects.reserve(kObjects);
            for (int y = 0; y < kSide; ++y)
                for (int x = 0; x < kSide; ++x) {
                    auto object = std::make_unique<btCollisionObject>();
                    btTransform t;
                    t.setIdentity();
                    t.setOrigin(btVector3(btScalar(x) * btScalar(0.9), btScalar(y) * btScalar(0.9), 0));
                    object->setWorldTransform(t);
                    object->setCollisionShape(&shape);
                    object->setCollisionFlags(0);
                    object->setUserIndex(y * kSide + x);
                    world.addCollisionObject(object.get());
                    objects.push_back(std::move(object));
                }
        }
        ~Scene() {
            for (auto &object: objects) world.removeCollisionObject(object.get());
        }

        void jitter(const std::vector<std::array<int, 2>> &offsets) {
            for (int i = 0; i < kObjects; ++i) {
                btTransform t;
                t.setIdentity();
                t.setOrigin(btVector3(btScalar(i % kSide) * btScalar(0.9) +
                                              btScalar(offsets[i][0]) * btScalar(0.001),
                                      btScalar(i / kSide) * btScalar(0.9) +
                                              btScalar(offsets[i][1]) * btScalar(0.001),
                                      0));
                objects[i]->setWorldTransform(t);
                world.updateSingleAabb(objects[i].get());
            }
        }

        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher;
        btDbvtBroadphase broadphase;
        btBoxShape shape{btVector3(btScalar(0.5), btScalar(0.5), btScalar(0.5))};
        btCollisionWorld world;
        std::vector<std::unique_ptr<btCollisionObject>> objects;
    };

    bool initLua(Run &run) {
        run.L = luaL_newstate();
        if (!run.L) return false;
        luaL_openlibs(run.L);
        lua_pushlightuserdata(run.L, &run);
        lua_pushcclosure(run.L, checkThread, 1);
        lua_setglobal(run.L, "_thread_ok");
        static const char script[] =
                "expected, index, calls, threads = {}, 0, 0, 0\n"
                "function contacts(n, ...)\n"
                " assert(select('#', ...) == 12*n, 'not 12 values per contact')\n"
                " assert(n >= 1 and n <= 8, 'bad batch size')\n"
                " assert(_thread_ok(), 'wrong Lua thread')\n"
                " local left = #expected/12 - index\n"
                " assert(n == (parallel and math.min(8,left) or 1), 'wrong batch boundary')\n"
                " for c=1,n do index=index+1; for f=1,12 do\n"
                "  assert(select((c-1)*12+f, ...) == expected[(index-1)*12+f], 'contact mismatch')\n"
                " end end\n"
                " calls=calls+1; threads=threads+1\n"
                "end\n"
                "function verify(count, batches)\n"
                " assert(index==count and calls==batches and threads==batches, 'count mismatch')\n"
                "end\n";
        if (luaL_dostring(run.L, script) != 0) return false;
        lua_getglobal(run.L, "contacts");
        run.callback = luaL_ref(run.L, LUA_REGISTRYINDEX);
#ifdef BULLET282_TEST_LUAJIT_BUFFER
        if (luaL_dostring(run.L, R"(
            local ffi = require('ffi')
            local ptr = ffi.typeof('const struct { uint32_t a, b; double values[10]; } *')
            return function(p, n)
                assert(n == math.min(32, #expected / 12 - index) and _thread_ok())
                local events = ffi.cast(ptr, p)
                for i = 0, n-1 do
                    local e, base = events[i], index*12
                    assert(e.a == expected[base+1] and e.b == expected[base+2])
                    for j = 0, 9 do assert(e.values[j] == expected[base+j+3]) end
                    index = index + 1
                end
                calls, threads = calls+1, threads+1
            end
        )") != 0) return false;
        run.bufferCallback = luaL_ref(run.L, LUA_REGISTRYINDEX);
#endif
        return run.callback != LUA_NOREF;
    }

    void setExpected(Run &run, const std::vector<Contact> &items, bool parallel) {
        run.thread = std::this_thread::get_id();
        run.failed = false;
        run.submitted = run.threadChecks = 0;
        lua_State *L = run.L;
        lua_newtable(L);
        int i = 1;
        for (const Contact &item: items)
            for (lua_Number value: item) {
                lua_pushnumber(L, value);
                lua_rawseti(L, -2, i++);
            }
        lua_setglobal(L, "expected");
        lua_pushboolean(L, parallel);
        lua_setglobal(L, "parallel");
        lua_pushinteger(L, 0);
        lua_setglobal(L, "index");
        lua_pushinteger(L, 0);
        lua_setglobal(L, "calls");
        lua_pushinteger(L, 0);
        lua_setglobal(L, "threads");
    }

    bool verify(Run &run, int width) {
        const int calls = (run.submitted + width - 1) / width;
        lua_State *L = run.L;
        const int top = lua_gettop(L);
        lua_getglobal(L, "verify");
        lua_pushinteger(L, run.submitted);
        lua_pushinteger(L, calls);
        const int status = lua_pcall(L, 2, 0, 0);
        if (status != 0) {
            const char *message = lua_tostring(L, -1);
            std::fprintf(stderr, "Lua contact totals failed: %s\n",
                         message ? message : "unknown Lua error");
        }
        lua_settop(L, top);
        return status == 0 && !run.failed && run.threadChecks == calls;
    }

    bool pass(Scene &reference, Scene &serial, Scene &parallel, Run &run, bool useBuffer,
              const std::vector<std::array<int, 2>> &offsets) {
        reference.jitter(offsets);
        serial.jitter(offsets);
        parallel.jitter(offsets);

        std::vector<Contact> expected;
        baseline = &expected;
        baselineThread = std::this_thread::get_id();
        baselineThreadError = false;
        gContactProcessedCallback = recordBaseline;
        reference.world.performDiscreteCollisionDetection();
        gContactProcessedCallback = nullptr;
        baseline = nullptr;
        if (baselineThreadError || expected.empty()) return false;

        setExpected(run, expected, false);
        activeRun = &run;
        gContactProcessedCallback = serialCallback;
        serial.world.performDiscreteCollisionDetection();
        gContactProcessedCallback = nullptr;
        activeRun = nullptr;
        if (bt282LastParallelPairs() != 0 || run.submitted != int(expected.size()) || !verify(run, 1))
            return false;

        setExpected(run, expected, true);
        btLuaContactBatch282 batch(run.L, run.callback);
        run.batch = &batch;
        int width = btLuaContactBatch282::capacity;
#ifdef BULLET282_TEST_LUAJIT_BUFFER
        btLuaContactBuffer282 buffer(run.L, run.bufferCallback);
        if (useBuffer) {
            run.buffer = &buffer;
            width = btLuaContactBuffer282::capacity;
        }
#else
        (void) useBuffer;
#endif
        activeRun = &run;
        gContactProcessedCallback = batchCallback;
        {
            btScopedContactObserver282 observer(parallel.dispatcher, batchCallback);
            parallel.world.performDiscreteCollisionDetection();
        }
        gContactProcessedCallback = nullptr;
        activeRun = nullptr;
        const int parallelPairs = bt282LastParallelPairs();// Read after dispatch has returned.
        bool flushed = !run.failed && batch.flush();
#ifdef BULLET282_TEST_LUAJIT_BUFFER
        if (run.buffer) flushed = flushed && buffer.flush();
        run.buffer = nullptr;
#endif
        run.batch = nullptr;
        return parallelPairs > 0 && flushed && run.submitted == int(expected.size()) &&
               verify(run, width);
    }
}// namespace

bool testLuaContactWorld282(bool stress) {
    Scene reference, serial, parallel;
    Run run;
    if (!initLua(run)) return false;

    gContactProcessedCallback = nullptr;
    for (int i = 0; i < 2; ++i) {
        reference.world.performDiscreteCollisionDetection();
        serial.world.performDiscreteCollisionDetection();
        parallel.world.performDiscreteCollisionDetection();
    }

    std::mt19937 rng(0x2821u);
    std::uniform_int_distribution<int> jitter(-20, 20);
    int passes = stress ? 32 : 1;
#ifdef BULLET282_TEST_LUAJIT_BUFFER
    passes *= 2;
#endif
    for (int passIndex = 0; passIndex < passes; ++passIndex) {
        std::vector<std::array<int, 2>> offsets(kObjects);
        if (stress)
            for (auto &v: offsets) v = {jitter(rng), jitter(rng)};
        if (!pass(reference, serial, parallel, run, passIndex % 2 != 0, offsets)) {
            std::fprintf(stderr, "Lua contact world comparison failed on pass %d\n", passIndex);
            gContactProcessedCallback = nullptr;
            activeRun = nullptr;
            baseline = nullptr;
            return false;
        }
    }
    gContactProcessedCallback = nullptr;
    return true;
}
