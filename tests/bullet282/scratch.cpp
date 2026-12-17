#include "LinearMath/btScratch282.h"

#include "BulletCollision/BroadphaseCollision/btDbvtBulk282.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/BroadphaseCollision/btOverlappingPairCache.h"

#include <cstdlib>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {
    void require(bool value, const char *message) {
        if (!value) {
            std::cerr << "scratch: " << message << '\n';
            std::abort();
        }
    }

    void bufferLifetime() {
        btResetScratchCounters282();
        {
            btScratchBuffer282<int, 128> first;
            require(first.tryResize(64), "first buffer allocation failed");
            first[7] = 282;
            btScratchBuffer282<int, 128> nested;
            require(nested.tryResize(8), "nested buffer allocation failed");
            require(first.data() != nested.data(), "nested buffer aliased active storage");
            nested[0] = 17;
        }
        auto counters = btGetScratchCounters282();
        require(counters.acquisitions == 2 && counters.nested == 1 && counters.retained == 1,
                "nested lifetime counters differ");
        {
            btScratchBuffer282<int, 128> reused;
            require(reused.tryResize(64), "reused buffer resize failed");
            require(reused[7] == 0, "resized elements were not value initialized");
        }
        counters = btGetScratchCounters282();
        require(counters.reuses == 1, "same-thread buffer was not reused");
        {
            btScratchBuffer282<int, 8> oversized;
            require(oversized.tryResize(32), "oversized buffer allocation failed");
        }
        counters = btGetScratchCounters282();
        require(counters.discarded == 1, "oversized retained capacity was not discarded");
    }

    void concurrentLifetime(int rounds) {
        std::vector<std::thread> threads;
        for (int worker = 0; worker < 4; ++worker) {
            threads.emplace_back([worker, rounds] {
                btResetScratchCounters282();
                for (int round = 0; round < rounds; ++round) {
                    btScratchBuffer282<int, 64> storage;
                    require(storage.tryResize(32), "concurrent scratch allocation failed");
                    storage[0] = worker + round;
                }
                const auto counters = btGetScratchCounters282();
                require(counters.acquisitions == static_cast<std::size_t>(rounds),
                        "concurrent acquisition count differs");
                require(counters.reuses == static_cast<std::size_t>(rounds - 1),
                        "thread-local concurrent reuse failed");
                require(counters.nested == 0, "independent thread used another thread's slot");
            });
        }
        for (auto &thread: threads) thread.join();
    }

#ifdef BULLET282_DBVT_BULK
    double bulkPath(int rounds) {
        btResetScratchCounters282();
        const auto begin = std::chrono::steady_clock::now();
        for (int pass = 0; pass < rounds; ++pass) {
            btDbvtBroadphase broadphase;
            std::vector<btDbvtBatchItem282> items(512);
            for (int i = 0; i < static_cast<int>(items.size()); ++i) {
                const btVector3 center(btScalar(i * 4), 0, 0);
                items[i] = {center - btVector3(1, 1, 1), center + btVector3(1, 1, 1), nullptr, 1, -1, nullptr};
            }
            btDbvtCreateBatch282(broadphase, items.data(), static_cast<int>(items.size()), nullptr);
            require(items[0].proxy != nullptr && items.back().proxy != nullptr,
                    "DBVT bulk path did not create proxies");
            for (auto &item: items) broadphase.destroyProxy(item.proxy, nullptr);
        }
        const auto counters = btGetScratchCounters282();
        require(counters.acquisitions != 0, "DBVT bulk path did not acquire reusable scratch");
        if (rounds > 1) require(counters.reuses != 0, "DBVT bulk path did not reuse scratch");
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - begin).count() / rounds;
    }
#endif

#ifdef BULLET282_PARALLEL_AABB
    double aabbPath(int rounds) {
        btResetScratchCounters282();
        const auto begin = std::chrono::steady_clock::now();
        for (int pass = 0; pass < rounds; ++pass) {
            btDefaultCollisionConfiguration configuration;
            btCollisionDispatcher dispatcher(&configuration);
            btDbvtBroadphase broadphase;
            btCollisionWorld world(&dispatcher, &broadphase, &configuration);
            btBoxShape box(btVector3(0.4, 0.4, 0.4));
            std::vector<btCollisionObject> objects(4096);
            for (int i = 0; i < static_cast<int>(objects.size()); ++i) {
                auto &object = objects[i];
                object.setCollisionShape(&box);
                object.setCollisionFlags(0);
                object.setWorldTransform(btTransform(btQuaternion::getIdentity(),
                                                     btVector3(btScalar((i % 64) * 4), btScalar((i / 64) * 4), 0)));
                world.addCollisionObject(&object);
            }
            world.updateAabbs();
            world.updateAabbs();
            for (auto &object: objects) world.removeCollisionObject(&object);
        }
        const auto counters = btGetScratchCounters282();
        require(counters.acquisitions != 0, "parallel AABB path did not acquire reusable scratch");
        if (rounds > 1) require(counters.reuses != 0, "parallel AABB path did not reuse scratch");
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - begin).count() / rounds;
    }
#endif

#ifdef BULLET282_PARALLEL_NEW_PAIRS
    double newPairsPath(int rounds) {
        btResetScratchCounters282();
        const auto begin = std::chrono::steady_clock::now();
        for (int pass = 0; pass < rounds; ++pass) {
            btDefaultCollisionConfiguration configuration;
            btCollisionDispatcher dispatcher(&configuration);
            btDbvtBroadphase broadphase;
            btCollisionWorld world(&dispatcher, &broadphase, &configuration);
            btBoxShape box(btVector3(0.6, 0.6, 0.6));
            std::vector<btCollisionObject> objects(8192);
            for (int i = 0; i < 4096; ++i) {
                const btScalar x = btScalar((i % 64) * 4);
                const btScalar y = btScalar((i / 64) * 4);
                for (int side = 0; side < 2; ++side) {
                    auto &object = objects[i * 2 + side];
                    object.setCollisionShape(&box);
                    object.setCollisionFlags(0);
                    object.setWorldTransform(btTransform(btQuaternion::getIdentity(),
                                                         btVector3(x + btScalar(side) * btScalar(0.5), y, 0)));
                    world.addCollisionObject(&object);
                }
            }
            world.updateAabbs();
            world.computeOverlappingPairs();
            require(broadphase.getOverlappingPairCache()->getNumOverlappingPairs() >= 4096,
                    "new-pairs fixture did not create enough pairs");
            btResetScratchCounters282();
            btDispatcherInfo info;
            dispatcher.dispatchAllCollisionPairs(broadphase.getOverlappingPairCache(), info, &dispatcher);
            require(dispatcher.getNumManifolds() >= 4096,
                    "new-pairs path did not create the expected manifolds");
            const auto counters = btGetScratchCounters282();
            require(counters.acquisitions != 0, "new-pairs path did not acquire reusable scratch");
            for (auto &object: objects) world.removeCollisionObject(&object);
        }
        const auto counters = btGetScratchCounters282();
        if (rounds > 1) require(counters.reuses != 0, "new-pairs path did not reuse scratch");
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - begin).count() / rounds;
    }
#endif

#ifdef BULLET282_PARALLEL_DBVT
    double parallelDbvtPath(int rounds) {
        btResetScratchCounters282();
        const auto begin = std::chrono::steady_clock::now();
        for (int pass = 0; pass < rounds; ++pass) {
            btDbvtBroadphase broadphase;
            broadphase.m_deferedcollide = true;
            std::vector<btBroadphaseProxy *> proxies;
            proxies.reserve(8192);
            for (int i = 0; i < 8192; ++i) {
                const btVector3 center(btScalar((i % 128) * 4), btScalar((i / 128) * 4), 0);
                proxies.push_back(broadphase.createProxy(center - btVector3(0.4, 0.4, 0.4),
                                                         center + btVector3(0.4, 0.4, 0.4), 0, nullptr, 1, -1, nullptr, nullptr));
            }
            broadphase.calculateOverlappingPairs(nullptr);
            const auto counters = btGetScratchCounters282();
            require(counters.acquisitions != 0, "parallel DBVT traversal did not acquire reusable scratch");
            for (auto *proxy: proxies) broadphase.destroyProxy(proxy, nullptr);
        }
        const auto counters = btGetScratchCounters282();
        if (rounds > 1) require(counters.reuses != 0, "parallel DBVT traversal did not reuse scratch");
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - begin).count() / rounds;
    }
#endif

    double scratchLoop(int rounds) {
        btResetScratchCounters282();
        const auto begin = std::chrono::steady_clock::now();
        for (int i = 0; i < rounds; ++i) {
            btScratchBuffer282<int, 1024> storage;
            require(storage.tryResize(256), "benchmark scratch allocation failed");
            storage[0] = i;
        }
        const auto counters = btGetScratchCounters282();
        require(counters.reuses == static_cast<std::size_t>(rounds - 1),
                "benchmark did not reuse the retained buffer");
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - begin).count() / rounds;
    }
}// namespace

int main(int argc, char **argv) {
    const std::string mode = argc == 2 ? argv[1] : "";
    const bool stress = mode == "--stress";
    const bool bench = mode == "--bench";
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::cerr << "usage: scratch [--stress|--bench]\n";
        return EXIT_FAILURE;
    }
    const int rounds = stress ? 32 : bench ? 64
                                           : 3;
    bufferLifetime();
    concurrentLifetime(rounds);
    if (bench) {
        constexpr int samples = 200000;
        std::cout << "scratch acquisitions: " << scratchLoop(samples) << " us/op\n";
#ifdef BULLET282_DBVT_BULK
        std::cout << "DBVT bulk create: " << bulkPath(rounds) << " us/batch\n";
#endif
#ifdef BULLET282_PARALLEL_DBVT
        std::cout << "parallel DBVT traversal: " << parallelDbvtPath(rounds) << " us/tree\n";
#endif
#ifdef BULLET282_PARALLEL_AABB
        std::cout << "parallel AABB update: " << aabbPath(rounds) << " us/world\n";
#endif
#ifdef BULLET282_PARALLEL_NEW_PAIRS
        std::cout << "new-pairs dispatch: " << newPairsPath(2) << " us/world\n";
#endif
        return EXIT_SUCCESS;
    }
#ifdef BULLET282_DBVT_BULK
    (void) bulkPath(rounds);
#endif
#ifdef BULLET282_PARALLEL_DBVT
    (void) parallelDbvtPath(rounds);
#endif
#ifdef BULLET282_PARALLEL_AABB
    (void) aabbPath(rounds);
#endif
#ifdef BULLET282_PARALLEL_NEW_PAIRS
    (void) newPairsPath(rounds > 4 ? 4 : rounds);
#endif
    std::cout << "scratch: reuse, nesting, concurrency and enabled paths passed\n";
    return EXIT_SUCCESS;
}
