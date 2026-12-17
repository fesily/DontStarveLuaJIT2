#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBulk282.h"
#include "BulletCollision/BroadphaseCollision/btPairAdjacency282.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#if !defined(BULLET282_TEST_BULK_ADJACENCY)
#error "bulk_adjacency test requires BULLET282_TEST_BULK_ADJACENCY"
#endif

extern void bt282EnableDbvtBulk(bool enabled);
extern int bt282IndexedProxyCleans();

namespace {
    constexpr int seedPairs = 2304;
    constexpr int seedProxies = seedPairs * 2;
    constexpr int batchCount = 640;

    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << "bulk_adjacency: " << message << '\n';
            std::abort();
        }
    }

    struct World {
        btDbvtBroadphase broadphase;
        std::vector<btBroadphaseProxy *> seed;
        std::vector<btDbvtBatchItem282> batch;

        World() : seed(seedProxies), batch(batchCount) {}

        ~World() {
            for (auto *proxy: seed)
                if (proxy) broadphase.destroyProxy(proxy, nullptr);
            for (auto &item: batch)
                if (item.proxy) broadphase.destroyProxy(item.proxy, nullptr);
        }

        void populate() {
            for (int i = 0; i < seedProxies; ++i) {
                const int group = i / 2;
                const btScalar offset = (i & 1) ? btScalar(0.5) : btScalar(0);
                const btVector3 center(btScalar(group * 8) + offset, 0, 0);
                seed[i] = broadphase.createProxy(center - btVector3(1, 1, 1),
                                                 center + btVector3(1, 1, 1),
                                                 0, nullptr, 1, -1, nullptr, nullptr);
            }
            broadphase.calculateOverlappingPairs(nullptr);
            require(broadphase.m_paircache->getNumOverlappingPairs() == seedPairs,
                    "seed population did not create the expected isolated pairs");

            for (int i = 0; i < batchCount; ++i) {
                const int group = i;
                const btVector3 center(btScalar(group * 8) + btScalar(0.25), 0, 0);
                auto &item = batch[i];
                item.min = center - btVector3(1, 1, 1);
                item.max = center + btVector3(1, 1, 1);
                item.user = reinterpret_cast<void *>(static_cast<std::uintptr_t>(i + 1));
                item.group = 1;
                item.mask = -1;
                item.proxy = nullptr;
            }
        }

        void buildAdjacency() {
            auto &cache = static_cast<btHashedOverlappingPairCache &>(*broadphase.m_paircache);
            cache.cleanProxyFromPairs(seed[seedProxies - 1], nullptr);
        }

        void commit(bool bulk) {
            if (bulk) {
                btDbvtCreateBatch282(broadphase, batch.data(), batchCount, nullptr);
            } else {
                for (auto &item: batch)
                    item.proxy = broadphase.createProxy(item.min, item.max, INVALID_SHAPE_PROXYTYPE,
                                                        item.user, item.group, item.mask, nullptr, nullptr);
            }
        }
    };

    void compare(const World &actual, const World &reference) {
        const auto &a = actual.broadphase.m_paircache->getOverlappingPairArray();
        const auto &b = reference.broadphase.m_paircache->getOverlappingPairArray();
        require(a.size() == b.size(), "pair count differs");
        for (int i = 0; i < a.size(); ++i) {
            require(a[i].m_pProxy0->getUid() == b[i].m_pProxy0->getUid() &&
                            a[i].m_pProxy1->getUid() == b[i].m_pProxy1->getUid(),
                    "ordered pair array differs");
        }
    }

    long long oneRound(bool bench, bool adjacencyEnabled) {
        World actual, reference;
        actual.populate();
        reference.populate();
        actual.buildAdjacency();
        reference.buildAdjacency();
        btPairAdjacency282::resetBulkCommitDiscardCount();

        const auto start = std::chrono::steady_clock::now();
        bt282EnableDbvtBulk(true);
        btPairAdjacency282::setBulkAdjacencyEnabled(adjacencyEnabled);
        actual.commit(true);
        const auto end = std::chrono::steady_clock::now();
        btPairAdjacency282::setBulkAdjacencyEnabled(false);
        const auto referenceStart = std::chrono::steady_clock::now();
        reference.commit(true);
        const auto referenceEnd = std::chrono::steady_clock::now();
        bt282EnableDbvtBulk(false);
        compare(actual, reference);

        if (btPairAdjacency282::bulkCommitDiscardCount() != (adjacencyEnabled ? 1 : 0)) {
            std::cerr << "stage22=" << adjacencyEnabled
                      << " pairs=" << actual.broadphase.m_paircache->getNumOverlappingPairs()
                      << " discards=" << btPairAdjacency282::bulkCommitDiscardCount() << '\n';
            require(false, "stage 22 did not match the selected adjacency setting");
        }

        // The ordinary proxy cleanup path must rebuild lazily after the batch.
        auto &cache = static_cast<btHashedOverlappingPairCache &>(*actual.broadphase.m_paircache);
        const int pairsBefore = cache.getNumOverlappingPairs();
        const int indexedBefore = bt282IndexedProxyCleans();
        cache.cleanProxyFromPairs(actual.seed[seedProxies - 1], nullptr);
        require(bt282IndexedProxyCleans() == indexedBefore + 1, "proxy query did not use the rebuilt index");
        require(cache.getNumOverlappingPairs() == pairsBefore,
                "lazy adjacency rebuild changed the pair array");
        cache.removeOverlappingPairsContainingProxy(actual.batch[0].proxy, nullptr);
        reference.broadphase.m_paircache->removeOverlappingPairsContainingProxy(reference.batch[0].proxy, nullptr);
        require(cache.getNumOverlappingPairs() == pairsBefore - 2, "rebuilt index missed new endpoints");
        compare(actual, reference);

        if (!bench) return 0;
        const auto batchTime = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        const auto referenceTime =
                std::chrono::duration_cast<std::chrono::microseconds>(referenceEnd - referenceStart).count();
        return (adjacencyEnabled ? batchTime : referenceTime);
    }

    void belowThresholdCheck() {
        World actual, reference;
        actual.populate();
        reference.populate();
        actual.buildAdjacency();
        reference.buildAdjacency();
        for (int i = 100; i < batchCount; ++i) {
            auto &a = actual.batch[i];
            auto &b = reference.batch[i];
            const btVector3 center(btScalar(100000 + i * 8), 0, 0);
            a.min = b.min = center - btVector3(1, 1, 1);
            a.max = b.max = center + btVector3(1, 1, 1);
        }
        btPairAdjacency282::resetBulkCommitDiscardCount();
        btPairAdjacency282::setBulkAdjacencyEnabled(true);
        bt282EnableDbvtBulk(true);
        actual.commit(true);
        bt282EnableDbvtBulk(false);
        reference.commit(false);
        require(btPairAdjacency282::bulkCommitDiscardCount() == 0,
                "fewer than 512 effective additions discarded adjacency");
        compare(actual, reference);
        btPairAdjacency282::setBulkAdjacencyEnabled(true);
    }

    void run(bool stress, bool bench) {
        belowThresholdCheck();
        const int rounds = stress ? 16 : 1;
        long long batchUs = 0;
        for (int i = 0; i < rounds; ++i) batchUs += oneRound(bench, true);
        if (bench) {
            long long withoutStage22Us = 0;
            constexpr int benchRounds = 3;
            for (int i = 0; i < benchRounds; ++i) withoutStage22Us += oneRound(true, false);
            std::cout << "same indexed DBVT bulk create(us/batch) stage22=" << batchUs / rounds
                      << " stage12-only=" << withoutStage22Us / benchRounds << '\n';
        }
        std::cout << "bulk adjacency differential rounds passed: " << rounds << '\n';
    }
}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::string(argv[1]) == "--stress";
    const bool bench = argc == 2 && std::string(argv[1]) == "--bench";
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::cerr << "usage: bulk_adjacency [--stress|--bench]\n";
        return EXIT_FAILURE;
    }
    run(stress, bench);
    return EXIT_SUCCESS;
}
