#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBulk282.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <numeric>
#include <random>
#include <string>
#include <vector>

extern void bt282EnableDbvtBulk(bool enabled);
extern int bt282BulkCreates();
extern int bt282BulkWakes();
extern int bt282FastCleanups();

namespace {
    using Pair = std::pair<int, int>;

    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << "dbvt_bulk: " << message << '\n';
            std::abort();
        }
    }

    struct CountingFilter final : btOverlapFilterCallback {
        mutable int calls = 0;
        bool needBroadphaseCollision(btBroadphaseProxy *a, btBroadphaseProxy *b) const override {
            ++calls;
            return (a->m_collisionFilterGroup & b->m_collisionFilterMask) != 0 &&
                   (b->m_collisionFilterGroup & a->m_collisionFilterMask) != 0;
        }
    };

    Pair pairIds(const btBroadphasePair &pair) {
        int a = pair.m_pProxy0->getUid();
        int b = pair.m_pProxy1->getUid();
        if (a > b) std::swap(a, b);
        return {a, b};
    }

    struct World {
        btDbvtBroadphase broadphase;
        std::vector<btDbvtBatchItem282> items;

        explicit World(int count) : items(count) {}

        ~World() {
            for (auto &item: items) {
                if (item.proxy) broadphase.destroyProxy(item.proxy, nullptr);
                item.proxy = nullptr;
            }
        }

        void create(bool bulk, btDispatcher *dispatcher) {
            if (bulk) {
                btDbvtCreateBatch282(broadphase, items.data(), static_cast<int>(items.size()), dispatcher);
            } else {
                for (auto &item: items) {
                    item.proxy = broadphase.createProxy(item.min, item.max, 0, item.user,
                                                        item.group, item.mask, dispatcher, nullptr);
                }
            }
        }

        void wake(const std::vector<int> &indices, bool bulk, btDispatcher *dispatcher) {
            if (bulk) {
                std::vector<btDbvtBatchItem282> batch;
                batch.reserve(indices.size());
                for (int index: indices) batch.push_back(items[index]);
                btDbvtWakeBatch282(broadphase, batch.data(), static_cast<int>(batch.size()), dispatcher);
            } else {
                for (int index: indices) {
                    const auto &item = items[index];
                    broadphase.setAabb(item.proxy, item.min, item.max, dispatcher);
                }
            }
        }
    };

    void compare(const World &fast, const World &stock) {
        const auto &a = fast.broadphase.m_paircache->getOverlappingPairArray();
        const auto &b = stock.broadphase.m_paircache->getOverlappingPairArray();
        require(a.size() == b.size(), "pair array size differs");
        for (int i = 0; i < a.size(); ++i)
            require(pairIds(a[i]) == pairIds(b[i]), "ordered pair array differs");
        require(fast.broadphase.m_stageCurrent == stock.broadphase.m_stageCurrent,
                "current stage differs");
        require(fast.broadphase.m_cid == stock.broadphase.m_cid, "cleanup cursor differs");
        require(fast.broadphase.m_newpairs == stock.broadphase.m_newpairs, "new pair counter differs");
        require(fast.broadphase.m_sets[0].m_leaves == stock.broadphase.m_sets[0].m_leaves &&
                        fast.broadphase.m_sets[1].m_leaves == stock.broadphase.m_sets[1].m_leaves,
                "tree leaf counts differ");
        for (std::size_t i = 0; i < fast.items.size(); ++i) {
            const auto *pa = fast.items[i].proxy;
            const auto *pb = stock.items[i].proxy;
            require((pa == nullptr) == (pb == nullptr), "proxy presence differs");
            if (pa) {
                require(pa->getUid() == pb->getUid(), "proxy uid differs");
                require(pa->m_clientObject == pb->m_clientObject, "proxy user pointer differs");
                require(pa->m_collisionFilterGroup == pb->m_collisionFilterGroup &&
                                pa->m_collisionFilterMask == pb->m_collisionFilterMask,
                        "proxy filter differs");
                require(static_cast<const btDbvtProxy *>(pa)->stage ==
                                static_cast<const btDbvtProxy *>(pb)->stage,
                        "proxy stage differs");
            }
        }
    }

    void seedItems(World &world, int count) {
        std::mt19937 random(282);
        std::vector<int> order(count);
        std::iota(order.begin(), order.end(), 0);
        std::shuffle(order.begin(), order.end(), random);
        for (int rank = 0; rank < count; ++rank) {
            auto &item = world.items[order[rank]];
            // Two interleaved grids create partial overlaps while keeping the
            // insertion order unrelated to spatial order.
            const int x = (rank % 96) * 3;
            const int y = (rank / 96) * 3;
            const btScalar radius = (rank % 11 == 0) ? btScalar(1.8) : btScalar(1.1);
            const btVector3 center(btScalar(x) + btScalar(rank % 2) * btScalar(0.7),
                                   btScalar(y), btScalar((rank % 7) * 0.2));
            item.min = center - btVector3(radius, radius, radius);
            item.max = center + btVector3(radius, radius, radius);
            item.user = reinterpret_cast<void *>(static_cast<std::uintptr_t>(order[rank] + 1));
            item.group = static_cast<short>(1 << (rank % 4));
            item.mask = (rank % 9 == 0) ? static_cast<short>(1 | 4) : static_cast<short>(-1);
            item.proxy = nullptr;
        }
    }

    void run(bool stress, bool bench) {
        constexpr int count = 8192;
        constexpr int wakeCount = count / 2;
        World fast(count), stock(count);
        seedItems(fast, count);
        stock.items = fast.items;

        bt282EnableDbvtBulk(true);
        const auto createStart = std::chrono::steady_clock::now();
        fast.create(true, nullptr);
        const auto createEnd = std::chrono::steady_clock::now();
        require(bt282BulkCreates() > 0, "bulk create path was not exercised");
        bt282EnableDbvtBulk(false);
        const auto stockCreateStart = std::chrono::steady_clock::now();
        stock.create(false, nullptr);
        const auto stockCreateEnd = std::chrono::steady_clock::now();
        require(bt282BulkCreates() == 0, "disabled create counter is nonzero");
        compare(fast, stock);

        bt282EnableDbvtBulk(true);
        fast.broadphase.calculateOverlappingPairs(nullptr);
        const int cleanupsAfterFirstPass = bt282FastCleanups();
        bt282EnableDbvtBulk(false);
        stock.broadphase.calculateOverlappingPairs(nullptr);
        bt282EnableDbvtBulk(true);
        fast.broadphase.calculateOverlappingPairs(nullptr);
        const int cleanupsAfterSecondPass = bt282FastCleanups();
        bt282EnableDbvtBulk(false);
        stock.broadphase.calculateOverlappingPairs(nullptr);
        compare(fast, stock);
        require(fast.broadphase.m_sets[1].m_leaves > 0, "first population did not reach fixed tree");

        std::vector<int> indices(count);
        std::iota(indices.begin(), indices.end(), 0);
        std::mt19937 random(1282);
        std::shuffle(indices.begin(), indices.end(), random);
        indices.resize(wakeCount);
        for (int rank = 0; rank < wakeCount; ++rank) {
            auto &item = fast.items[indices[rank]];
            const btVector3 shift(btScalar(2000 + (rank % 127) * 5),
                                  btScalar((rank / 127) * 5), btScalar(0));
            item.min += shift;
            item.max += shift;
            stock.items[indices[rank]].min = item.min;
            stock.items[indices[rank]].max = item.max;
        }
        bt282EnableDbvtBulk(true);
        const auto wakeStart = std::chrono::steady_clock::now();
        fast.wake(indices, true, nullptr);
        const auto wakeEnd = std::chrono::steady_clock::now();
        require(bt282BulkWakes() > 0, "bulk wake path was not exercised");
        bt282EnableDbvtBulk(false);
        const auto stockWakeStart = std::chrono::steady_clock::now();
        stock.wake(indices, false, nullptr);
        const auto stockWakeEnd = std::chrono::steady_clock::now();
        require(bt282BulkWakes() == 0, "disabled wake counter is nonzero");
        compare(fast, stock);
        bt282EnableDbvtBulk(true);
        fast.broadphase.calculateOverlappingPairs(nullptr);
        bt282EnableDbvtBulk(false);
        stock.broadphase.calculateOverlappingPairs(nullptr);
        compare(fast, stock);
        require(fast.broadphase.m_sets[0].m_leaves >= wakeCount &&
                        fast.broadphase.m_sets[1].m_leaves > 0,
                "wake did not preserve both dynamic and fixed populations");
        require(cleanupsAfterFirstPass > 0 || cleanupsAfterSecondPass > 0 || bt282FastCleanups() > 0,
                "fast cleanup path was not exercised");

        // Repeated cleanup while deleting pairs shrinks the array through the
        // cursor position; the stock and batch paths must retain the same cid.
        const int cleanupPasses = stress ? 80 : 12;
        const int initialPairs = fast.broadphase.m_paircache->getNumOverlappingPairs();
        bool pairArrayShrank = false;
        for (int pass = 0; pass < cleanupPasses; ++pass) {
            for (World *world: {&fast, &stock}) {
                for (int i = pass; i < count; i += 97) {
                    if (!world->items[i].proxy) continue;
                    world->broadphase.destroyProxy(world->items[i].proxy, nullptr);
                    world->items[i].proxy = nullptr;
                }
            }
            bt282EnableDbvtBulk(true);
            fast.broadphase.calculateOverlappingPairs(nullptr);
            bt282EnableDbvtBulk(false);
            stock.broadphase.calculateOverlappingPairs(nullptr);
            compare(fast, stock);
            pairArrayShrank |= fast.broadphase.m_paircache->getNumOverlappingPairs() < initialPairs;
            if (fast.broadphase.m_paircache->getNumOverlappingPairs() > 0)
                require(fast.broadphase.m_cid < fast.broadphase.m_paircache->getNumOverlappingPairs(),
                        "cleanup cursor escaped shrunken pair array");
        }
        require(pairArrayShrank, "pair cleanup did not shrink the array");

        if (bench) {
            const auto createUs = std::chrono::duration_cast<std::chrono::microseconds>(createEnd - createStart).count();
            const auto stockCreateUs =
                    std::chrono::duration_cast<std::chrono::microseconds>(stockCreateEnd - stockCreateStart).count();
            const auto wakeUs = std::chrono::duration_cast<std::chrono::microseconds>(wakeEnd - wakeStart).count();
            const auto stockWakeUs =
                    std::chrono::duration_cast<std::chrono::microseconds>(stockWakeEnd - stockWakeStart).count();
            std::cout << "DBVT create(us) stock=" << stockCreateUs << " batch=" << createUs
                      << " wake(us) stock=" << stockWakeUs << " batch=" << wakeUs << '\n';
        }
    }

    void fallbackChecks() {
        // A tiny world, deferred collision, and a user filter each force the
        // documented scalar fallback. Keep this probe deliberately small.
        btDbvtBroadphase broadphase;
        btDbvtBatchItem282 items[24]{};
        for (int i = 0; i < 24; ++i) {
            items[i].min = btVector3(btScalar(i), 0, 0);
            items[i].max = items[i].min + btVector3(1, 1, 1);
            items[i].group = 1;
            items[i].mask = -1;
        }
        bt282EnableDbvtBulk(true);
        btDbvtCreateBatch282(broadphase, items, 24, nullptr);
        require(bt282BulkCreates() == 0, "small batch did not fall back");
        broadphase.m_deferedcollide = true;
        btDbvtWakeBatch282(broadphase, items, 24, nullptr);
        require(bt282BulkWakes() == 0, "deferred batch wake did not fall back");
        for (auto &item: items) broadphase.destroyProxy(item.proxy, nullptr);

        btDbvtBroadphase deferred;
        deferred.m_deferedcollide = true;
        std::vector<btDbvtBatchItem282> deferredItems(1024);
        for (int i = 0; i < static_cast<int>(deferredItems.size()); ++i) {
            auto &item = deferredItems[i];
            item.min = btVector3(btScalar(i) * btScalar(3), 0, 0);
            item.max = item.min + btVector3(1, 1, 1);
            item.group = 1;
            item.mask = -1;
        }
        bt282EnableDbvtBulk(true);
        btDbvtCreateBatch282(deferred, deferredItems.data(), static_cast<int>(deferredItems.size()), nullptr);
        require(bt282BulkCreates() == 0, "deferred create did not fall back");
        std::vector<btDbvtBatchItem282> deferredWake;
        deferredWake.reserve(deferredItems.size() / 2);
        for (int i = 0; i < static_cast<int>(deferredItems.size()); i += 2)
            deferredWake.push_back(deferredItems[i]);
        btDbvtWakeBatch282(deferred, deferredWake.data(), static_cast<int>(deferredWake.size()), nullptr);
        require(bt282BulkWakes() == 0, "deferred wake did not fall back");
        for (auto &item: deferredItems) deferred.destroyProxy(item.proxy, nullptr);

        btHashedOverlappingPairCache cache;
        CountingFilter filter;
        cache.setOverlapFilterCallback(&filter);
        btDbvtBroadphase filtered(&cache);
        std::vector<btDbvtBatchItem282> filteredItems(1024);
        for (int i = 0; i < static_cast<int>(filteredItems.size()); ++i) {
            filteredItems[i].min = btVector3(btScalar(i) * btScalar(0.8), 0, 0);
            filteredItems[i].max = filteredItems[i].min + btVector3(1, 1, 1);
            filteredItems[i].group = static_cast<short>(1 << (i % 3));
            filteredItems[i].mask = -1;
        }
        bt282EnableDbvtBulk(true);
        btDbvtCreateBatch282(filtered, filteredItems.data(), static_cast<int>(filteredItems.size()), nullptr);
        filtered.calculateOverlappingPairs(nullptr);
        require(bt282BulkCreates() == 0 && filter.calls > 0,
                "custom filter did not use callback fallback");
        for (auto &item: filteredItems) filtered.destroyProxy(item.proxy, nullptr);
    }

    void overflowWakeFallback() {
        constexpr int count = 512;
        constexpr int crowded = 40;
        World fast(count), stock(count);
        for (int i = 0; i < count; ++i) {
            auto &item = fast.items[i];
            const btVector3 center = i < crowded
                                             ? btVector3(0, 0, 0)
                                             : btVector3(btScalar((i - crowded) * 4 + 20), 0, 0);
            item.min = center - btVector3(1, 1, 1);
            item.max = center + btVector3(1, 1, 1);
            item.user = reinterpret_cast<void *>(static_cast<std::uintptr_t>(i + 1));
            item.group = 1;
            item.mask = -1;
            item.proxy = nullptr;
        }
        stock.items = fast.items;

        bt282EnableDbvtBulk(true);
        fast.create(true, nullptr);
        require(bt282BulkCreates() > 0, "overflow create batch was not accepted");
        bt282EnableDbvtBulk(false);
        stock.create(false, nullptr);
        compare(fast, stock);

        for (int pass = 0; pass < 2; ++pass) {
            bt282EnableDbvtBulk(true);
            fast.broadphase.calculateOverlappingPairs(nullptr);
            bt282EnableDbvtBulk(false);
            stock.broadphase.calculateOverlappingPairs(nullptr);
            compare(fast, stock);
        }
        require(fast.broadphase.m_sets[1].m_leaves == count,
                "overflow population did not fully enter fixed tree");

        std::vector<int> order(count);
        std::iota(order.begin(), order.end(), 0);
        bt282EnableDbvtBulk(true);
        fast.wake(order, true, nullptr);
        require(bt282BulkWakes() == 0, "more than 16 fixed hits did not fall back");
        bt282EnableDbvtBulk(false);
        stock.wake(order, false, nullptr);
        compare(fast, stock);
    }
}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::string(argv[1]) == "--stress";
    const bool bench = argc == 2 && std::string(argv[1]) == "--bench";
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::cerr << "usage: dbvt_bulk [--stress|--bench]\n";
        return EXIT_FAILURE;
    }
    fallbackChecks();
    overflowWakeFallback();
    run(stress, bench);
    return EXIT_SUCCESS;
}
