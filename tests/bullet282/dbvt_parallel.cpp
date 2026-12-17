#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/BroadphaseCollision/btOverlappingPairCache.h"
#include "BulletCollision/BroadphaseCollision/btOverlappingPairCallback.h"

#include <cstdlib>
#include <random>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

extern void bt282EnableParallelDbvt(bool enabled);
extern int bt282ParallelDbvtCalls();

namespace {
    using Pair = std::pair<int, int>;
    struct Event {
        char kind;
        Pair pair;
        std::thread::id thread;
        bool operator==(const Event &other) const {
            return kind == other.kind && pair == other.pair && thread == other.thread;
        }
    };

    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << "dbvt_parallel: " << message << '\n';
            std::abort();
        }
    }

    Pair orderedIds(const btBroadphaseProxy *a, const btBroadphaseProxy *b) {
        return {a->getUid(), b->getUid()};
    }

    class Filter final : public btOverlapFilterCallback {
    public:
        mutable std::vector<Event> events;
        bool needBroadphaseCollision(btBroadphaseProxy *a, btBroadphaseProxy *b) const override {
            events.push_back({'F', orderedIds(a, b), std::this_thread::get_id()});
            return (a->m_collisionFilterGroup & b->m_collisionFilterMask) != 0 &&
                   (b->m_collisionFilterGroup & a->m_collisionFilterMask) != 0;
        }
    };

    class Ghost final : public btOverlappingPairCallback {
    public:
        std::vector<Event> events;
        btBroadphasePair *addOverlappingPair(btBroadphaseProxy *a, btBroadphaseProxy *b) override {
            events.push_back({'A', orderedIds(a, b), std::this_thread::get_id()});
            return nullptr;
        }
        void *removeOverlappingPair(btBroadphaseProxy *a, btBroadphaseProxy *b, btDispatcher *) override {
            events.push_back({'R', orderedIds(a, b), std::this_thread::get_id()});
            return nullptr;
        }
        void removeOverlappingPairsContainingProxy(btBroadphaseProxy *, btDispatcher *) override {}
    };

    struct World {
        btHashedOverlappingPairCache cache;
        btDbvtBroadphase broadphase;
        Filter filter;
        Ghost ghost;
        std::vector<btBroadphaseProxy *> proxies;
        explicit World() : broadphase(&cache) {
            broadphase.m_deferedcollide = true;
            cache.setOverlapFilterCallback(&filter);
            static_cast<btOverlappingPairCache &>(cache).setInternalGhostPairCallback(&ghost);
        }
        ~World() {
            for (auto *proxy: proxies)
                if (proxy) broadphase.destroyProxy(proxy, nullptr);
        }
        btBroadphaseProxy *add(float x, float y, short group = 1, short mask = -1) {
            const btVector3 center(x, y, 0);
            const btVector3 extent(btScalar(0.45), btScalar(0.45), btScalar(0.45));
            auto *proxy = broadphase.createProxy(center - extent, center + extent, 0,
                                                 nullptr,
                                                 group, mask, nullptr, nullptr);
            proxies.push_back(proxy);
            return proxy;
        }
        void destroy(int index) {
            broadphase.destroyProxy(proxies[index], nullptr);
            proxies[index] = nullptr;
        }
    };

    void compare(const World &actual, const World &reference) {
        const auto &a = actual.cache.getOverlappingPairArray();
        const auto &b = reference.cache.getOverlappingPairArray();
        require(a.size() == b.size(), "pair count differs");
        for (int i = 0; i < a.size(); ++i)
            require(orderedIds(a[i].m_pProxy0, a[i].m_pProxy1) ==
                            orderedIds(b[i].m_pProxy0, b[i].m_pProxy1),
                    "complete pair order differs");
        require(actual.filter.events == reference.filter.events, "filter call order differs");
        require(actual.ghost.events == reference.ghost.events, "ghost event order differs");
        const auto caller = std::this_thread::get_id();
        for (const auto &event: actual.filter.events)
            require(event.thread == caller, "filter callback ran off caller thread");
        for (const auto &event: actual.ghost.events)
            require(event.thread == caller, "ghost callback ran off caller thread");
    }

    void runFrame(World &actual, World &reference, int expected) {
        actual.filter.events.clear();
        reference.filter.events.clear();
        actual.ghost.events.clear();
        reference.ghost.events.clear();
        bt282EnableParallelDbvt(true);
        actual.broadphase.calculateOverlappingPairs(nullptr);
        const int submitted = bt282ParallelDbvtCalls();
        bt282EnableParallelDbvt(false);
        reference.broadphase.calculateOverlappingPairs(nullptr);
        if (submitted != expected) {
            std::cerr << "expected " << expected << " traversals, got " << submitted << '\n';
            std::exit(1);
        }
        require(bt282ParallelDbvtCalls() == 0, "disabled traversal");
        require(actual.broadphase.m_cid == reference.broadphase.m_cid, "cleanup cursor differs");
        compare(actual, reference);
    }

    void run(bool stress) {
        World actual, reference;
        constexpr int count = 8192;
        for (World *world: {&actual, &reference}) {
            for (int i = 0; i < count; ++i)
                world->add((i / 2 % 64) * 4 + (i % 2) * 0.25f, i / 128 * 4, 1, i % 17 ? -1 : 0);
            for (int i = 0; i < count / 2; ++i)
                world->add((i % 64) * 4, i / 64 * 4, 2, -1);
            world->broadphase.optimize();
        }
        runFrame(actual, reference, 1);
        require(!actual.ghost.events.empty() && actual.filter.events.size() > actual.ghost.events.size(),
                "expected accepted and rejected pairs");
        // Let the second population age into the fixed tree. Keep every
        // dynamic object awake even when its tight AABB has not changed.
        const int frames = stress ? 128 : 8;
        std::mt19937 random(282);
        for (int frame = 0; frame < frames; ++frame) {
            for (int j = 0; j < count; ++j) {
                const int cell = random() % 20 == 0 ? random() % (count / 2) : j / 2;
                btVector3 center(cell % 64 * 4 + (j % 2) * 0.25f, cell / 64 * 4, 0);
                const btVector3 half(0.45, 0.45, 0.45);
                for (World *world: {&actual, &reference})
                    world->broadphase.setAabb(world->proxies[j], center - half, center + half, nullptr);
            }
            runFrame(actual, reference, 2);
            require(!actual.filter.events.empty(), "no matching leaves");
        }

        runFrame(actual, reference, 0);
        require(actual.broadphase.m_sets[0].m_leaves == 0, "sleep transition");
        for (World *world: {&actual, &reference}) {
            for (int i = 0; i < count; ++i) {
                btVector3 lo, hi;
                world->broadphase.getAabb(world->proxies[i], lo, hi);
                world->broadphase.setAabb(world->proxies[i], lo, hi, nullptr);
            }
            world->broadphase.optimize();
        }
        runFrame(actual, reference, 2);

        bool hasDynamicPair = false, hasDynamicFixedPair = false;
        const auto &pairs = actual.cache.getOverlappingPairArray();
        for (int i = 0; i < pairs.size(); ++i) {
            const int left = pairs[i].m_pProxy0->getUid();
            const int right = pairs[i].m_pProxy1->getUid();
            hasDynamicPair |= left <= count && right <= count;
            hasDynamicFixedPair |= (left <= count && right > count) || (right <= count && left > count);
        }
        require(hasDynamicPair, "dynamic/dynamic overlap was not exercised");
        require(hasDynamicFixedPair, "dynamic/fixed overlap was not exercised");

        actual.ghost.events.clear();
        reference.ghost.events.clear();
        for (int i = 0; i < 32; ++i) {
            for (World *world: {&actual, &reference}) {
                world->destroy(i);
                world->add(float(i / 2) * 4, 0);
            }
        }
        require(!actual.ghost.events.empty(), "missing ghost removals");
        compare(actual, reference);
        runFrame(actual, reference, 0);

        // An immediate broadphase and a genuinely small DBVT must not submit parallel work.
        World immediate;
        immediate.broadphase.m_deferedcollide = false;
        bt282EnableParallelDbvt(true);
        for (int i = 0; i < count; ++i) immediate.add(i % 128 * 4, i / 128 * 4);
        immediate.broadphase.collide(nullptr);
        require(bt282ParallelDbvtCalls() == 0, "immediate mode submitted parallel traversal");
        World small;
        for (int i = 0; i < count - 1; ++i) small.add(i % 128 * 4, i / 128 * 4);
        bt282EnableParallelDbvt(true);
        small.broadphase.collide(nullptr);
        require(bt282ParallelDbvtCalls() == 0, "small DBVT submitted parallel traversal");
        bt282EnableParallelDbvt(false);
    }
}// namespace

int main(int argc, char **argv) {
    const bool stress = argc > 1 && std::string(argv[1]) == "--stress";
    run(stress);
    return 0;
}
