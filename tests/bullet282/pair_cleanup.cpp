#include <new>
#include <vector>

#include "BulletCollision/BroadphaseCollision/btCollisionAlgorithm.h"
#include "BulletCollision/BroadphaseCollision/btOverlappingPairCache.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"

extern int bt282IndexedProxyCleans();

namespace {
    struct EventLog {
        std::vector<int> events;
        int destroyed[8192] = {};
    };

    class RecordingAlgorithm : public btCollisionAlgorithm {
        EventLog *m_log;
        int m_id;

    public:
        RecordingAlgorithm(const btCollisionAlgorithmConstructionInfo &ci, EventLog &log, int id)
            : btCollisionAlgorithm(ci), m_log(&log), m_id(id) {
        }
        ~RecordingAlgorithm() override {
            ++m_log->destroyed[m_id];
            m_log->events.push_back(m_id);
        }
        void processCollision(const btCollisionObjectWrapper *, const btCollisionObjectWrapper *,
                              const btDispatcherInfo &, btManifoldResult *) override {}
        btScalar calculateTimeOfImpact(btCollisionObject *, btCollisionObject *,
                                       const btDispatcherInfo &, btManifoldResult *) override { return btScalar(1); }
        void getAllContactManifolds(btManifoldArray &) override {}
    };

    class GhostLog : public btOverlappingPairCallback {
        EventLog *m_log;

    public:
        explicit GhostLog(EventLog &log) : m_log(&log) {}
        btBroadphasePair *addOverlappingPair(btBroadphaseProxy *, btBroadphaseProxy *) override { return 0; }
        void *removeOverlappingPair(btBroadphaseProxy *, btBroadphaseProxy *, btDispatcher *) override {
            m_log->events.push_back(-1);
            return 0;
        }
        void removeOverlappingPairsContainingProxy(btBroadphaseProxy *, btDispatcher *) override {}
    };

    bool attachAlgorithm(btBroadphasePair &pair, btCollisionDispatcher &dispatcher,
                         EventLog &log, int id) {
        void *memory = dispatcher.allocateCollisionAlgorithm(sizeof(RecordingAlgorithm));
        if (!memory || id < 0 || id >= int(sizeof(log.destroyed) / sizeof(log.destroyed[0])))
            return false;
        btCollisionAlgorithmConstructionInfo ci(&dispatcher, 0);
        pair.m_algorithm = new (memory) RecordingAlgorithm(ci, log, id);
        return true;
    }

    bool runCase(int degree, bool exerciseGrowth) {
        const int initialPairs = 3072;
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher(&configuration);
        btHashedOverlappingPairCache cache;
        EventLog log;
        GhostLog ghost(log);
        static_cast<btOverlappingPairCache &>(cache).setInternalGhostPairCallback(&ghost);
        const int total = initialPairs + (exerciseGrowth ? 1536 : 0);
        std::vector<btBroadphaseProxy> proxies(total * 2 + 2);
        for (int i = 0; i < int(proxies.size()); ++i) {
            proxies[i].m_uniqueId = i;
            proxies[i].m_collisionFilterGroup = short(-1);
            proxies[i].m_collisionFilterMask = short(-1);
        }
        btBroadphaseProxy *target = &proxies[0];
        const int cleanedCount = degree;
        for (int i = 0; i < initialPairs; ++i) {
            btBroadphaseProxy *p0 = i < degree ? target : &proxies[i * 2 + 1];
            btBroadphaseProxy *p1 = i < degree ? &proxies[i + 1] : &proxies[i * 2 + 2];
            btBroadphasePair *pair = cache.addOverlappingPair(p0, p1);
            if (!pair || !attachAlgorithm(*pair, dispatcher, log, i)) return false;
        }
        if (cache.getNumOverlappingPairs() < 3000) return false;

        // The indexed path is intentionally entered only for sparse, large caches.
        const bool indexedPath = degree <= 64 && cache.getNumOverlappingPairs() >= 2048;
        const int indexedCleansBefore = bt282IndexedProxyCleans();

        if (exerciseGrowth) {
            cache.cleanProxyFromPairs(&proxies.back(), &dispatcher);
            if (bt282IndexedProxyCleans() != indexedCleansBefore + 1) return false;
            const int oldCapacity = cache.getOverlappingPairArray().capacity();
            for (int i = initialPairs; i < total; ++i) {
                btBroadphasePair *pair = cache.addOverlappingPair(&proxies[i * 2 + 1], &proxies[i * 2 + 2]);
                if (!pair || !attachAlgorithm(*pair, dispatcher, log, i)) return false;
            }
            if (cache.getOverlappingPairArray().capacity() <= oldCapacity) return false;
        }

        cache.cleanProxyFromPairs(target, &dispatcher);
        if (int(log.events.size()) != cleanedCount) return false;
        for (int i = 0; i < cleanedCount; ++i)
            if (log.events[i] != i || log.destroyed[i] != 1) return false;
        if (bt282IndexedProxyCleans() != indexedCleansBefore + exerciseGrowth + indexedPath) return false;
        log.events.clear();
        cache.cleanProxyFromPairs(target, &dispatcher);
        if (!log.events.empty()) return false;
        // Reinstall algorithms on the cleaned pairs so removal must destroy them before ghost events.
        for (int i = 0; i < degree; ++i) {
            auto *pair = cache.findPair(target, &proxies[i + 1]);
            if (!pair || pair->m_algorithm || !attachAlgorithm(*pair, dispatcher, log, i)) return false;
        }

        // Cleaning retained all pairs. Removal destroys each algorithm before its ghost notification.
        cache.removeOverlappingPairsContainingProxy(target, &dispatcher);
        if (cache.getNumOverlappingPairs() != total - cleanedCount) return false;
        if (int(log.events.size()) != cleanedCount * 2) return false;
        for (int i = 0; i < cleanedCount; ++i) {
            if (log.events[i * 2] != i || log.events[i * 2 + 1] != -1 ||
                log.destroyed[i] != 2) return false;
        }
        // Release algorithms on unrelated filler pairs before the cache and dispatcher die.
        btBroadphasePairArray &remaining = cache.getOverlappingPairArray();
        for (int i = 0; i < remaining.size(); ++i)
            cache.cleanOverlappingPair(remaining[i], &dispatcher);
        for (int i = 0; i < total; ++i)
            if (log.destroyed[i] != (i < cleanedCount ? 2 : 1)) return false;
        return true;
    }
}// namespace

int main() {
    // Sparse indexed path and high-degree fallback; the latter also forces pair-array growth.
    return runCase(8, false) && runCase(64, true) && runCase(65, true) ? 0 : 1;
}
