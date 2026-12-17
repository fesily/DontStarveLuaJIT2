#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include <cstdint>
#include <cstdio>
#include <vector>

extern void bt282EnableParallelDbvt(bool);
extern int bt282ParallelDbvtCalls();
extern int bt282DbvtOverflows();

namespace {
    struct Reject : btOverlapFilterCallback {
        mutable int calls = 0;
        mutable std::uint64_t hash = 0;
        bool needBroadphaseCollision(btBroadphaseProxy *a, btBroadphaseProxy *b) const override {
            ++calls;
            hash = hash * 1000003 + a->getUid();
            hash = hash * 1000003 + b->getUid();
            return false;
        }
    };

    bool run(bool enabled, Reject &filter) {
        btHashedOverlappingPairCache cache;
        cache.setOverlapFilterCallback(&filter);
        btDbvtBroadphase broadphase(&cache);
        broadphase.m_deferedcollide = true;
        std::vector<btBroadphaseProxy *> proxies;
        // More candidates than the entire parallel buffer, without allocating
        // millions of cached pairs. A partial replay would call the filter twice.
        constexpr int n = 2048;
        for (int i = 0; i < n; ++i)
            proxies.push_back(broadphase.createProxy(btVector3(-1, -1, -1), btVector3(1, 1, 1),
                                                     0, nullptr, 1, -1, nullptr, nullptr));
        // Reach the parallel threshold without inflating the dense cluster.
        for (int i = n; i < 8192; ++i)
            proxies.push_back(broadphase.createProxy(btVector3(i * 3, 0, 0), btVector3(i * 3 + 1, 1, 1),
                                                     0, nullptr, 1, -1, nullptr, nullptr));
        broadphase.optimize();
        bt282EnableParallelDbvt(enabled);
        broadphase.calculateOverlappingPairs(nullptr);
        const bool ok = bt282ParallelDbvtCalls() == 0 && bt282DbvtOverflows() == int(enabled) &&
                        filter.calls == n * (n - 1) / 2 && cache.getNumOverlappingPairs() == 0;
        for (auto *p: proxies) broadphase.destroyProxy(p, nullptr);
        return ok;
    }
}// namespace

int main() {
    Reject stock, parallel;
    if (!run(false, stock) || !run(true, parallel) || stock.hash != parallel.hash) {
        std::fprintf(stderr, "DBVT overflow replay mismatch, filter counts %d / %d\n",
                     stock.calls, parallel.calls);
        return 1;
    }
    std::printf("DBVT overflow fallback matched %d ordered filter calls\n", stock.calls);
}
