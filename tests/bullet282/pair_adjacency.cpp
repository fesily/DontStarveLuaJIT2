#include "BulletCollision/BroadphaseCollision/btOverlappingPairCache.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <random>
#include <string>
#include <utility>
#include <vector>

extern int bt282IndexedProxyRemovals();
extern int bt282AdjacencyDiscards();

namespace {
    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << "pair_adjacency: " << message << '\n';
            std::abort();
        }
    }

    class ReferencePairCache final : public btHashedOverlappingPairCache {
    public:
        void processAllOverlappingPairs(btOverlapCallback *callback, btDispatcher *dispatcher) override {
            btHashedOverlappingPairCache::processAllOverlappingPairs(callback, dispatcher);
        }
    };

    class GhostLog final : public btOverlappingPairCallback {
    public:
        std::vector<std::pair<int, int>> removed;
        btBroadphasePair *addOverlappingPair(btBroadphaseProxy *, btBroadphaseProxy *) override { return nullptr; }
        void *removeOverlappingPair(btBroadphaseProxy *a, btBroadphaseProxy *b, btDispatcher *) override {
            removed.emplace_back(a->getUid(), b->getUid());
            return nullptr;
        }
        void removeOverlappingPairsContainingProxy(btBroadphaseProxy *, btDispatcher *) override {}
    };

    class Harness {
        btHashedOverlappingPairCache m_actual;
        ReferencePairCache m_reference;
        GhostLog m_actualGhost, m_referenceGhost;
        std::vector<btBroadphaseProxy> m_proxies;

    public:
        explicit Harness(int proxyCount) : m_proxies(static_cast<size_t>(proxyCount)) {
            static_cast<btOverlappingPairCache &>(m_actual).setInternalGhostPairCallback(&m_actualGhost);
            static_cast<btOverlappingPairCache &>(m_reference).setInternalGhostPairCallback(&m_referenceGhost);
            for (int i = 0; i < proxyCount; ++i) {
                m_proxies[i].m_uniqueId = i;
                m_proxies[i].m_collisionFilterGroup = short(-1);
                m_proxies[i].m_collisionFilterMask = short(-1);
            }
        }
        btBroadphaseProxy *proxy(int id) { return &m_proxies.at(static_cast<size_t>(id)); }
        int capacity() const { return m_actual.getOverlappingPairArray().capacity(); }
        void add(int a, int b) {
            m_actual.addOverlappingPair(proxy(a), proxy(b));
            m_reference.addOverlappingPair(proxy(a), proxy(b));
        }
        void remove(int a, int b) {
            m_actual.removeOverlappingPair(proxy(a), proxy(b), nullptr);
            m_reference.removeOverlappingPair(proxy(a), proxy(b), nullptr);
            compare(true);
        }
        void removeProxy(int id) { removeProxies({id}); }
        void removeProxies(const std::vector<int> &ids) {
            for (int id: ids) {
                m_actual.removeOverlappingPairsContainingProxy(proxy(id), nullptr);
                m_reference.removeOverlappingPairsContainingProxy(proxy(id), nullptr);
                compare(true);
            }
        }
        void compare(bool fullOrder) {
            const auto &a = m_actual.getOverlappingPairArray();
            const auto &b = m_reference.getOverlappingPairArray();
            require(a.size() == b.size(), "pair count differs");
            if (fullOrder)
                for (int i = 0; i < a.size(); ++i)
                    require(a[i].m_pProxy0->getUid() == b[i].m_pProxy0->getUid() &&
                                    a[i].m_pProxy1->getUid() == b[i].m_pProxy1->getUid(),
                            "pair array order differs");
            require(m_actualGhost.removed == m_referenceGhost.removed, "ghost removal order differs");
            m_actualGhost.removed.clear();
            m_referenceGhost.removed.clear();
        }
        void sampleFinds(std::mt19937 &rng, int samples) {
            for (int i = 0; i < samples; ++i) {
                const auto &pairs = m_reference.getOverlappingPairArray();
                if (pairs.size()) {
                    const int slot = rng() % pairs.size();
                    const auto &pair = pairs[slot];
                    require(m_actual.findPair(pair.m_pProxy1, pair.m_pProxy0) == &m_actual.getOverlappingPairArray()[slot],
                            "live pair missing or moved in hash chain");
                }
                int a = static_cast<int>(rng() % m_proxies.size());
                int b = static_cast<int>(rng() % m_proxies.size());
                if (a == b) continue;
                require((m_actual.findPair(proxy(a), proxy(b)) != nullptr) ==
                                (m_reference.findPair(proxy(a), proxy(b)) != nullptr),
                        "findPair differs");
            }
        }
        void sortAndCompare() {
            static_cast<btOverlappingPairCache &>(m_actual).sortOverlappingPairs(nullptr);
            static_cast<btOverlappingPairCache &>(m_reference).sortOverlappingPairs(nullptr);
            compare(true);
        }
    };

    void deterministicCases() {
        Harness h(18000);
        for (int i = 0; i < 8192; ++i) h.add(i, 9000 + i);
        h.compare(true);
        std::mt19937 rng(0x282);
        h.sampleFinds(rng, 256);
        for (int i = 0; i < 300; ++i) h.removeProxy(i);

        // Duplicate insertion and last element swap removal.
        h.add(17000, 17001);
        h.add(17000, 17001);
        h.compare(false);
        h.remove(17000, 17001);
        h.removeProxy(8191);

        const int discards = bt282AdjacencyDiscards();
        for (int i = 0; i < h.capacity() / 8; ++i) {
            h.add(17000, 17001);
            h.remove(17000, 17001);
        }
        require(bt282AdjacencyDiscards() == discards + 1, "pair churn kept a stale index");
        h.add(17000, 17001);
        const int removals = bt282IndexedProxyRemovals();
        h.removeProxy(17000);
        require(bt282IndexedProxyRemovals() == removals + 1, "did not rebuild after churn");

        // Exact adjacency degree boundary (64 uses index, 65 must fall back).
        for (int degree: {64, 65}) {
            Harness edge(5000);
            for (int i = 1; i <= degree; ++i) edge.add(0, i);
            for (int i = degree + 1; i < 2500; ++i) edge.add(i, i + 2500);
            edge.compare(true);
            const int before = bt282IndexedProxyRemovals();
            edge.removeProxy(0);
            require(bt282IndexedProxyRemovals() == before + (degree == 64), "wrong 64/65 degree path");
            edge.sampleFinds(rng, 64);
        }

        // Dense star and repeated creation/destruction; then compare through sort and growth.
        Harness star(5000);
        for (int i = 1; i < 1200; ++i) star.add(0, i);
        const int oldCapacity = star.capacity();
        for (int i = 1200; i < 3000; ++i) star.add(i, i + 2000);
        require(star.capacity() > oldCapacity, "pair array did not grow");
        star.removeProxy(2000);
        star.sortAndCompare();
        star.removeProxy(2001);
        star.removeProxy(0);
        for (int n = 0; n < 4; ++n) {
            Harness temporary(96);
            for (int i = 0; i < 80; ++i) temporary.add(i, i + 16);
            temporary.removeProxies({n, n + 1, n + 2});
        }

        // Matching tails move into the first hole repeatedly. Both endpoints
        // of (0, 4096) also occupy the same adjacency bucket.
        Harness tail(6000);
        for (int i = 0; i < 3000; ++i) tail.add(i, 3000 + i);
        tail.compare(true);
        tail.remove(2999, 5999);
        tail.removeProxy(10);
        tail.add(0, 4096);
        tail.add(0, 4097);
        tail.add(0, 4098);
        tail.removeProxy(0);
        tail.removeProxy(4096);
        tail.sampleFinds(rng, 512);
    }

    void randomized(uint32_t seed, int operations) {
        Harness h(10000);
        // Background population is isolated from randomized proxy ids, keeping the
        // cache above the index activation threshold throughout the random phase.
        for (int i = 0; i < 4096; ++i) h.add(i, 5000 + i);
        h.compare(true);
        std::mt19937 rng(seed);
        for (int i = 0; i < operations; ++i) {
            const int a = 4096 + static_cast<int>(rng() % 900);
            const int b = 9096 + static_cast<int>(rng() % 900);
            if (i % 13 == 0) {
                h.add(a, b);
                h.remove(b, a);
            } else if (rng() & 1u)
                h.add(a, b);
            else
                h.removeProxy((rng() & 1u) ? a : b);
            h.compare(false);
            if ((i & 31) == 0) h.sampleFinds(rng, 4);
        }
        h.removeProxies({4096, 4097, 4098, 4099});
        h.sampleFinds(rng, 128);
    }
}// namespace

int main(int argc, char **argv) {
    const bool stress = argc > 1 && std::string(argv[1]) == "--stress";
    const int before = bt282IndexedProxyRemovals();
    deterministicCases();
    if (stress) {
        constexpr int seeds = 16;
        constexpr int operationsPerSeed = 4096;
        for (uint32_t seed = 1; seed <= seeds; ++seed) {
            const int seedBefore = bt282IndexedProxyRemovals();
            randomized(seed * 0x9e3779b9u, operationsPerSeed);
            require(bt282IndexedProxyRemovals() > seedBefore, "random seed missed indexed removal path");
        }
    } else {
        const int seedBefore = bt282IndexedProxyRemovals();
        randomized(0x282a11u, 1800);
        require(bt282IndexedProxyRemovals() > seedBefore, "random seed missed indexed removal path");
    }
    const int after = bt282IndexedProxyRemovals();
    require(after > before, "indexed proxy removal counter did not increase");
    std::cout << "pair adjacency differential checks passed; indexed removals: " << after - before << '\n';
    return 0;
}
