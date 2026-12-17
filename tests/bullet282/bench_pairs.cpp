#include "BulletCollision/BroadphaseCollision/btOverlappingPairCache.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {

    using Clock = std::chrono::steady_clock;
    using ProxyList = std::vector<btBroadphaseProxy>;

    ProxyList makeProxies(int count) {
        ProxyList proxies;
        proxies.reserve(static_cast<std::size_t>(count));
        const btVector3 zero(0, 0, 0);
        for (int i = 0; i < count; ++i) {
            proxies.emplace_back(zero, zero, nullptr, btBroadphaseProxy::DefaultFilter,
                                 btBroadphaseProxy::AllFilter);
            proxies.back().m_uniqueId = i;
        }
        return proxies;
    }

    void requireSize(const btHashedOverlappingPairCache &cache, int expected,
                     const char *workload) {
        if (cache.getNumOverlappingPairs() != expected) {
            std::fprintf(stderr, "%s: expected %d pairs, got %d\n", workload,
                         expected, cache.getNumOverlappingPairs());
            std::abort();
        }
    }

    template<typename Work>
    double medianNanoseconds(int repetitions, Work work) {
        std::vector<double> samples;
        samples.reserve(static_cast<std::size_t>(repetitions));
        for (int i = 0; i < repetitions; ++i)
            samples.push_back(work());
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2];
    }

    int repetitionsFor(int pairCount) {
        return std::max(5, std::min(15, 196608 / pairCount));
    }

    double elapsedNanoseconds(Clock::time_point start, Clock::time_point stop) {
        return std::chrono::duration<double, std::nano>(stop - start).count();
    }

    void initialAdds(int pairCount) {
        const int repetitions = repetitionsFor(pairCount);
        const double ns = medianNanoseconds(repetitions, [=]() {
            ProxyList proxies = makeProxies(pairCount + 1);
            btHashedOverlappingPairCache cache;
            const auto start = Clock::now();
            for (int i = 0; i < pairCount; ++i)
                cache.addOverlappingPair(&proxies[i], &proxies[i + 1]);
            const auto stop = Clock::now();
            requireSize(cache, pairCount, "initial adds");
            return elapsedNanoseconds(start, stop);
        });
        std::printf("initial-adds pairs=%d median=%.1f us (%d reps)\n", pairCount,
                    ns / 1000.0, repetitions);
    }

    void lowDegreeBatchRemove(int pairCount) {
        constexpr int removedProxyCount = 512;
        constexpr int removedPairCount = removedProxyCount * 2;
        const int repetitions = repetitionsFor(pairCount);
        const double ns = medianNanoseconds(repetitions, [=]() {
            ProxyList proxies = makeProxies(pairCount + 1);
            btHashedOverlappingPairCache cache;
            for (int i = 0; i < pairCount; ++i)
                cache.addOverlappingPair(&proxies[i], &proxies[i + 1]);
            const auto start = Clock::now();
            for (int i = 0; i < removedProxyCount; ++i)
                cache.removeOverlappingPairsContainingProxy(&proxies[2 * i + 1], nullptr);
            const auto stop = Clock::now();
            requireSize(cache, pairCount - removedPairCount, "low-degree batch remove");
            return elapsedNanoseconds(start, stop);
        });
        std::printf("low-degree-batch-remove pairs=%d proxies=%d removed-pairs=%d median=%.1f us (%d reps; cold)\n",
                    pairCount, removedProxyCount, removedPairCount, ns / 1000.0,
                    repetitions);
    }

    void alternatingChurn(int pairCount, bool cleanBeforeTiming) {
        const int repetitions = repetitionsFor(pairCount);
        const int rounds = std::max(1, std::min(32, 262144 / pairCount));
        const double ns = medianNanoseconds(repetitions, [=]() {
            ProxyList proxies = makeProxies(pairCount + 1);
            btHashedOverlappingPairCache cache;
            for (int i = 0; i < pairCount; ++i)
                cache.addOverlappingPair(&proxies[i], &proxies[i + 1]);
            if (cleanBeforeTiming)
                cache.cleanProxyFromPairs(&proxies[0], nullptr);
            const auto start = Clock::now();
            for (int round = 0; round < rounds; ++round) {
                for (int i = 0; i < pairCount; i += 2)
                    cache.removeOverlappingPair(&proxies[i], &proxies[i + 1], nullptr);
                for (int i = 0; i < pairCount; i += 2)
                    cache.addOverlappingPair(&proxies[i], &proxies[i + 1]);
            }
            const auto stop = Clock::now();
            requireSize(cache, pairCount, "alternating churn");
            return elapsedNanoseconds(start, stop);
        });
        std::printf("alternating-churn-%s pairs=%d rounds=%d median=%.1f us (%d reps)\n",
                    cleanBeforeTiming ? "cleaned" : "cold", pairCount, rounds,
                    ns / 1000.0, repetitions);
    }

    void warmedSinglePairMaintenance(int pairCount) {
        const int repetitions = repetitionsFor(pairCount);
        // The setup grows capacity to twice pairCount. Stay below the
        // maintenance budget so the entire timed interval uses the index.
        const int operations = pairCount / 8;
        const double ns = medianNanoseconds(repetitions, [=]() {
            ProxyList proxies = makeProxies(pairCount + 2);
            btHashedOverlappingPairCache cache;
            for (int i = 0; i < pairCount; ++i)
                cache.addOverlappingPair(&proxies[i], &proxies[i + 1]);
            cache.addOverlappingPair(&proxies[pairCount], &proxies[pairCount + 1]);
            cache.removeOverlappingPairsContainingProxy(&proxies[pairCount + 1], nullptr);
            requireSize(cache, pairCount, "warmed single-pair setup");
            const auto start = Clock::now();
            for (int i = 0; i < operations; ++i) {
                cache.addOverlappingPair(&proxies[pairCount], &proxies[pairCount + 1]);
                cache.removeOverlappingPair(&proxies[pairCount], &proxies[pairCount + 1], nullptr);
            }
            const auto stop = Clock::now();
            requireSize(cache, pairCount, "warmed single-pair maintenance");
            return elapsedNanoseconds(start, stop);
        });
        std::printf("warmed-single-pair pairs=%d add-remove=%.1f ns/pair-operation (%d reps)\n",
                    pairCount, ns / (2.0 * operations), repetitions);
    }

    void highDegreeBatchRemove(int pairCount) {
        const int repetitions = repetitionsFor(pairCount);
        const double ns = medianNanoseconds(repetitions, [=]() {
            ProxyList proxies = makeProxies(pairCount + 1);
            btHashedOverlappingPairCache cache;
            for (int i = 1; i <= pairCount; ++i)
                cache.addOverlappingPair(&proxies[0], &proxies[i]);
            const auto start = Clock::now();
            cache.removeOverlappingPairsContainingProxy(&proxies[0], nullptr);
            const auto stop = Clock::now();
            requireSize(cache, 0, "high-degree batch remove");
            return elapsedNanoseconds(start, stop);
        });
        std::printf("high-degree-batch-remove pairs=%d median=%.1f us (%d reps; cold)\n",
                    pairCount, ns / 1000.0, repetitions);
    }

}// namespace

int main() {
    const int sizes[] = {4096, 16384, 65536};
    std::printf("btHashedOverlappingPairCache benchmark (compile once per library build)\n");
    for (int pairCount: sizes) {
        initialAdds(pairCount);
        lowDegreeBatchRemove(pairCount);
        alternatingChurn(pairCount, false);
        alternatingChurn(pairCount, true);
        warmedSinglePairMaintenance(pairCount);
        highDegreeBatchRemove(pairCount);
    }
    return 0;
}
