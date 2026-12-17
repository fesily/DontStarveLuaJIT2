#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <vector>

extern void bt282EnableParallelDbvt(bool enabled);
extern int bt282ParallelDbvtCalls();

namespace {

    using Clock = std::chrono::steady_clock;

    constexpr int kWarmupCalls = 3;
    constexpr int kRepetitions = 9;
    constexpr btScalar kHalfExtent = btScalar(0.45);

    enum class Layout { SparseGrid,
                        Clusters4,
                        Clusters8 };

    struct ProxyState {
        btBroadphaseProxy *proxy;
        btVector3 center;
    };

    struct Scene {
        btDbvtBroadphase broadphase;
        std::vector<ProxyState> proxies;

        Scene(int proxyCount, Layout layout) {
            broadphase.m_deferedcollide = true;
            proxies.reserve(static_cast<std::size_t>(proxyCount));
            const int clusterCount = layout == Layout::Clusters4 ? 4 : 8;
            const int side = layout == Layout::SparseGrid
                                     ? static_cast<int>(std::ceil(std::sqrt(proxyCount / 2.0)))
                                     : 0;
            for (int i = 0; i < proxyCount; ++i) {
                btVector3 center;
                if (layout == Layout::SparseGrid) {
                    const int pair = i / 2;
                    center = btVector3(btScalar((pair % side) * 4 + (i % 2) * 0.8),
                                       btScalar((pair / side) * 4), btScalar(0));
                } else {
                    const int pair = i / 2;
                    const int cluster = pair % clusterCount;
                    const int index = pair / clusterCount;
                    const int gridSide = static_cast<int>(std::ceil(std::sqrt(proxyCount / (2.0 * clusterCount))));
                    center = btVector3(btScalar(cluster * 1000 + (index % gridSide) * 4 + (i % 2) * 0.8),
                                       btScalar((index / gridSide) * 4), btScalar(0));
                }
                const btVector3 extent(kHalfExtent, kHalfExtent, kHalfExtent);
                btBroadphaseProxy *proxy = broadphase.createProxy(
                        center - extent, center + extent, 0, nullptr,
                        btBroadphaseProxy::DefaultFilter, btBroadphaseProxy::AllFilter,
                        nullptr, nullptr);
                proxies.push_back({proxy, center});
            }
            broadphase.optimize();
            broadphase.calculateOverlappingPairs(nullptr);
            requirePairs("initial scene");
        }

        ~Scene() {
            for (ProxyState &state: proxies)
                broadphase.destroyProxy(state.proxy, nullptr);
        }

        void refresh(int phase) {
            const btVector3 extent(kHalfExtent, kHalfExtent, kHalfExtent);
            const btScalar delta = (phase & 1) ? btScalar(0.001) : btScalar(-0.001);
            for (std::size_t i = 0; i < proxies.size(); ++i) {
                const btVector3 center = proxies[i].center + btVector3(delta, 0, 0);
                broadphase.setAabb(proxies[i].proxy, center - extent, center + extent, nullptr);
            }
        }

        void requirePairs(const char *context) const {
            const int count = broadphase.getOverlappingPairCache()->getNumOverlappingPairs();
            if (count != int(proxies.size() / 2)) {
                std::fprintf(stderr, "%s: unexpected pair count %d\n", context, count);
                std::abort();
            }
        }
    };

    const char *layoutName(Layout layout) {
        switch (layout) {
            case Layout::SparseGrid:
                return "grid";
            case Layout::Clusters4:
                return "clusters4";
            case Layout::Clusters8:
                return "clusters8";
        }
        return "unknown";
    }

    double median(std::vector<double> values) {
        std::sort(values.begin(), values.end());
        return values[values.size() / 2];
    }

    double measure(Scene &scene, bool parallel, int phase) {
        bt282EnableParallelDbvt(parallel);
        double elapsed = 0;
        for (int i = -kWarmupCalls; i < kRepetitions; ++i) {
            scene.refresh(phase + i);
            const auto begin = Clock::now();
            scene.broadphase.calculateOverlappingPairs(nullptr);
            const auto end = Clock::now();
            if (i >= 0) elapsed += std::chrono::duration<double, std::nano>(end - begin).count();
        }
        scene.requirePairs("timed run");

        const int expected = parallel && scene.proxies.size() >= 8192 ? kWarmupCalls + kRepetitions : 0;
        if (bt282ParallelDbvtCalls() != expected) {
            std::fprintf(stderr, "parallel submissions: expected %d, got %d\n",
                         expected, bt282ParallelDbvtCalls());
            std::abort();
        }
        return elapsed / kRepetitions;
    }

    void benchmark(int proxyCount, Layout layout) {
        Scene scene(proxyCount, layout);
        std::vector<double> serial, parallel;
        for (int round = 0; round < 5; ++round) {
            if ((round & 1) == 0) {
                serial.push_back(measure(scene, false, round * 2));
                parallel.push_back(measure(scene, true, round * 2 + 1));
            } else {
                parallel.push_back(measure(scene, true, round * 2));
                serial.push_back(measure(scene, false, round * 2 + 1));
            }
        }
        std::printf("layout=%s proxies=%d serial=%.1f ns parallel=%.1f ns speedup=%.3fx\n",
                    layoutName(layout), proxyCount, median(serial), median(parallel),
                    median(serial) / median(parallel));
    }

}// namespace

int main() {
    for (int proxyCount: {4096, 8192, 16384}) {
        benchmark(proxyCount, Layout::SparseGrid);
        benchmark(proxyCount, Layout::Clusters4);
        benchmark(proxyCount, Layout::Clusters8);
    }
    return 0;
}
