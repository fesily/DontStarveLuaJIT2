#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btUnionFind.h"
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <numeric>
#include <random>
#include <vector>

extern bool bt282TestSortManifolds(
        btAlignedObjectArray<btPersistentManifold *> &manifolds, int numElements);

namespace {

    struct ElementByRoot {
        bool operator()(const btElement &lhs, const btElement &rhs) const {
            return lhs.m_id < rhs.m_id;
        }
    };

    bool testUnionFindSort(bool merge) {
        btUnionFind actual;
        actual.reset(12);
        if (merge) {
            actual.unite(0, 1);
            actual.unite(2, 3);
            actual.unite(0, 2);
            actual.unite(5, 4);
            actual.unite(8, 9);
        }

        btAlignedObjectArray<btElement> expected;
        expected.resize(actual.getNumElements());
        for (int i = 0; i < actual.getNumElements(); ++i) {
            actual.getElement(i).m_sz = 2 * i + 1;
            expected[i] = actual.getElement(i);
            expected[i].m_id = actual.find(i);
        }
        expected.quickSort(ElementByRoot());
        actual.sortIslands();

        for (int i = 0; i < actual.getNumElements(); ++i) {
            const btElement &got = actual.getElement(i);
            if (got.m_id != expected[i].m_id || got.m_sz != expected[i].m_sz) {
                std::cerr << "union-find root/size mapping differs from Bullet sort\n";
                return false;
            }
        }
        return true;
    }

    bool testManifoldSort(const std::vector<int> &keys, int numElements,
                          bool shouldSort) {
        std::vector<btCollisionObject> objects(keys.size());
        btCollisionObject fixed;
        fixed.setIslandTag(-1);
        std::vector<btPersistentManifold> ownedManifolds;
        btAlignedObjectArray<btPersistentManifold *> manifolds;
        ownedManifolds.reserve(keys.size());
        for (std::size_t i = 0; i < keys.size(); ++i) {
            objects[i].setIslandTag(keys[i]);
            ownedManifolds.emplace_back(&objects[i], &fixed, 0, btScalar(0), btScalar(0));
            manifolds.push_back(&ownedManifolds.back());
        }

        const bool sorted = bt282TestSortManifolds(manifolds, numElements);
        if (sorted != shouldSort) {
            std::cerr << "manifold sort decision mismatch\n";
            return false;
        }
        if (!sorted) {
            for (int i = 0; i < manifolds.size(); ++i) {
                if (manifolds[i] != &ownedManifolds[i]) {
                    std::cerr << "fallback modified the manifold array\n";
                    return false;
                }
            }
            return true;
        }
        int previous = -1;
        for (int i = 0; i < manifolds.size(); ++i) {
            const auto *body = static_cast<const btCollisionObject *>(
                    manifolds[i]->getBody0());
            const int key = body->getIslandTag();
            if (key <= previous) {
                std::cerr << "sorted manifold keys are not strictly increasing\n";
                return false;
            }
            previous = key;
        }
        return true;
    }

    bool testManifoldCases() {
        std::vector<int> shuffled(256);
        std::iota(shuffled.begin(), shuffled.end(), 0);
        std::shuffle(shuffled.begin(), shuffled.end(), std::mt19937(0x282));
        if (!testManifoldSort(shuffled, 256, true)) return false;

        std::vector<int> sorted(256);
        std::iota(sorted.begin(), sorted.end(), 0);
        if (!testManifoldSort(sorted, 256, true)) return false;

        std::vector<int> sparse(256);
        for (int i = 0; i < 256; ++i) sparse[static_cast<std::size_t>(i)] = i * 2;
        std::shuffle(sparse.begin(), sparse.end(), std::mt19937(0x282));
        if (!testManifoldSort(sparse, 512, true)) return false;

        std::vector<int> repeated = sorted;
        repeated.back() = repeated.front();
        if (!testManifoldSort(repeated, 256, false)) return false;

        std::vector<int> negative = sorted;
        negative.back() = -1;
        if (!testManifoldSort(negative, 256, false)) return false;

        std::vector<int> outOfRange = sorted;
        outOfRange.back() = 256;
        if (!testManifoldSort(outOfRange, 256, false)) return false;

        return testManifoldSort(sorted, 1024, false);
    }

}// namespace

int main() {
    if (!testUnionFindSort(false) || !testUnionFindSort(true) || !testManifoldCases()) return EXIT_FAILURE;
    std::cout << "island sorting matches the Bullet reference\n";
    return EXIT_SUCCESS;
}
