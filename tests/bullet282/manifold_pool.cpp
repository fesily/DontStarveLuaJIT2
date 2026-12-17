#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"
#include "LinearMath/btPoolAllocator.h"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

    bool check(bool condition, const char *message) {
        if (!condition) std::cerr << message << '\n';
        return condition;
    }

    bool aligned(const void *ptr) {
        return reinterpret_cast<std::uintptr_t>(ptr) % alignof(btPersistentManifold) == 0;
    }

}// namespace

int main() {
    btDefaultCollisionConstructionInfo info;
    info.m_defaultMaxPersistentManifoldPoolSize = 2;
    btDefaultCollisionConfiguration configuration(info);
    btCollisionDispatcher dispatcher(&configuration);
    btSphereShape shape(btScalar(1));
    btCollisionObject bodyA;
    btCollisionObject bodyB;
    bodyA.setCollisionShape(&shape);
    bodyB.setCollisionShape(&shape);

    btPoolAllocator *pool = dispatcher.getInternalManifoldPool();
    if (!check(pool->getMaxCount() == 2 && pool->getUsedCount() == 0 &&
                       pool->getFreeCount() == 2,
               "initial pool counts are incorrect"))
        return EXIT_FAILURE;

    btPersistentManifold *first = dispatcher.getNewManifold(&bodyA, &bodyB);
    btPersistentManifold *second = dispatcher.getNewManifold(&bodyA, &bodyB);
    btPersistentManifold *overflow = dispatcher.getNewManifold(&bodyA, &bodyB);
    if (!check(first && second && overflow, "manifold allocation failed") ||
        !check(first != second && first != overflow && second != overflow,
               "manifold addresses are not distinct") ||
        !check(aligned(first) && aligned(second) && aligned(overflow),
               "manifold address is misaligned") ||
        !check(pool->validPtr(first) && pool->validPtr(second) &&
                       !pool->validPtr(overflow),
               "pool and overflow allocations were not separated") ||
        !check(dispatcher.getNumManifolds() == 3 && pool->getUsedCount() == 2 &&
                       pool->getFreeCount() == 0,
               "counts after overflow allocation are incorrect"))
        return EXIT_FAILURE;

    dispatcher.releaseManifold(second);
    dispatcher.releaseManifold(overflow);
    if (!check(dispatcher.getNumManifolds() == 1 && pool->getUsedCount() == 1 &&
                       pool->getFreeCount() == 1,
               "counts after out-of-order release are incorrect"))
        return EXIT_FAILURE;

    btPersistentManifold *reuseA = dispatcher.getNewManifold(&bodyA, &bodyB);
    btPersistentManifold *reuseB = dispatcher.getNewManifold(&bodyA, &bodyB);
    if (!check(reuseA && reuseB && reuseA != reuseB && aligned(reuseA) &&
                       aligned(reuseB) && pool->validPtr(reuseA) && !pool->validPtr(reuseB),
               "pool reuse or overflow allocation is incorrect") ||
        !check(dispatcher.getNumManifolds() == 3 && pool->getUsedCount() == 2 &&
                       pool->getFreeCount() == 0,
               "counts after pool reuse are incorrect"))
        return EXIT_FAILURE;

    dispatcher.releaseManifold(reuseA);
    dispatcher.releaseManifold(first);
    dispatcher.releaseManifold(reuseB);
    if (!check(dispatcher.getNumManifolds() == 0 && pool->getUsedCount() == 0 &&
                       pool->getFreeCount() == 2,
               "final pool counts are incorrect"))
        return EXIT_FAILURE;

    return EXIT_SUCCESS;
}
