// Host smoke for the exact overlay applied by the Android builder.
#include "bullet_collision_diag.h"
#include "btBulletCollisionCommon.h"

#include <cstdio>
#include <thread>
#include <vector>

static int callbacks;
static bool processed(btManifoldPoint &, void *, void *) {
    ++callbacks;
    return true;
}

int main() {
    using namespace collision_diag;
    btDefaultCollisionConfiguration configuration;
    btCollisionDispatcher dispatcher(&configuration);
    btDbvtBroadphase broadphase;
    btCollisionWorld world(&dispatcher, &broadphase, &configuration);
    btBoxShape shape(btVector3(0.5f, 0.5f, 0.5f));
    constexpr int side = 24;
    std::vector<btCollisionObject> objects(side * side);
    for (int i = 0; i < side * side; ++i) {
        auto &body = objects[i];
        body.setCollisionFlags(0);
        body.setCollisionShape(&shape);
        body.getWorldTransform().setIdentity();
        body.getWorldTransform().setOrigin(btVector3((i % side) * 0.9f, (i / side) * 0.9f, 0));
        world.addCollisionObject(&body);
    }

    context.world = &world;
    {
        WorldScope outer(&world);
        std::thread other([] { add(stats.mode); });
        other.join();
        {
            WorldScope nested(&broadphase);
            add(stats.mode);
        }
        if (stats.mode || !context.active) return 1;
    }
    world.performDiscreteCollisionDetection();
    world.performDiscreteCollisionDetection();
    if (stats.steps != 2 || stats.few_manifolds != 1 || stats.scheduled != 1 ||
        stats.runs != 1 || stats.longest < 1024 || stats.longest != stats.run_pairs)
        return 2;
    gContactProcessedCallback = processed;
    for (int i = 2; i < 18; ++i) world.performDiscreteCollisionDetection();
    gContactProcessedCallback = nullptr;
    for (auto &body : objects) world.removeCollisionObject(&body);
    if (stats.processed != 16 || stats.samples != 2 || stats.callbacks == 0 ||
        stats.callbacks > static_cast<Count>(callbacks) || stats.sample_pairs != stats.primitive)
        return 3;
    std::printf("cold=%llu scheduled=%llu pairs=%llu processed=%llu sampled_callbacks=%llu\n",
                stats.few_manifolds, stats.scheduled, stats.run_pairs, stats.processed, stats.callbacks);
}
