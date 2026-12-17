#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <vector>

#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"

extern void bt282EnableSingleChild(bool enabled);

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int kWarmupSteps = 10;
    constexpr int kStepsPerRound = 10;
    constexpr int kRounds = 5;

    unsigned long long events = 0;

    bool recordContact(btManifoldPoint &, void *, void *) {
        ++events;
        return false;
    }

    struct ObjectShape {
        btCapsuleShape capsule{btScalar(0.5), btScalar(1.0)};
        btCompoundShape compound;

        ObjectShape() {
            btTransform child;
            child.setIdentity();
            child.setOrigin(btVector3(0, capsule.getRadius() + capsule.getHalfHeight(), 0));
            compound.addChildShape(child, &capsule);
        }
    };

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};
        std::vector<std::unique_ptr<ObjectShape>> shapes;
        std::vector<std::unique_ptr<btCollisionObject>> objects;

        explicit Scene(int pairCount) {
            shapes.reserve(static_cast<std::size_t>(pairCount) * 2);
            objects.reserve(static_cast<std::size_t>(pairCount) * 2);
            for (int pair = 0; pair < pairCount; ++pair) {
                const btScalar x = btScalar(pair % 128) * btScalar(4);
                const btScalar z = btScalar(pair / 128) * btScalar(4);
                addObject(btVector3(x, 0, z));
                addObject(btVector3(x + btScalar(0.8), btScalar(0.15), z));
            }
            for (int i = 0; i < kWarmupSteps; ++i)
                world.performDiscreteCollisionDetection();
        }

        ~Scene() {
            for (const auto &object: objects) world.removeCollisionObject(object.get());
        }

        void addObject(const btVector3 &origin) {
            auto shape = std::make_unique<ObjectShape>();
            auto object = std::make_unique<btCollisionObject>();
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(origin);
            object->setWorldTransform(transform);
            object->setCollisionShape(&shape->compound);
            object->setCollisionFlags(0);
            world.addCollisionObject(object.get());
            shapes.emplace_back(std::move(shape));
            objects.emplace_back(std::move(object));
        }
    };

    double run(Scene &scene, bool optimize, bool dispatchOnly) {
        bt282EnableSingleChild(optimize);
        const auto begin = Clock::now();
        for (int i = 0; i < kStepsPerRound; ++i) {
            if (dispatchOnly)
                scene.dispatcher.dispatchAllCollisionPairs(scene.world.getPairCache(),
                                                           scene.world.getDispatchInfo(),
                                                           &scene.dispatcher);
            else
                scene.world.performDiscreteCollisionDetection();
        }
        return static_cast<double>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count()) /
               kStepsPerRound;
    }

    double median(std::vector<double> samples) {
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2];
    }

    unsigned long long countCallbacks(Scene &scene, bool optimize) {
        events = 0;
        bt282EnableSingleChild(optimize);
        scene.world.performDiscreteCollisionDetection();
        return events;
    }

}// namespace

int main() {
    gContactProcessedCallback = recordContact;
    const int pairCounts[] = {256, 2048, 8192};

    std::printf("pairs,dispatch_original_ns,dispatch_optimized_ns,whole_original_ns,whole_optimized_ns,callbacks\n");
    for (int pairCount: pairCounts) {
        Scene scene(pairCount);
        const int overlaps = scene.world.getPairCache()->getNumOverlappingPairs();
        if (overlaps != pairCount) {
            std::fprintf(stderr, "expected %d overlapping pairs, got %d\n", pairCount, overlaps);
            return 1;
        }

        const auto originalCallbacks = countCallbacks(scene, false);
        const auto optimizedCallbacks = countCallbacks(scene, true);
        if (!originalCallbacks || !optimizedCallbacks || originalCallbacks != optimizedCallbacks) {
            std::fprintf(stderr, "callback mismatch for %d pairs: %llu vs %llu\n", pairCount,
                         originalCallbacks, optimizedCallbacks);
            return 1;
        }

        std::vector<double> originalDispatch, optimizedDispatch, originalWhole, optimizedWhole;
        for (int i = 0; i < kWarmupSteps; ++i) {
            run(scene, false, true);
            run(scene, true, true);
            run(scene, false, false);
            run(scene, true, false);
        }
        for (int round = 0; round < kRounds; ++round) {
            if ((round & 1) == 0) {
                originalDispatch.push_back(run(scene, false, true));
                optimizedDispatch.push_back(run(scene, true, true));
                originalWhole.push_back(run(scene, false, false));
                optimizedWhole.push_back(run(scene, true, false));
            } else {
                optimizedWhole.push_back(run(scene, true, false));
                originalWhole.push_back(run(scene, false, false));
                optimizedDispatch.push_back(run(scene, true, true));
                originalDispatch.push_back(run(scene, false, true));
            }
        }

        std::printf("%d,%.1f,%.1f,%.1f,%.1f,%llu\n", pairCount,
                    median(originalDispatch), median(optimizedDispatch), median(originalWhole),
                    median(optimizedWhole), originalCallbacks);
    }
    gContactProcessedCallback = nullptr;
}
