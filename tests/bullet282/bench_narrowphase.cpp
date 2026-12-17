#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btParallelNarrowphase.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int kWarmupSteps = 20;
    constexpr int kStepsPerRound = 20;
    constexpr int kRounds = 5;

    unsigned events = 0;
    bool recordContact(btManifoldPoint &, void *, void *) {
        ++events;
        return false;
    }

    class SerialDispatcher : public btCollisionDispatcher {
    public:
        using btCollisionDispatcher::btCollisionDispatcher;
    };

    enum class ShapeKind { Box,
                           Sphere,
                           Capsule };

    const char *shapeName(ShapeKind kind) {
        switch (kind) {
            case ShapeKind::Box:
                return "box-box";
            case ShapeKind::Sphere:
                return "sphere-sphere";
            case ShapeKind::Capsule:
                return "capsule-capsule";
        }
        return "unknown";
    }

    std::unique_ptr<btCollisionShape> makeShape(ShapeKind kind) {
        switch (kind) {
            case ShapeKind::Box:
                return std::unique_ptr<btCollisionShape>(new btBoxShape(btVector3(0.5, 0.5, 0.5)));
            case ShapeKind::Sphere:
                return std::unique_ptr<btCollisionShape>(new btSphereShape(btScalar(0.5)));
            case ShapeKind::Capsule:
                return std::unique_ptr<btCollisionShape>(new btCapsuleShape(btScalar(0.5), btScalar(1.0)));
        }
        return nullptr;
    }

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        std::unique_ptr<btCollisionDispatcher> dispatcher;
        btDbvtBroadphase broadphase;
        std::unique_ptr<btCollisionShape> shape;
        std::unique_ptr<btCollisionWorld> world;
        std::vector<std::unique_ptr<btCollisionObject>> objects;

        Scene(ShapeKind kind, int pairCount, bool serial)
            : dispatcher(serial
                                 ? std::unique_ptr<btCollisionDispatcher>(new SerialDispatcher(&configuration))
                                 : std::unique_ptr<btCollisionDispatcher>(new btCollisionDispatcher(&configuration))),
              shape(makeShape(kind)),
              world(new btCollisionWorld(dispatcher.get(), &broadphase, &configuration)) {
            objects.reserve(static_cast<std::size_t>(pairCount) * 2);
            for (int pair = 0; pair < pairCount; ++pair) {
                const btScalar x = btScalar((pair % 128) * 4);
                const btScalar z = btScalar((pair / 128) * 4);
                addObject(btVector3(x, 0, z));
                addObject(btVector3(x + btScalar(0.75), 0, z));
            }

            // Create pair algorithms before timing either dispatch path.
            for (int i = 0; i < kWarmupSteps; ++i)
                world->performDiscreteCollisionDetection();
        }

        ~Scene() {
            for (const auto &object: objects)
                world->removeCollisionObject(object.get());
        }

        void addObject(const btVector3 &origin) {
            std::unique_ptr<btCollisionObject> object(new btCollisionObject);
            object->setCollisionShape(shape.get());
            object->setCollisionFlags(0);// Dynamic collision object, without a rigid body.
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(origin);
            object->setWorldTransform(transform);
            world->addCollisionObject(object.get());
            objects.emplace_back(std::move(object));
        }

        void dispatchPairs() {
            dispatcher->dispatchAllCollisionPairs(world->getPairCache(), world->getDispatchInfo(),
                                                  dispatcher.get());
        }
    };

    double runDirect(Scene &scene) {
        const auto begin = Clock::now();
        for (int i = 0; i < kStepsPerRound; ++i)
            scene.dispatchPairs();
        return static_cast<double>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count()) /
               kStepsPerRound;
    }

    double runWhole(Scene &scene) {
        const auto begin = Clock::now();
        for (int i = 0; i < kStepsPerRound; ++i)
            scene.world->performDiscreteCollisionDetection();
        return static_cast<double>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count()) /
               kStepsPerRound;
    }

    double median(std::vector<double> samples) {
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2];
    }

}// namespace

int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "--observer") == 0)
        gContactProcessedCallback = recordContact;
    else if (argc != 1)
        return 2;
    const int pairCounts[] = {2048, 8192};
    const ShapeKind shapes[] = {ShapeKind::Box, ShapeKind::Sphere, ShapeKind::Capsule};

    std::printf("shape,pair_count,dispatch_default_ns,dispatch_serial_ns,whole_default_ns,whole_serial_ns\n");
    for (ShapeKind kind: shapes) {
        for (int pairCount: pairCounts) {
            Scene exact(kind, pairCount, false);
            Scene serial(kind, pairCount, true);
            btScopedContactObserver282 observer(*exact.dispatcher, recordContact);
            const int exactPairs = exact.world->getPairCache()->getNumOverlappingPairs();
            const int serialPairs = serial.world->getPairCache()->getNumOverlappingPairs();
            if (exactPairs != pairCount || serialPairs != pairCount) {
                std::fprintf(stderr, "%s expected %d pairs, got %d and %d\n", shapeName(kind),
                             pairCount, exactPairs, serialPairs);
                return 1;
            }

            std::vector<double> exactDispatch, serialDispatch, exactWhole, serialWhole;
            for (int round = 0; round < kRounds; ++round) {
                if ((round & 1) == 0) {
                    exactDispatch.push_back(runDirect(exact));
                    serialDispatch.push_back(runDirect(serial));
                    exactWhole.push_back(runWhole(exact));
                    serialWhole.push_back(runWhole(serial));
                } else {
                    serialWhole.push_back(runWhole(serial));
                    exactWhole.push_back(runWhole(exact));
                    serialDispatch.push_back(runDirect(serial));
                    exactDispatch.push_back(runDirect(exact));
                }
            }

            std::printf("%s,%d,%.1f,%.1f,%.1f,%.1f\n", shapeName(kind), pairCount,
                        median(exactDispatch), median(serialDispatch), median(exactWhole),
                        median(serialWhole));
        }
    }
    if (gContactProcessedCallback && !events) return 1;
}
