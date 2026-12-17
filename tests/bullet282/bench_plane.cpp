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
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/CollisionShapes/btStaticPlaneShape.h"

extern void bt282EnablePlaneContacts(bool enabled);
extern int bt282PlaneLeafCalls();
extern int bt282PlaneSupportCalls();

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int kObjectCount = 2048;
    constexpr int kWarmupSteps = 10;
    constexpr int kStepsPerRound = 10;
    constexpr int kRounds = 7;

    unsigned long long events = 0;

    bool recordContact(btManifoldPoint &, void *, void *) {
        ++events;
        return false;
    }

    enum class ShapeKind { Sphere,
                           VerticalCapsule,
                           TiltedCapsule };

    const char *shapeName(ShapeKind kind) {
        switch (kind) {
            case ShapeKind::Sphere:
                return "sphere";
            case ShapeKind::VerticalCapsule:
                return "vertical_capsule";
            case ShapeKind::TiltedCapsule:
                return "tilted_capsule";
        }
        return "unknown";
    }

    struct ObjectShape {
        std::unique_ptr<btCollisionShape> child;
        btCompoundShape compound;

        explicit ObjectShape(ShapeKind kind) {
            if (kind == ShapeKind::Sphere)
                child.reset(new btSphereShape(btScalar(0.5)));
            else
                child.reset(new btCapsuleShape(btScalar(0.5), btScalar(1.0)));

            btTransform childTransform;
            childTransform.setIdentity();
            compound.addChildShape(childTransform, child.get());
        }
    };

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};
        btStaticPlaneShape plane{btVector3(0, 1, 0), btScalar(0)};
        std::vector<std::unique_ptr<ObjectShape>> shapes;
        std::vector<std::unique_ptr<btCollisionObject>> objects;

        explicit Scene(ShapeKind kind) {
            shapes.reserve(kObjectCount);
            objects.reserve(kObjectCount + 1);
            addObject(&plane, btVector3(0, 0, 0), btQuaternion::getIdentity());

            const btScalar angle = btScalar(0.35);
            const btQuaternion tilt(btVector3(0, 0, 1), angle);
            for (int i = 0; i < kObjectCount; ++i) {
                const btScalar x = btScalar(i % 64) * btScalar(4);
                const btScalar z = btScalar(i / 64) * btScalar(4);
                const btScalar centerY = kind == ShapeKind::Sphere
                                                 ? btScalar(0.5) - btScalar(0.01)
                                                 : (kind == ShapeKind::VerticalCapsule
                                                            ? btScalar(1.0) - btScalar(0.01)
                                                            : btScalar(0.5) + btScalar(0.5) * btCos(angle) -
                                                                      btScalar(0.01));
                addObjectForKind(kind, btVector3(x, centerY, z),
                                 kind == ShapeKind::TiltedCapsule ? tilt : btQuaternion::getIdentity());
            }

            for (int i = 0; i < kWarmupSteps; ++i)
                world.performDiscreteCollisionDetection();
        }

        ~Scene() {
            for (const auto &object: objects)
                world.removeCollisionObject(object.get());
        }

        void addObject(btCollisionShape *shape, const btVector3 &origin, const btQuaternion &rotation) {
            std::unique_ptr<btCollisionObject> object(new btCollisionObject);
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(origin);
            transform.setRotation(rotation);
            object->setWorldTransform(transform);
            object->setCollisionShape(shape);
            object->setCollisionFlags(shape == &plane ? btCollisionObject::CF_STATIC_OBJECT : 0);
            world.addCollisionObject(object.get());
            objects.emplace_back(std::move(object));
        }

        void addObjectForKind(ShapeKind kind, const btVector3 &origin, const btQuaternion &rotation) {
            std::unique_ptr<ObjectShape> shape(new ObjectShape(kind));
            addObject(&shape->compound, origin, rotation);
            shapes.emplace_back(std::move(shape));
        }
    };

    double run(Scene &scene, bool enabled, bool dispatchOnly) {
        bt282EnablePlaneContacts(enabled);
        const auto begin = Clock::now();
        for (int i = 0; i < kStepsPerRound; ++i) {
            if (dispatchOnly)
                scene.dispatcher.dispatchAllCollisionPairs(scene.world.getPairCache(),
                                                           scene.world.getDispatchInfo(), &scene.dispatcher);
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

    unsigned long long countCallbacks(Scene &scene, bool enabled) {
        events = 0;
        bt282EnablePlaneContacts(enabled);
        scene.world.performDiscreteCollisionDetection();
        return events;
    }

    int runKind(ShapeKind kind) {
        Scene scene(kind);
        const int pairs = scene.world.getPairCache()->getNumOverlappingPairs();
        if (pairs != kObjectCount) {
            std::fprintf(stderr, "%s: expected %d overlapping pairs, got %d\n", shapeName(kind),
                         kObjectCount, pairs);
            return 1;
        }

        const auto disabledCallbacks = countCallbacks(scene, false);
        const auto enabledCallbacks = countCallbacks(scene, true);
        if (bt282PlaneLeafCalls() != kObjectCount ||
            bt282PlaneSupportCalls() != (kind == ShapeKind::TiltedCapsule ? 0 : kObjectCount)) {
            std::fprintf(stderr, "%s: unexpected leaf or support path\n", shapeName(kind));
            return 1;
        }
        const auto expectedCallbacks = static_cast<unsigned long long>(2 * kObjectCount);
        if (disabledCallbacks != expectedCallbacks || enabledCallbacks != expectedCallbacks) {
            std::fprintf(stderr, "%s: expected %llu processed callbacks in each mode, got %llu and %llu\n",
                         shapeName(kind), expectedCallbacks, disabledCallbacks, enabledCallbacks);
            return 1;
        }

        std::vector<double> disabledDispatch, enabledDispatch, disabledWhole, enabledWhole;
        for (int i = 0; i < kWarmupSteps; ++i) {
            run(scene, false, true);
            run(scene, true, true);
            run(scene, false, false);
            run(scene, true, false);
        }
        for (int round = 0; round < kRounds; ++round) {
            if ((round & 1) == 0) {
                disabledDispatch.push_back(run(scene, false, true));
                enabledDispatch.push_back(run(scene, true, true));
                disabledWhole.push_back(run(scene, false, false));
                enabledWhole.push_back(run(scene, true, false));
            } else {
                enabledWhole.push_back(run(scene, true, false));
                disabledWhole.push_back(run(scene, false, false));
                enabledDispatch.push_back(run(scene, true, true));
                disabledDispatch.push_back(run(scene, false, true));
            }
        }

        std::printf("%s,%d,%.1f,%.1f,%.1f,%.1f,%llu\n", shapeName(kind), pairs,
                    median(disabledDispatch), median(enabledDispatch), median(disabledWhole),
                    median(enabledWhole), disabledCallbacks);
        return 0;
    }

}// namespace

int main() {
    gContactProcessedCallback = recordContact;
    std::printf("shape,pairs,dispatch_disabled_ns,dispatch_enabled_ns,whole_disabled_ns,whole_enabled_ns,callbacks\n");
    const ShapeKind kinds[] = {ShapeKind::Sphere, ShapeKind::VerticalCapsule, ShapeKind::TiltedCapsule};
    for (ShapeKind kind: kinds) {
        if (runKind(kind) != 0) {
            gContactProcessedCallback = nullptr;
            return 1;
        }
    }
    bt282EnablePlaneContacts(false);
    gContactProcessedCallback = nullptr;
}
