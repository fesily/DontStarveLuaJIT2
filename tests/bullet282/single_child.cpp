#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btCompoundCompoundCollisionAlgorithm.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

extern void bt282EnableSingleChild(bool);
extern int bt282SingleChildCalls();

namespace {

    struct ContactEvent {
        int object0;
        int object1;
        int part0;
        int index0;
        int part1;
        int index1;
        int lifetime;
        btScalar distance;
        btVector3 positionA;
        btVector3 positionB;
        btVector3 normalOnB;
    };

    std::vector<ContactEvent> events;
    int rejectedPairCallbacks = 0;

    bool recordContact(btManifoldPoint &point, void *body0, void *body1) {
        const auto *object0 = static_cast<const btCollisionObject *>(body0);
        const auto *object1 = static_cast<const btCollisionObject *>(body1);
        events.push_back({object0->getUserIndex(), object1->getUserIndex(), point.m_partId0,
                          point.m_index0, point.m_partId1, point.m_index1,
                          point.getLifeTime(), point.getDistance(),
                          point.getPositionWorldOnA(), point.getPositionWorldOnB(),
                          point.m_normalWorldOnB});
        return false;
    }

    bool rejectCapsulePair(const btCollisionShape *, const btCollisionShape *) {
        ++rejectedPairCallbacks;
        return false;
    }

    bool sameVector(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool sameEvents(const std::vector<ContactEvent> &a,
                    const std::vector<ContactEvent> &b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            const ContactEvent &x = a[i];
            const ContactEvent &y = b[i];
            if (x.object0 != y.object0 || x.object1 != y.object1 ||
                x.part0 != y.part0 || x.index0 != y.index0 || x.part1 != y.part1 ||
                x.index1 != y.index1 || x.lifetime != y.lifetime ||
                x.distance != y.distance || !sameVector(x.positionA, y.positionA) ||
                !sameVector(x.positionB, y.positionB) || !sameVector(x.normalOnB, y.normalOnB))
                return false;
        }
        return true;
    }

    using EventFrames = std::vector<std::vector<ContactEvent>>;

    class Scene {
    public:
        Scene(bool multipleChildren, bool nested)
            : world_(&dispatcher_, &broadphase_, &configuration_),
              childA_(btScalar(0.5), btScalar(1.0)),
              childB_(btScalar(0.5), btScalar(1.0)),
              shapeA_(true), shapeB_(true) {
            btTransform local;
            local.setIdentity();
            const btScalar childOffset = childA_.getRadius() + childA_.getHalfHeight();
            local.setOrigin(btVector3(0, childOffset, 0));
            if (nested) {
                // The single outer child reports two manifolds on the warm pass.
                btTransform inner = btTransform::getIdentity();
                nested_.addChildShape(inner, &childA_);
                inner.setOrigin(btVector3(btScalar(0.5), 0, 0));
                nested_.addChildShape(inner, &childA_);
                shapeA_.addChildShape(local, &nested_);
            } else {
                shapeA_.addChildShape(local, &childA_);
            }
            if (multipleChildren) {
                local.setOrigin(btVector3(btScalar(2.0), 0, 0));
                shapeA_.addChildShape(local, &childA_);
            }
            local.setIdentity();
            local.setOrigin(btVector3(0, childB_.getRadius() + childB_.getHalfHeight(), 0));
            shapeB_.addChildShape(local, &childB_);

            addObject(&shapeA_, 10, btVector3(0, 0, 0));
            addObject(&shapeB_, 20, btVector3(btScalar(0.25), btScalar(0.65), 0));
        }

        ~Scene() {
            for (auto &object: objects_) world_.removeCollisionObject(object.get());
        }

        btCollisionWorld &world() { return world_; }

        void moveSecond(const btVector3 &origin, btScalar angle) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(origin);
            transform.setRotation(btQuaternion(btVector3(0, 0, 1), angle));
            objects_[1]->setWorldTransform(transform);
            world_.updateSingleAabb(objects_[1].get());
        }

    private:
        void addObject(btCollisionShape *shape, int marker, const btVector3 &origin) {
            auto object = std::make_unique<btCollisionObject>();
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(origin);
            object->setWorldTransform(transform);
            object->setCollisionShape(shape);
            object->setUserIndex(marker);
            object->setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            world_.addCollisionObject(object.get());
            objects_.push_back(std::move(object));
        }

        btDefaultCollisionConfiguration configuration_;
        btCollisionDispatcher dispatcher_{&configuration_};
        btDbvtBroadphase broadphase_;
        btCollisionWorld world_;
        btCapsuleShape childA_;
        btCapsuleShape childB_;
        btCompoundShape nested_;
        btCompoundShape shapeA_;
        btCompoundShape shapeB_;
        std::vector<std::unique_ptr<btCollisionObject>> objects_;
    };

    bool runScenario(bool enabled, bool multipleChildren, bool rejectPair, bool nested,
                     EventFrames &frames, int &calls) {
        Scene scene(multipleChildren, nested);
        btShapePairCallback previousFilter = gCompoundCompoundChildShapePairCallback;
        rejectedPairCallbacks = 0;
        gCompoundCompoundChildShapePairCallback = rejectPair ? rejectCapsulePair : nullptr;
        gContactProcessedCallback = recordContact;
        bt282EnableSingleChild(enabled);

        const auto refresh = [&]() {
            events.clear();
            scene.world().performDiscreteCollisionDetection();
            frames.push_back(events);
        };

        refresh();
        refresh();
        if (scene.world().getPairCache()->getNumOverlappingPairs() == 0) {
            gContactProcessedCallback = nullptr;
            gCompoundCompoundChildShapePairCallback = previousFilter;
            std::cerr << "compound pair cache was empty after warm refreshes\n";
            return false;
        }
        if (!rejectPair && (frames[0].empty() || frames[1].size() != (nested ? 6u : 2u))) {
            gContactProcessedCallback = nullptr;
            gCompoundCompoundChildShapePairCallback = previousFilter;
            std::cerr << "unexpected hot-cache contact count " << frames[1].size() << '\n';
            return false;
        }

        scene.moveSecond(btVector3(5, 0, 0), btScalar(0.7));
        refresh();
        scene.moveSecond(btVector3(btScalar(0.2), btScalar(0.6), 0), btScalar(-0.35));
        refresh();

        calls = bt282SingleChildCalls();
        const int filterCalls = rejectedPairCallbacks;
        gContactProcessedCallback = nullptr;
        gCompoundCompoundChildShapePairCallback = previousFilter;
        if (rejectPair && filterCalls == 0) {
            std::cerr << "child shape filter was not exercised\n";
            return false;
        }
        if (enabled && !multipleChildren && calls < 3) {
            std::cerr << "single-leaf fast path was not counted on hot refreshes\n";
            return false;
        }
        if (multipleChildren && calls != 0) {
            std::cerr << "multi-child pair unexpectedly used the single-leaf fast path\n";
            return false;
        }
        return true;
    }

    bool runCase(bool multipleChildren, bool rejectPair, const char *label, bool nested = false) {
        EventFrames disabledFrames;
        EventFrames enabledFrames;
        int disabledCalls = -1;
        int enabledCalls = -1;
        if (!runScenario(false, multipleChildren, rejectPair, nested, disabledFrames, disabledCalls) ||
            !runScenario(true, multipleChildren, rejectPair, nested, enabledFrames, enabledCalls))
            return false;
        if (disabledCalls != 0 || (multipleChildren && enabledCalls != 0) ||
            disabledFrames.size() != enabledFrames.size()) {
            std::cerr << label << ": invalid callback warm-cache sequence\n";
            return false;
        }
        for (std::size_t i = 0; i < disabledFrames.size(); ++i) {
            if (!sameEvents(disabledFrames[i], enabledFrames[i])) {
                std::cerr << label << ": callback event sequence differs at refresh " << i
                          << '\n';
                return false;
            }
        }
        if (rejectPair && (!disabledFrames[0].empty() || !disabledFrames[1].empty() || !disabledFrames[3].empty())) {
            std::cerr << label << ": rejected child pair emitted contacts\n";
            return false;
        }
        if (!rejectPair && (!enabledFrames[2].empty() || enabledFrames[3].empty())) return false;
        return true;
    }

}// namespace

int main() {
    if (!runCase(false, false, "offset capsule") ||
        !runCase(false, false, "nested child with two manifolds", true) ||
        !runCase(false, true, "child filter") ||
        !runCase(true, false, "multi-child fallback"))
        return EXIT_FAILURE;
    std::cout << "single-child compound fast path matches traversal semantics\n";
    return EXIT_SUCCESS;
}
