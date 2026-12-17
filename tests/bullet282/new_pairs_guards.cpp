#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btCompoundCompoundCollisionAlgorithm.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

extern void bt282EnableNewPairs(bool);
extern int bt282LastNewPairs();
#ifdef BULLET282_RESERVE_MANIFOLDS
extern int bt282ManifoldReservations();
#endif

namespace {
    void require(bool ok, const char *message) {
        if (!ok) {
            std::cerr << "new_pairs_guards: " << message << '\n';
            std::abort();
        }
    }

    std::vector<std::unique_ptr<btCollisionObject>> *objectsToMove = nullptr;
    bool movedObjects = false;
    int childFilterCalls = 0;
    std::thread::id expectedThread;
    std::vector<std::pair<int, int>> processedOrder;
    int customNearCalls = 0;
    int customCreateCalls = 0;

    bool rejectChildPair(const btCollisionShape *, const btCollisionShape *) {
        ++childFilterCalls;
        return false;
    }

    bool mutateLaterPairs(btManifoldPoint &, void *body0, void *body1) {
        require(std::this_thread::get_id() == expectedThread,
                "processed callback ran off caller thread");
        const auto *a = static_cast<const btCollisionObject *>(body0);
        const auto *b = static_cast<const btCollisionObject *>(body1);
        processedOrder.emplace_back(a->getUserIndex(), b->getUserIndex());
        if (objectsToMove && !movedObjects) {
            movedObjects = true;
            for (std::size_t i = 1; i < objectsToMove->size(); i += 2) {
                btTransform transform = (*objectsToMove)[i]->getWorldTransform();
                transform.setOrigin(transform.getOrigin() + btVector3(10000, 0, 0));
                (*objectsToMove)[i]->setWorldTransform(transform);
            }
        }
        return false;
    }

    struct DelegatingCreateFunc : btCollisionAlgorithmCreateFunc {
        btCollisionAlgorithmCreateFunc *delegate = nullptr;
        btCollisionAlgorithm *CreateCollisionAlgorithm(
                btCollisionAlgorithmConstructionInfo &info,
                const btCollisionObjectWrapper *a,
                const btCollisionObjectWrapper *b) override {
            ++customCreateCalls;
            require(std::this_thread::get_id() == expectedThread,
                    "custom create func ran off caller thread");
            return delegate->CreateCollisionAlgorithm(info, a, b);
        }
    };

    void customNear(btBroadphasePair &pair, btCollisionDispatcher &dispatcher,
                    const btDispatcherInfo &info) {
        ++customNearCalls;
        require(std::this_thread::get_id() == expectedThread,
                "custom near callback ran off caller thread");
        btCollisionDispatcher::defaultNearCallback(pair, dispatcher, info);
    }

    class Scene {
    public:
        explicit Scene(int pairs, bool compound = false)
            : world(&dispatcher, &broadphase, &configuration),
              box(btVector3(btScalar(0.6), btScalar(0.6), btScalar(0.6))),
              compoundShape(true) {
            if (compound) {
                btTransform child;
                child.setIdentity();
                compoundShape.addChildShape(child, &box);
            }
            for (int i = 0; i < pairs; ++i) {
                add(compound ? static_cast<btCollisionShape *>(&compoundShape)
                             : static_cast<btCollisionShape *>(&box),
                    btVector3(btScalar((i % 64) * 4), btScalar((i / 64) * 4), 0));
                add(compound ? static_cast<btCollisionShape *>(&compoundShape)
                             : static_cast<btCollisionShape *>(&box),
                    btVector3(btScalar((i % 64) * 4 + 0.5),
                              btScalar((i / 64) * 4), 0));
            }
        }

        ~Scene() {
            for (auto &object: objects) world.removeCollisionObject(object.get());
        }

        void add(btCollisionShape *shape, const btVector3 &position) {
            auto object = std::make_unique<btCollisionObject>();
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(position);
            object->setWorldTransform(transform);
            object->setCollisionShape(shape);
            object->setCollisionFlags(0);
            object->setUserIndex(static_cast<int>(objects.size()));
            world.addCollisionObject(object.get());
            objects.push_back(std::move(object));
        }

        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world;
        btBoxShape box;
        btCompoundShape compoundShape;
        std::vector<std::unique_ptr<btCollisionObject>> objects;
    };

    int dispatch(Scene &scene, bool enabled) {
        bt282EnableNewPairs(enabled);
        scene.world.performDiscreteCollisionDetection();
        return bt282LastNewPairs();
    }

    int contactCount(const Scene &scene) {
        int count = 0;
        for (int i = 0; i < scene.dispatcher.getNumManifolds(); ++i)
            count += scene.dispatcher.getManifoldByIndexInternal(i)->getNumContacts();
        return count;
    }

    void thresholdAndColdBoxes() {
        Scene below(4095);
        require(dispatch(below, true) == 0, "activated below 4096 pairs");
        Scene active(4096);
        const int cold = dispatch(active, true);
        require(cold >= 4096, "native cold box pairs did not activate");
#ifdef BULLET282_RESERVE_MANIFOLDS
        require(bt282ManifoldReservations() == 1, "expected a single reserve for 4096 contacts");
        auto &cache = *active.broadphase.getOverlappingPairCache();
        auto &pairs = cache.getOverlappingPairArray();
        for (int i = 0; i < pairs.size(); ++i) cache.cleanOverlappingPair(pairs[i], &active.dispatcher);
        require(dispatch(active, true) == 4096 && bt282ManifoldReservations() == 1,
                "second cold batch did not reuse dispatcher capacity");
#endif
        require(dispatch(active, false) == 0, "disabled option dispatched parallel pairs");
    }

    void callbackGuard() {
        Scene enabled(4096), reference(4096);
        const std::thread::id caller = std::this_thread::get_id();
        expectedThread = caller;
        processedOrder.clear();
        objectsToMove = nullptr;
        movedObjects = false;
        gContactProcessedCallback = mutateLaterPairs;
        objectsToMove = &enabled.objects;
        const int enabledCount = dispatch(enabled, true);
        const int enabledContacts = contactCount(enabled);
        const auto enabledOrder = processedOrder;
        require(!enabledOrder.empty(), "enabled scenario never called processed callback");
        objectsToMove = &reference.objects;
        movedObjects = false;
        processedOrder.clear();
        const int referenceCount = dispatch(reference, false);
        const int referenceContacts = contactCount(reference);
        const auto referenceOrder = processedOrder;
        gContactProcessedCallback = nullptr;
        objectsToMove = nullptr;
        require(enabledCount == 0 && referenceCount == 0,
                "ordinary processed callback did not force serial dispatch");
        require(enabled.dispatcher.getNumManifolds() == reference.dispatcher.getNumManifolds(),
                "callback serial path changed manifold count");
        require(movedObjects && enabledContacts == referenceContacts && enabledContacts < 4096,
                "caller callback mutation did not change later contacts consistently");
        require(!referenceOrder.empty(), "reference scenario never called processed callback");
        require(enabledOrder == referenceOrder, "processed callback execution order changed");
    }

    void fallbackGuards() {
        Scene customNearScene(4096);
        customNearScene.dispatcher.setNearCallback(customNear);
        customNearCalls = 0;
        expectedThread = std::this_thread::get_id();
        require(dispatch(customNearScene, true) == 0, "custom near callback did not fall back");
        require(customNearCalls != 0, "custom near callback was never called");

        Scene customCreateScene(4096);
        DelegatingCreateFunc customCreate;
        customCreate.delegate = customCreateScene.configuration.getCollisionAlgorithmCreateFunc(
                BOX_SHAPE_PROXYTYPE, BOX_SHAPE_PROXYTYPE);
        customCreateScene.dispatcher.registerCollisionCreateFunc(
                BOX_SHAPE_PROXYTYPE, BOX_SHAPE_PROXYTYPE, &customCreate);
        customCreateCalls = 0;
        require(dispatch(customCreateScene, true) == 0,
                "custom collision create function did not fall back");
        require(customCreateCalls != 0, "custom collision create func was never called");

        Scene compoundScene(4096, true);
        const btShapePairCallback previous = gCompoundCompoundChildShapePairCallback;
        childFilterCalls = 0;
        gCompoundCompoundChildShapePairCallback = rejectChildPair;
        require(dispatch(compoundScene, true) == 0, "compound child pairs did not fall back");
        gCompoundCompoundChildShapePairCallback = previous;
        require(childFilterCalls != 0, "compound child filter was not exercised");
    }
}// namespace

int main() {
    thresholdAndColdBoxes();
    callbackGuard();
    fallbackGuards();
#ifdef BULLET282_RESERVE_MANIFOLDS
    require(bt282ManifoldReservations() == 1, "serial fallback unexpectedly reserved storage");
#endif
    bt282EnableNewPairs(false);
    return 0;
}
