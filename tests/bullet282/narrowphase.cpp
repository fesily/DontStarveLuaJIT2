#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCollisionShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"

#include <atomic>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#ifdef BULLET282_PARALLEL_NARROWPHASE
#include "BulletCollision/CollisionDispatch/btParallelNarrowphase.h"
extern int bt282LastParallelPairs();
#endif

namespace {

    class SerialDispatcher final : public btCollisionDispatcher {
    public:
        explicit SerialDispatcher(btCollisionConfiguration *config)
            : btCollisionDispatcher(config) {}
    };

    std::atomic<bool> g_wrongThread{false};
    std::thread::id g_callbackThread;
    using Event = std::tuple<int, int, int, btScalar, btScalar, btScalar, btScalar>;
    std::vector<Event> events;

    bool processedCallback(btManifoldPoint &point, void *a, void *b) {
        if (std::this_thread::get_id() != g_callbackThread) {
            g_wrongThread = true;
            return false;
        }
        const auto &p = point.getPositionWorldOnA();
        events.emplace_back(static_cast<btCollisionObject *>(a)->getUserIndex(),
                            static_cast<btCollisionObject *>(b)->getUserIndex(),
                            point.getLifeTime(), point.getDistance(), p.x(), p.y(), p.z());
        return false;
    }

#ifdef BULLET282_PARALLEL_NARROWPHASE
    bool otherProcessedCallback(btManifoldPoint &, void *, void *) { return false; }
#endif

    std::atomic<int> g_nearCallbackCount{0};
    btNearCallback g_originalNearCallback = nullptr;

    void customNearCallback(btBroadphasePair &pair,
                            btCollisionDispatcher &dispatcher,
                            const btDispatcherInfo &info) {
        ++g_nearCallbackCount;
        g_originalNearCallback(pair, dispatcher, info);
    }

    class Scene {
    public:
        explicit Scene(bool serial)
            : dispatcher_(serial ? static_cast<btCollisionDispatcher *>(&serialDispatcher_)
                                 : &defaultDispatcher_),
              world_(dispatcher_, &broadphase_, &configuration_) {}

        Scene(const Scene &) = delete;
        Scene &operator=(const Scene &) = delete;

        ~Scene() {
            for (auto &object: objects_) world_.removeCollisionObject(object.get());
            objects_.clear();
        }

        btCollisionWorld &world() { return world_; }
        btCollisionDispatcher &dispatcher() { return *dispatcher_; }
        const btCollisionDispatcher &dispatcher() const { return *dispatcher_; }

        btCollisionObject *add(btCollisionShape *shape, int marker, btScalar x,
                               btScalar y) {
            auto object = std::make_unique<btCollisionObject>();
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(x, y, 0));
            object->setWorldTransform(transform);
            object->setCollisionShape(shape);
            object->setUserIndex(marker);
            object->setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            auto *result = object.get();
            world_.addCollisionObject(result);
            objects_.push_back(std::move(object));
            return result;
        }

        void removeLast() {
            world_.removeCollisionObject(objects_.back().get());
            objects_.pop_back();
        }

        int size() const { return static_cast<int>(objects_.size()); }

    private:
        btDefaultCollisionConfiguration configuration_;
        btCollisionDispatcher defaultDispatcher_{&configuration_};
        SerialDispatcher serialDispatcher_{&configuration_};
        btCollisionDispatcher *dispatcher_;
        btDbvtBroadphase broadphase_;
        btCollisionWorld world_;
        std::vector<std::unique_ptr<btCollisionObject>> objects_;
    };

    struct Contact {
        int object0;
        int object1;
        btVector3 normal;
        btVector3 pointA;
        btVector3 pointB;
        btScalar depth;
        int lifetime;
    };

    using Snapshot = std::vector<std::vector<Contact>>;

    Snapshot capture(const Scene &scene) {
        Snapshot result;
        const auto &dispatcher = scene.dispatcher();
        result.reserve(static_cast<std::size_t>(dispatcher.getNumManifolds()));
        for (int i = 0; i < dispatcher.getNumManifolds(); ++i) {
            const auto *manifold = dispatcher.getManifoldByIndexInternal(i);
            auto *object0 = static_cast<const btCollisionObject *>(manifold->getBody0());
            auto *object1 = static_cast<const btCollisionObject *>(manifold->getBody1());
            std::vector<Contact> contacts;
            contacts.reserve(static_cast<std::size_t>(manifold->getNumContacts()));
            for (int p = 0; p < manifold->getNumContacts(); ++p) {
                const auto &point = manifold->getContactPoint(p);
                contacts.push_back({object0->getUserIndex(), object1->getUserIndex(),
                                    point.m_normalWorldOnB, point.getPositionWorldOnA(),
                                    point.getPositionWorldOnB(), point.getDistance(),
                                    point.getLifeTime()});
            }
            result.push_back(std::move(contacts));
        }
        return result;
    }

    bool sameVector(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool same(const Snapshot &a, const Snapshot &b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            if (a[i].size() != b[i].size()) return false;
            for (std::size_t p = 0; p < a[i].size(); ++p) {
                const auto &x = a[i][p];
                const auto &y = b[i][p];
                if (x.object0 != y.object0 || x.object1 != y.object1 ||
                    !sameVector(x.normal, y.normal) || !sameVector(x.pointA, y.pointA) ||
                    !sameVector(x.pointB, y.pointB) || x.depth != y.depth ||
                    x.lifetime != y.lifetime)
                    return false;
            }
        }
        return true;
    }

    enum class ShapeKind { Box,
                           Sphere,
                           Capsule };

    std::unique_ptr<btCollisionShape> makeShape(ShapeKind kind) {
        switch (kind) {
            case ShapeKind::Box:
                return std::make_unique<btBoxShape>(btVector3(0.5, 0.5, 0.5));
            case ShapeKind::Sphere:
                return std::make_unique<btSphereShape>(btScalar(0.55));
            case ShapeKind::Capsule:
                return std::make_unique<btCapsuleShape>(btScalar(0.55), btScalar(0.2));
        }
        return nullptr;
    }

    bool dispatchPair(Scene &serial, Scene &parallel, int *parallelPairs = nullptr) {
        serial.world().performDiscreteCollisionDetection();
        parallel.world().performDiscreteCollisionDetection();
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (parallelPairs) *parallelPairs = bt282LastParallelPairs();
#else
        if (parallelPairs) *parallelPairs = 0;
#endif
        return same(capture(parallel), capture(serial));
    }

    bool compareCallbacks(Scene &serial, Scene &parallel, bool enableObserver) {
        g_callbackThread = std::this_thread::get_id();
        g_wrongThread = false;
        gContactProcessedCallback = processedCallback;
        events.clear();
        serial.world().performDiscreteCollisionDetection();
        std::vector<Event> expected;
        expected.swap(events);
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (enableObserver) {
            btScopedContactObserver282 observer(parallel.dispatcher(), processedCallback);
            parallel.world().performDiscreteCollisionDetection();
        } else {
            parallel.world().performDiscreteCollisionDetection();
        }
        const bool pathMatches = (bt282LastParallelPairs() > 0) == enableObserver;
#else
        (void) enableObserver;
        parallel.world().performDiscreteCollisionDetection();
        const bool pathMatches = true;
#endif
        gContactProcessedCallback = nullptr;
        return pathMatches && !g_wrongThread && !expected.empty() && events == expected &&
               same(capture(parallel), capture(serial));
    }

    bool runCompoundObserverFallback() {
        btCapsuleShape parallelChild(btScalar(0.55), btScalar(0.2));
        btCapsuleShape serialChild(btScalar(0.55), btScalar(0.2));
        btCompoundShape parallelShape;
        btCompoundShape serialShape;
        btTransform childTransform;
        childTransform.setIdentity();
        childTransform.setOrigin(btVector3(0, parallelChild.getRadius() + parallelChild.getHalfHeight(), 0));
        parallelShape.addChildShape(childTransform, &parallelChild);
        serialShape.addChildShape(childTransform, &serialChild);
        Scene parallel(false);
        Scene serial(true);
        int marker = 0;
        for (int y = 0; y < 64; ++y) {
            for (int x = 0; x < 64; ++x, ++marker) {
                const btScalar px = btScalar(x) * btScalar(0.9);
                const btScalar py = btScalar(y) * btScalar(0.9);
                parallel.add(&parallelShape, marker, px, py);
                serial.add(&serialShape, marker, px, py);
            }
        }
        if (!dispatchPair(serial, parallel) || !dispatchPair(serial, parallel)) return false;
#ifdef BULLET282_PARALLEL_NARROWPHASE
        const int total = parallel.world().getPairCache()->getNumOverlappingPairs();
        if (total < 4096 || bt282LastParallelPairs() != 0) {
            std::cerr << "single-child compound pair cache was dispatched in parallel or below threshold\n";
            return false;
        }
#endif
#ifdef BULLET282_PARALLEL_NARROWPHASE
        btScopedContactObserver282 observer(parallel.dispatcher(), processedCallback);
#endif
        return compareCallbacks(serial, parallel, false);
    }

    bool runShapeCase(ShapeKind kind, const char *label, int side, bool expectParallel) {
        auto parallelShape = makeShape(kind);
        auto serialShape = makeShape(kind);
        Scene parallel(false);
        Scene serial(true);
        int marker = 0;
        for (int y = 0; y < side; ++y) {
            for (int x = 0; x < side; ++x, ++marker) {
                const btScalar px = btScalar(x) * btScalar(0.9);
                const btScalar py = btScalar(y) * btScalar(0.9);
                parallel.add(parallelShape.get(), marker, px, py);
                serial.add(serialShape.get(), marker, px, py);
            }
        }

        int parallelPairs = 0;
        if (!dispatchPair(serial, parallel, &parallelPairs)) return false;
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (parallelPairs != 0) {
            std::cerr << label << ": cold pair cache was dispatched in parallel\n";
            return false;
        }
#endif
        if (!dispatchPair(serial, parallel, &parallelPairs)) return false;
#ifdef BULLET282_PARALLEL_NARROWPHASE
        const int total = parallel.world().getPairCache()->getNumOverlappingPairs();
        if (parallelPairs != (expectParallel ? total : 0) || (expectParallel && total < 1024)) {
            std::cerr << label << " grid " << side << " dispatched " << parallelPairs << " of " << total << " pairs\n";
            return false;
        }
#endif

        if (!compareCallbacks(serial, parallel, expectParallel) || !compareCallbacks(serial, parallel, false)) {
            std::cerr << label << " callback sequence, thread or dispatch mismatch\n";
            return false;
        }
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (expectParallel && kind == ShapeKind::Box) {
            btScopedContactObserver282 wrongCallback(parallel.dispatcher(), otherProcessedCallback);
            if (!compareCallbacks(serial, parallel, false)) return false;
            btScopedContactObserver282 wrongDispatcher(serial.dispatcher(), processedCallback);
            if (!compareCallbacks(serial, parallel, false)) return false;
        }
#endif
        for (int frame = 0; frame < 4; ++frame) {
            const btScalar shift = btScalar(frame + 1) * btScalar(0.001);
            for (int i = 0; i < parallel.size(); ++i) {
                // Apply the same small displacement by marker through broadphase objects.
                auto *a = parallel.world().getCollisionObjectArray()[i];
                auto *b = serial.world().getCollisionObjectArray()[i];
                btTransform ta = a->getWorldTransform();
                btTransform tb = b->getWorldTransform();
                const btScalar markerShift =
                        shift * btScalar(1 + a->getUserIndex() % 11);
                ta.getOrigin().setZ(markerShift);
                tb.getOrigin().setZ(markerShift);
                a->setWorldTransform(ta);
                b->setWorldTransform(tb);
                parallel.world().updateSingleAabb(a);
                serial.world().updateSingleAabb(b);
            }
            if (!compareCallbacks(serial, parallel, expectParallel)) {
                std::cerr << label << ": contact cache mismatch at frame " << frame << '\n';
                return false;
            }
        }
        return true;
    }

    bool runFallbackCases() {
        auto aShape = makeShape(ShapeKind::Sphere);
        auto bShape = makeShape(ShapeKind::Sphere);
        Scene parallel(false);
        Scene serial(true);
        for (int y = 0; y < 40; ++y) {
            for (int x = 0; x < 40; ++x) {
                const int marker = y * 40 + x;
                parallel.add(aShape.get(), marker, btScalar(x) * btScalar(0.9),
                             btScalar(y) * btScalar(0.9));
                serial.add(bShape.get(), marker, btScalar(x) * btScalar(0.9),
                           btScalar(y) * btScalar(0.9));
            }
        }
        parallel.world().performDiscreteCollisionDetection();
        serial.world().performDiscreteCollisionDetection();

        auto &info = parallel.world().getDispatchInfo();
        info.m_dispatchFunc = btDispatcherInfo::DISPATCH_CONTINUOUS;
        parallel.dispatcher().dispatchAllCollisionPairs(parallel.world().getPairCache(), info, &parallel.dispatcher());
        info.m_dispatchFunc = btDispatcherInfo::DISPATCH_DISCRETE;
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (bt282LastParallelPairs() != 0) return false;
#endif

        g_originalNearCallback = parallel.dispatcher().getNearCallback();
        const btNearCallback restoreNearCallback = g_originalNearCallback;
        parallel.dispatcher().setNearCallback(customNearCallback);
        g_nearCallbackCount = 0;
        serial.world().performDiscreteCollisionDetection();
        parallel.world().performDiscreteCollisionDetection();
#ifdef BULLET282_PARALLEL_NARROWPHASE
        const int nearParallelPairs = bt282LastParallelPairs();
#endif
        parallel.dispatcher().setNearCallback(restoreNearCallback);
        if (g_nearCallbackCount == 0 || !same(capture(parallel), capture(serial))) {
            std::cerr << "custom near callback fallback failed\n";
            return false;
        }
#ifdef BULLET282_PARALLEL_NARROWPHASE
        if (nearParallelPairs != 0) return false;
#endif

        // Pair cache maintenance after removals and insertions must remain coherent.
        for (int i = 0; i < 8; ++i) {
            parallel.removeLast();
            serial.removeLast();
        }
        parallel.add(aShape.get(), 2000, 0, 0);
        serial.add(bShape.get(), 2000, 0, 0);
        return dispatchPair(serial, parallel) && dispatchPair(serial, parallel);
    }

}// namespace

int main() {
    if (!runShapeCase(ShapeKind::Box, "box-box", 14, false) ||
        !runShapeCase(ShapeKind::Box, "box-box", 24, true) ||
        !runShapeCase(ShapeKind::Sphere, "sphere-sphere", 24, false) ||
        !runShapeCase(ShapeKind::Capsule, "capsule-capsule", 24, false) ||
        !runShapeCase(ShapeKind::Box, "box-box", 42, true) ||
        !runShapeCase(ShapeKind::Sphere, "sphere-sphere", 42, true) ||
        !runShapeCase(ShapeKind::Capsule, "capsule-capsule", 42, true) ||
        !runCompoundObserverFallback() ||
        !runFallbackCases())
        return EXIT_FAILURE;
    std::cout << "narrowphase parallel cache matches serial dispatch\n";
    return EXIT_SUCCESS;
}
