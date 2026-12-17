#include "btBulletDynamicsCommon.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/NarrowPhaseCollision/btManifoldPoint.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

extern void bt282EnableGiantSolver(bool convert, bool iterations);
extern int bt282ParallelConversions();
extern int bt282ParallelIterations();

namespace {

    constexpr int kSide = 64;
    constexpr int kBodyCount = kSide * kSide;
    constexpr btScalar kRadius = btScalar(0.5);
    constexpr btScalar kSpacing = btScalar(0.95);
    constexpr btScalar kTimeStep = btScalar(1.0 / 60.0);
    using CallbackEvent = std::tuple<int, int, int, btScalar, btScalar, btScalar, btScalar,
                                     btScalar>;
    std::vector<CallbackEvent> g_callbackEvents;

    bool processedCallback(btManifoldPoint &point, void *bodyA, void *bodyB) {
        const auto *a = static_cast<const btCollisionObject *>(bodyA);
        const auto *b = static_cast<const btCollisionObject *>(bodyB);
        const btVector3 &position = point.getPositionWorldOnA();
        g_callbackEvents.emplace_back(a->getUserIndex(), b->getUserIndex(), point.getLifeTime(),
                                      point.getDistance(), position.x(), position.y(), position.z(),
                                      point.m_appliedImpulse);
        return false;
    }

    struct BodyRecord {
        std::unique_ptr<btDefaultMotionState> motion;
        std::unique_ptr<btRigidBody> body;
        btTransform initialTransform;
    };

    class Scene {
    public:
        Scene()
            : dispatcher_(&configuration_),
              world_(&dispatcher_, &broadphase_, &solver_, &configuration_) {
            world_.setGravity(btVector3(0, 0, 0));
            world_.getSolverInfo().m_numIterations = 10;
            world_.getSolverInfo().m_splitImpulse = false;
            bodies_.reserve(kBodyCount);
            for (int y = 0; y < kSide; ++y) {
                for (int x = 0; x < kSide; ++x) {
                    btTransform transform;
                    transform.setIdentity();
                    transform.setOrigin(btVector3(btScalar(x) * kSpacing,
                                                  btScalar(y) * kSpacing, 0));
                    BodyRecord record;
                    record.initialTransform = transform;
                    record.motion = std::make_unique<btDefaultMotionState>(transform);
                    btVector3 inertia(0, 0, 0);
                    shape_.calculateLocalInertia(btScalar(1), inertia);
                    btRigidBody::btRigidBodyConstructionInfo info(btScalar(1), record.motion.get(),
                                                                  &shape_, inertia);
                    record.body = std::make_unique<btRigidBody>(info);
                    record.body->setUserIndex(y * kSide + x);
                    record.body->setActivationState(DISABLE_DEACTIVATION);
                    world_.addRigidBody(record.body.get());
                    bodies_.push_back(std::move(record));
                }
            }
        }

        ~Scene() {
            for (auto &record: bodies_) world_.removeRigidBody(record.body.get());
        }

        Scene(const Scene &) = delete;
        Scene &operator=(const Scene &) = delete;

        btDiscreteDynamicsWorld &world() { return world_; }
        const btDiscreteDynamicsWorld &world() const { return world_; }
        btCollisionDispatcher &dispatcher() { return dispatcher_; }
        const btCollisionDispatcher &dispatcher() const { return dispatcher_; }

        void resetPose() {
            for (auto &record: bodies_) {
                record.body->setWorldTransform(record.initialTransform);
                record.body->setInterpolationWorldTransform(record.initialTransform);
                record.motion->setWorldTransform(record.initialTransform);
                record.body->setLinearVelocity(btVector3(0, 0, 0));
                record.body->setAngularVelocity(btVector3(0, 0, 0));
                record.body->clearForces();
                record.body->setActivationState(DISABLE_DEACTIVATION);
            }
            world_.updateAabbs();
            world_.computeOverlappingPairs();
        }

    private:
        btDefaultCollisionConfiguration configuration_;
        btCollisionDispatcher dispatcher_;
        btDbvtBroadphase broadphase_;
        btSequentialImpulseConstraintSolver solver_;
        btDiscreteDynamicsWorld world_;
        btSphereShape shape_{kRadius};
        std::vector<BodyRecord> bodies_;
    };

    struct ContactState {
        int bodyA;
        int bodyB;
        std::vector<std::tuple<btScalar, btScalar, btScalar>> impulses;
    };

    struct Snapshot {
        std::vector<std::tuple<btTransform, btVector3, btVector3>> bodies;
        std::vector<ContactState> manifolds;
    };

    Snapshot capture(const Scene &scene) {
        Snapshot result;
        const auto &objects = scene.world().getCollisionObjectArray();
        result.bodies.reserve(static_cast<std::size_t>(objects.size()));
        for (int i = 0; i < objects.size(); ++i) {
            const auto *body = btRigidBody::upcast(objects[i]);
            result.bodies.emplace_back(body->getWorldTransform(), body->getLinearVelocity(),
                                       body->getAngularVelocity());
        }
        for (int i = 0; i < scene.dispatcher().getNumManifolds(); ++i) {
            const auto *manifold = scene.dispatcher().getManifoldByIndexInternal(i);
            ContactState contact{manifold->getBody0()->getUserIndex(),
                                 manifold->getBody1()->getUserIndex(),
                                 {}};
            for (int point = 0; point < manifold->getNumContacts(); ++point) {
                const auto &cp = manifold->getContactPoint(point);
                contact.impulses.emplace_back(cp.m_appliedImpulse, cp.m_appliedImpulseLateral1,
                                              cp.m_appliedImpulseLateral2);
            }
            result.manifolds.push_back(std::move(contact));
        }
        return result;
    }

    bool equal(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool equal(const btTransform &a, const btTransform &b) {
        if (!equal(a.getOrigin(), b.getOrigin())) return false;
        for (int row = 0; row < 3; ++row)
            for (int column = 0; column < 3; ++column)
                if (a.getBasis()[row][column] != b.getBasis()[row][column]) return false;
        return true;
    }

    bool equal(const Snapshot &a, const Snapshot &b) {
        if (a.bodies.size() != b.bodies.size() || a.manifolds.size() != b.manifolds.size())
            return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            const auto &[ta, va, wa] = a.bodies[i];
            const auto &[tb, vb, wb] = b.bodies[i];
            if (!equal(ta, tb) || !equal(va, vb) || !equal(wa, wb)) return false;
        }
        for (std::size_t i = 0; i < a.manifolds.size(); ++i) {
            const auto &lhs = a.manifolds[i];
            const auto &rhs = b.manifolds[i];
            if (lhs.bodyA != rhs.bodyA || lhs.bodyB != rhs.bodyB || lhs.impulses != rhs.impulses)
                return false;
        }
        return true;
    }

    struct Sample {
        std::vector<CallbackEvent> events;
        std::vector<double> times;

        bool step(Scene &scene, bool enabled, int frame) {
            g_callbackEvents.clear();
            bt282EnableGiantSolver(enabled, enabled);
            const auto start = std::chrono::steady_clock::now();
            scene.world().stepSimulation(kTimeStep, 1, kTimeStep);
            const auto end = std::chrono::steady_clock::now();
            if (frame >= 5) times.push_back(std::chrono::duration<double, std::micro>(end - start).count());
            events = g_callbackEvents;
            return bt282ParallelConversions() == int(enabled) && !bt282ParallelIterations() &&
                   events.size() == 2 * kSide * (kSide - 1);
        }

        double median() {
            std::sort(times.begin(), times.end());
            return times[times.size() / 2];
        }
    };

    bool run(int frameCount, bool bench) {
        Scene converted;
        Scene reference;
        Sample fast, stock;
        gContactProcessedCallback = processedCallback;
        for (int frame = 0; frame < frameCount; ++frame) {
            converted.resetPose();
            reference.resetPose();
            const bool ok = (frame & 1) ? fast.step(converted, true, frame) && stock.step(reference, false, frame)
                                        : stock.step(reference, false, frame) && fast.step(converted, true, frame);
            if (!ok) {
                std::cerr << "expected one converted batch and synchronous contacts at frame " << frame << '\n';
                gContactProcessedCallback = nullptr;
                return false;
            }
            if (!equal(capture(converted), capture(reference))) {
                std::cerr << "world state differs at frame " << frame << '\n';
                gContactProcessedCallback = nullptr;
                return false;
            }
            if (fast.events != stock.events) {
                std::cerr << "contact callback data differs at frame " << frame << '\n';
                gContactProcessedCallback = nullptr;
                return false;
            }
        }
        gContactProcessedCallback = nullptr;
        if (bench) std::cout << "grid step (us) serial=" << stock.median() << " converted=" << fast.median() << '\n';
        return true;
    }
}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::string(argv[1]) == "--stress";
    const bool bench = argc == 2 && std::string(argv[1]) == "--bench";
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::cerr << "usage: giant_world [--stress|--bench]\n";
        return EXIT_FAILURE;
    }
    return run(stress ? 120 : (bench ? 46 : 3), bench) ? EXIT_SUCCESS : EXIT_FAILURE;
}
