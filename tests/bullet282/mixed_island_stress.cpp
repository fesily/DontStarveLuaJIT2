#include "btBulletDynamicsCommon.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/NarrowPhaseCollision/btManifoldPoint.h"
#include "BulletDynamics/ConstraintSolver/btGearConstraint.h"

#include <array>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <vector>

#ifdef BULLET282_MIXED_ISLANDS
extern bool bt282LastSolveParallel();
extern int bt282LastSerialJointBatches();
#endif

namespace {

    constexpr int kBodyCount = 1304;
    constexpr int kMinimumSolverBatchSize = 64;
    constexpr btScalar kTimeStep = btScalar(1.0 / 60.0);

    class DerivedSerialSolver : public btSequentialImpulseConstraintSolver {};

    struct WorldParts {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
    };

    struct BodyRecord {
        std::unique_ptr<btDefaultMotionState> motion;
        std::unique_ptr<btRigidBody> body;
    };

    struct JointRecord {
        std::unique_ptr<btTypedConstraint> constraint;
        btJointFeedback feedback;
    };

    class Scene {
    public:
        explicit Scene(bool derivedSolver)
            : solver_(derivedSolver ? static_cast<btSequentialImpulseConstraintSolver *>(
                                              &derivedSolver_)
                                    : &exactSolver_),
              world_(&parts_.dispatcher, &parts_.broadphase, solver_, &parts_.configuration) {
            world_.setGravity(btVector3(0, btScalar(-9.81), 0));
            world_.getSolverInfo().m_minimumSolverBatchSize = kMinimumSolverBatchSize;
            world_.getSolverInfo().m_numIterations = 10;
        }

        Scene(const Scene &) = delete;
        Scene &operator=(const Scene &) = delete;

        ~Scene() {
            clearJoints();
            for (auto &record: bodies_) world_.removeRigidBody(record.body.get());
        }

        btDiscreteDynamicsWorld &world() { return world_; }
        const btDiscreteDynamicsWorld &world() const { return world_; }
        const btCollisionDispatcher &dispatcher() const { return parts_.dispatcher; }

        btRigidBody *addBody(btCollisionShape &shape, btScalar mass, const btVector3 &position,
                             bool kinematic = false) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(position);
            btVector3 inertia(0, 0, 0);
            if (mass != btScalar(0)) shape.calculateLocalInertia(mass, inertia);
            BodyRecord record;
            record.motion = std::make_unique<btDefaultMotionState>(transform);
            btRigidBody::btRigidBodyConstructionInfo info(mass, record.motion.get(), &shape, inertia);
            record.body = std::make_unique<btRigidBody>(info);
            if (kinematic) {
                record.body->setCollisionFlags(record.body->getCollisionFlags() |
                                               btCollisionObject::CF_KINEMATIC_OBJECT);
                record.body->setActivationState(DISABLE_DEACTIVATION);
            }
            btRigidBody *body = record.body.get();
            world_.addRigidBody(body);
            body->setUserIndex(static_cast<int>(bodies_.size()));
            bodies_.push_back(std::move(record));
            return body;
        }

        btRigidBody *body(std::size_t index) { return bodies_[index].body.get(); }
        std::size_t bodyCount() const { return bodies_.size(); }
        std::size_t jointCount() const { return joints_.size(); }

        void addPoint2Point(std::size_t a, std::size_t b, const btVector3 &pivotA,
                            const btVector3 &pivotB, bool enabled = true) {
            auto joint = std::make_unique<btPoint2PointConstraint>(*body(a), *body(b), pivotA, pivotB);
            addJoint(std::move(joint), enabled);
        }

        void addHinge(std::size_t a, std::size_t b, const btVector3 &pivotA,
                      const btVector3 &pivotB, bool enabled = true) {
            auto joint = std::make_unique<btHingeConstraint>(
                    *body(a), *body(b), pivotA, pivotB, btVector3(0, 1, 0), btVector3(0, 1, 0));
            addJoint(std::move(joint), enabled);
        }

        void addGear(std::size_t a, std::size_t b) {
            auto joint = std::make_unique<btGearConstraint>(
                    *body(a), *body(b), btVector3(0, 1, 0), btVector3(0, 1, 0), btScalar(1));
            addJoint(std::move(joint), true);
        }

        void clearJoints() {
            for (auto &joint: joints_) world_.removeConstraint(joint.constraint.get());
            joints_.clear();
        }

    private:
        void addJoint(std::unique_ptr<btTypedConstraint> joint, bool enabled) {
            joint->enableFeedback(true);
            joints_.push_back({std::move(joint), {}});
            JointRecord &record = joints_.back();
            record.feedback.m_appliedForceBodyA.setValue(0, 0, 0);
            record.feedback.m_appliedTorqueBodyA.setValue(0, 0, 0);
            record.feedback.m_appliedForceBodyB.setValue(0, 0, 0);
            record.feedback.m_appliedTorqueBodyB.setValue(0, 0, 0);
            record.constraint->setJointFeedback(&record.feedback);
            if (!enabled) record.constraint->setEnabled(false);
            world_.addConstraint(record.constraint.get(), false);
        }

        WorldParts parts_;
        btSequentialImpulseConstraintSolver exactSolver_;
        DerivedSerialSolver derivedSolver_;
        btSequentialImpulseConstraintSolver *solver_;
        btDiscreteDynamicsWorld world_;
        std::vector<BodyRecord> bodies_;
        std::deque<JointRecord> joints_;
    };

    struct BodyState {
        btTransform transform;
        btVector3 linearVelocity;
        btVector3 angularVelocity;
        int activationState;
        btScalar deactivationTime;
    };

    struct ContactState {
        int bodyA;
        int bodyB;
        std::vector<std::array<btScalar, 3>> impulses;
    };

    struct JointState {
        btScalar appliedImpulse;
        btVector3 forceA;
        btVector3 torqueA;
        btVector3 forceB;
        btVector3 torqueB;
    };

    struct Snapshot {
        std::vector<BodyState> bodies;
        std::vector<ContactState> contacts;
        std::vector<JointState> joints;
    };

    Snapshot capture(const Scene &scene) {
        Snapshot snapshot;
        const btCollisionObjectArray &objects = scene.world().getCollisionObjectArray();
        snapshot.bodies.reserve(static_cast<std::size_t>(objects.size()));
        for (int i = 0; i < objects.size(); ++i) {
            const auto *body = btRigidBody::upcast(objects[i]);
            if (body) {
                snapshot.bodies.push_back({body->getWorldTransform(), body->getLinearVelocity(),
                                           body->getAngularVelocity(), body->getActivationState(),
                                           body->getDeactivationTime()});
            }
        }
        const auto objectIndex = [&](const btCollisionObject *object) {
            return object->getUserIndex();
        };
        for (int i = 0; i < scene.dispatcher().getNumManifolds(); ++i) {
            const auto *manifold = scene.dispatcher().getManifoldByIndexInternal(i);
            ContactState contact{objectIndex(manifold->getBody0()), objectIndex(manifold->getBody1()), {}};
            for (int point = 0; point < manifold->getNumContacts(); ++point) {
                const auto &cp = manifold->getContactPoint(point);
                contact.impulses.push_back(
                        {cp.m_appliedImpulse, cp.m_appliedImpulseLateral1, cp.m_appliedImpulseLateral2});
            }
            snapshot.contacts.push_back(std::move(contact));
        }
        for (int i = 0; i < scene.world().getNumConstraints(); ++i) {
            auto *joint = scene.world().getConstraint(i);
            const btJointFeedback *feedback = joint->getJointFeedback();
            snapshot.joints.push_back({joint->getAppliedImpulse(), feedback->m_appliedForceBodyA,
                                       feedback->m_appliedTorqueBodyA, feedback->m_appliedForceBodyB,
                                       feedback->m_appliedTorqueBodyB});
        }
        return snapshot;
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
        if (a.bodies.size() != b.bodies.size() || a.contacts.size() != b.contacts.size() ||
            a.joints.size() != b.joints.size())
            return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            const BodyState &lhs = a.bodies[i];
            const BodyState &rhs = b.bodies[i];
            if (!equal(lhs.transform, rhs.transform) || !equal(lhs.linearVelocity, rhs.linearVelocity) ||
                !equal(lhs.angularVelocity, rhs.angularVelocity) ||
                lhs.activationState != rhs.activationState || lhs.deactivationTime != rhs.deactivationTime)
                return false;
        }
        for (std::size_t i = 0; i < a.contacts.size(); ++i) {
            const ContactState &lhs = a.contacts[i];
            const ContactState &rhs = b.contacts[i];
            if (lhs.bodyA != rhs.bodyA || lhs.bodyB != rhs.bodyB || lhs.impulses.size() != rhs.impulses.size())
                return false;
            for (std::size_t point = 0; point < lhs.impulses.size(); ++point)
                if (lhs.impulses[point] != rhs.impulses[point]) return false;
        }
        for (std::size_t i = 0; i < a.joints.size(); ++i) {
            const JointState &lhs = a.joints[i];
            const JointState &rhs = b.joints[i];
            if (lhs.appliedImpulse != rhs.appliedImpulse || !equal(lhs.forceA, rhs.forceA) ||
                !equal(lhs.torqueA, rhs.torqueA) || !equal(lhs.forceB, rhs.forceB) ||
                !equal(lhs.torqueB, rhs.torqueB))
                return false;
        }
        return true;
    }

    void buildScene(Scene &scene, btStaticPlaneShape &ground, btSphereShape &sphere,
                    unsigned seed) {
        scene.addBody(ground, 0, btVector3(0, 0, 0));
        std::mt19937 random(seed);
        std::uniform_real_distribution<float> jitter(-0.015f, 0.015f);
        for (int i = 0; i < kBodyCount; ++i) {
            const int x = i % 40;
            const int z = i / 40;
            const btScalar dx = jitter(random);
            const btScalar dz = jitter(random);
            auto *body = scene.addBody(sphere, btScalar(1),
                                       btVector3(btScalar(x * 1.5) + dx, btScalar(0.49), btScalar(z * 1.5) + dz));
            body->setSleepingThresholds(0, 0);
        }
        // Keep a distant kinematic body available for the explicit fallback probe.
        scene.addBody(sphere, 0, btVector3(10000, 10000, 10000), true);
    }

    void addRuntimeJoints(Scene &exact, Scene &derived, int firstBody, bool hinge) {
        const int secondBody = firstBody + 1;
        const btVector3 pivotA(0, 0, 0);
        const btVector3 pivotB(btScalar(-1.5), 0, 0);
        if (hinge) {
            exact.addHinge(static_cast<std::size_t>(firstBody), static_cast<std::size_t>(secondBody),
                           pivotA, pivotB);
            derived.addHinge(static_cast<std::size_t>(firstBody), static_cast<std::size_t>(secondBody),
                             pivotA, pivotB);
        } else {
            exact.addPoint2Point(static_cast<std::size_t>(firstBody),
                                 static_cast<std::size_t>(secondBody), pivotA, pivotB);
            derived.addPoint2Point(static_cast<std::size_t>(firstBody),
                                   static_cast<std::size_t>(secondBody), pivotA, pivotB);
        }
    }

    bool runFallbackProbe(const std::string &name, Scene &exact, Scene &derived, int probe) {
        if (probe == 0) {
            exact.addPoint2Point(1, 2, btVector3(0, 0, 0), btVector3(btScalar(-1.5), 0, 0), false);
            derived.addPoint2Point(1, 2, btVector3(0, 0, 0), btVector3(btScalar(-1.5), 0, 0), false);
        } else if (probe == 1) {
            for (int i = 0; i < 65; ++i) {
                const std::size_t a = static_cast<std::size_t>(1 + i * 2);
                const std::size_t b = a + 1;
                exact.addPoint2Point(a, b, btVector3(0, 0, 0), btVector3(btScalar(-1.5), 0, 0));
                derived.addPoint2Point(a, b, btVector3(0, 0, 0), btVector3(btScalar(-1.5), 0, 0));
            }
        } else if (probe == 2) {
            exact.addGear(1, 2);
            derived.addGear(1, 2);
        } else {
            constexpr std::size_t kKinematicIndex = kBodyCount + 1;
            exact.addPoint2Point(1, kKinematicIndex, btVector3(0, 0, 0), btVector3(0, 0, 0));
            derived.addPoint2Point(1, kKinematicIndex, btVector3(0, 0, 0), btVector3(0, 0, 0));
        }
        exact.world().stepSimulation(kTimeStep, 1, kTimeStep);
#ifdef BULLET282_MIXED_ISLANDS
        if (bt282LastSolveParallel()) {
            std::cerr << name << ": ineligible constraint set entered mixed scheduling\n";
            return false;
        }
#endif
        derived.world().stepSimulation(kTimeStep, 1, kTimeStep);
#ifdef BULLET282_MIXED_ISLANDS
        if (bt282LastSolveParallel()) {
            std::cerr << name << ": derived solver entered mixed scheduling\n";
            return false;
        }
#endif
        if (!equal(capture(exact), capture(derived))) {
            std::cerr << name << ": fallback state mismatch\n";
            return false;
        }
        exact.clearJoints();
        derived.clearJoints();
        return true;
    }

    bool runSeed(unsigned seed, int frames) {
        btStaticPlaneShape exactGround(btVector3(0, 1, 0), 0);
        btStaticPlaneShape derivedGround(btVector3(0, 1, 0), 0);
        btSphereShape exactSphere(btScalar(0.5));
        btSphereShape derivedSphere(btScalar(0.5));
        Scene exact(false);
        Scene derived(true);
        buildScene(exact, exactGround, exactSphere, seed);
        buildScene(derived, derivedGround, derivedSphere, seed);

        std::mt19937 random(seed ^ 0x2825A17u);
        std::uniform_int_distribution<int> selectBody(4, kBodyCount);
        std::uniform_real_distribution<float> impulse(-0.12f, 0.12f);
        for (int frame = 0; frame < frames; ++frame) {
            const int phase = frame % 48;
            if (phase == 0 || phase == 24) addRuntimeJoints(exact, derived, 1, false);
            if (phase == 6) addRuntimeJoints(exact, derived, 701, true);
            if (phase == 26) {
                // Two joints with the same island key exercise the stock sort's tie order.
                addRuntimeJoints(exact, derived, 2, true);
            }
            if (phase == 18 || phase == 36) {
                exact.clearJoints();
                derived.clearJoints();
            }
            for (auto *scene: {&exact, &derived}) {
                if (phase == 8) {
                    scene->body(1)->setActivationState(ISLAND_SLEEPING);
                    scene->body(2)->setActivationState(ISLAND_SLEEPING);
                }
                if (phase == 16) {
                    scene->body(1)->activate(true);
                    scene->body(1)->applyCentralImpulse(btVector3(btScalar(0.03), btScalar(0.02), btScalar(-0.025)));
                }
            }
            if (frame % 17 == 0) {
                const int index = selectBody(random);
                const btScalar x = impulse(random);
                const btVector3 applied(x, btScalar(0.04), impulse(random));
                exact.body(static_cast<std::size_t>(index))->activate(true);
                derived.body(static_cast<std::size_t>(index))->activate(true);
                exact.body(static_cast<std::size_t>(index))->applyCentralImpulse(applied);
                derived.body(static_cast<std::size_t>(index))->applyCentralImpulse(applied);
            }

            exact.world().stepSimulation(kTimeStep, 1, kTimeStep);
            if (exact.body(1)->isActive() == (phase >= 8 && phase < 16)) {
                std::cerr << "seed=" << seed << " frame=" << frame << ": sleep/wake probe failed\n";
                return false;
            }
#ifdef BULLET282_MIXED_ISLANDS
            if (!bt282LastSolveParallel()) {
                std::cerr << "seed=" << seed << " frame=" << frame
                          << ": exact default solver did not exercise mixed island scheduling\n";
                return false;
            }
            const int expected = (phase < 18 || (phase >= 24 && phase < 36) ? 1 : 0) +
                                 ((phase >= 6 && phase < 8) || (phase >= 16 && phase < 18) ? 1 : 0);
            if (bt282LastSerialJointBatches() != expected) {
                std::cerr << "seed=" << seed << " frame=" << frame
                          << " expected joint batches=" << expected << " got=" << bt282LastSerialJointBatches() << '\n';
                return false;
            }
#endif
            derived.world().stepSimulation(kTimeStep, 1, kTimeStep);
#ifdef BULLET282_MIXED_ISLANDS
            if (bt282LastSolveParallel()) {
                std::cerr << "seed=" << seed << " frame=" << frame
                          << ": empty derived solver did not use the serial fallback\n";
                return false;
            }
#endif
            if (!equal(capture(exact), capture(derived))) {
                std::cerr << "seed=" << seed << " frame=" << frame << " bodies=" << exact.bodyCount()
                          << " contacts=" << exact.dispatcher().getNumManifolds()
                          << " joints=" << exact.jointCount() << ": differential mismatch\n";
                return false;
            }
        }

        exact.clearJoints();
        derived.clearJoints();
        return runFallbackProbe("disabled constraint", exact, derived, 0) &&
               runFallbackProbe("more than 64 constraints", exact, derived, 1) &&
               runFallbackProbe("unsupported gear constraint", exact, derived, 2) &&
               runFallbackProbe("kinematic constraint endpoint", exact, derived, 3);
    }

}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::string(argv[1]) == "--stress";
    if (argc > 2 || (argc == 2 && !stress)) {
        std::cerr << "usage: mixed_island_stress [--stress]\n";
        return EXIT_FAILURE;
    }
    if (!stress) {
        if (!runSeed(0x282u, 48)) return EXIT_FAILURE;
    } else {
        constexpr std::array<unsigned, 3> seeds = {0x282u, 0x51A7u, 0xC0FFEEu};
        constexpr int kFramesPerSeed = 1024;
        for (unsigned seed: seeds)
            if (!runSeed(seed, kFramesPerSeed)) return EXIT_FAILURE;
    }
    std::cout << (stress ? "mixed island stress passed: 3072 frames across 3 seeds\n"
                         : "mixed island differential passed: 48 frames\n");
    return EXIT_SUCCESS;
}
