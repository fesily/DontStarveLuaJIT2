#include "btBulletDynamicsCommon.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btSimulationIslandManager.h"
#include "BulletCollision/NarrowPhaseCollision/btManifoldPoint.h"
#include "BulletDynamics/ConstraintSolver/btContactSolverInfo.h"
#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <numeric>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef BULLET282_PARALLEL_ISLANDS
extern bool bt282LastSolveParallel();
#endif
#ifdef BULLET282_ISLAND_LPT
extern bool bt282LastSolveLpt();
#endif
#ifdef BULLET282_MIXED_ISLANDS
extern int bt282LastSerialJointBatches();
#endif

namespace {

    class DerivedSequentialSolver : public btSequentialImpulseConstraintSolver {
    public:
        int jointBatches = 0;

        btScalar solveGroup(btCollisionObject **bodies, int bodyCount, btPersistentManifold **contacts,
                            int contactCount, btTypedConstraint **joints, int jointCount,
                            const btContactSolverInfo &info, btIDebugDraw *drawer, btDispatcher *dispatcher) override {
            if (jointCount) ++jointBatches;
            return btSequentialImpulseConstraintSolver::solveGroup(
                    bodies, bodyCount, contacts, contactCount, joints, jointCount, info, drawer, dispatcher);
        }
    };

#ifdef BULLET282_MIXED_ISLANDS
    class DerivedPoint2PointConstraint : public btPoint2PointConstraint {
    public:
        using btPoint2PointConstraint::btPoint2PointConstraint;
    };
#endif

    struct WorldParts {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
    };

    struct BodyRecord {
        std::unique_ptr<btDefaultMotionState> motion;
        std::unique_ptr<btRigidBody> body;
    };

    class Scene {
    public:
        explicit Scene(bool derivedSolver)
            : solver_(derivedSolver ? static_cast<btSequentialImpulseConstraintSolver *>(
                                              &derivedSolver_)
                                    : &exactSolver_),
              world_(&parts_.dispatcher, &parts_.broadphase, solver_,
                     &parts_.configuration) {}

        Scene(const Scene &) = delete;
        Scene &operator=(const Scene &) = delete;

        ~Scene() {
#ifdef BULLET282_MIXED_ISLANDS
            for (auto &constraint: constraints_) world_.removeConstraint(constraint.get());
            constraints_.clear();
#endif
            for (auto &record: bodies_) world_.removeRigidBody(record.body.get());
            bodies_.clear();
        }

        btDiscreteDynamicsWorld &world() { return world_; }
        const btDiscreteDynamicsWorld &world() const { return world_; }
        btCollisionDispatcher &dispatcher() { return parts_.dispatcher; }
        const btCollisionDispatcher &dispatcher() const { return parts_.dispatcher; }
        int referenceJointBatches() const { return derivedSolver_.jointBatches; }

#ifdef BULLET282_MIXED_ISLANDS
        template<class Constraint, class... Args>
        Constraint *addConstraint(Args &&...args) {
            auto constraint = std::make_unique<Constraint>(std::forward<Args>(args)...);
            auto *result = constraint.get();
            world_.addConstraint(result);
            constraints_.push_back(std::move(constraint));
            return result;
        }
#endif

        btRigidBody *add(btCollisionShape &shape, btScalar mass,
                         const btVector3 &position, bool kinematic = false) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(position);
            btVector3 inertia(0, 0, 0);
            if (mass != btScalar(0)) shape.calculateLocalInertia(mass, inertia);
            BodyRecord record;
            record.motion = std::make_unique<btDefaultMotionState>(transform);
            btRigidBody::btRigidBodyConstructionInfo info(mass, record.motion.get(),
                                                          &shape, inertia);
            record.body = std::make_unique<btRigidBody>(info);
            if (kinematic) {
                record.body->setCollisionFlags(record.body->getCollisionFlags() |
                                               btCollisionObject::CF_KINEMATIC_OBJECT);
                record.body->setActivationState(DISABLE_DEACTIVATION);
            }
            auto *result = record.body.get();
            world_.addRigidBody(result);
            bodies_.push_back(std::move(record));
            return result;
        }

    private:
        WorldParts parts_;
        btSequentialImpulseConstraintSolver exactSolver_;
        DerivedSequentialSolver derivedSolver_;
        btSequentialImpulseConstraintSolver *solver_;
        btDiscreteDynamicsWorld world_;
        std::vector<BodyRecord> bodies_;
#ifdef BULLET282_MIXED_ISLANDS
        std::vector<std::unique_ptr<btTypedConstraint>> constraints_;
#endif
    };

    struct BodyState {
        btTransform transform;
        btVector3 linearVelocity;
        btVector3 angularVelocity;
    };

    struct ContactState {
        int bodyA;
        int bodyB;
        int pointCount;
        std::vector<btScalar> impulses;
    };

    struct Snapshot {
        std::vector<BodyState> bodies;
        std::vector<ContactState> contacts;
    };

    Snapshot capture(const Scene &scene) {
        Snapshot snapshot;
        const btCollisionObjectArray &objects = scene.world().getCollisionObjectArray();
        std::unordered_map<const btCollisionObject *, int> index;
        snapshot.bodies.reserve(static_cast<std::size_t>(objects.size()));
        for (int i = 0; i < objects.size(); ++i) {
            index.emplace(objects[i], i);
            const auto *body = btRigidBody::upcast(objects[i]);
            if (body) {
                snapshot.bodies.push_back({body->getWorldTransform(),
                                           body->getLinearVelocity(), body->getAngularVelocity()});
            }
        }
        for (int i = 0; i < scene.dispatcher().getNumManifolds(); ++i) {
            const auto *manifold = scene.dispatcher().getManifoldByIndexInternal(i);
            ContactState contact;
            contact.bodyA = index.at(manifold->getBody0());
            contact.bodyB = index.at(manifold->getBody1());
            contact.pointCount = manifold->getNumContacts();
            for (int point = 0; point < contact.pointCount; ++point) {
                const auto &cp = manifold->getContactPoint(point);
                contact.impulses.push_back(cp.m_appliedImpulse);
                contact.impulses.push_back(cp.m_appliedImpulseLateral1);
                contact.impulses.push_back(cp.m_appliedImpulseLateral2);
            }
            snapshot.contacts.push_back(std::move(contact));
        }
        return snapshot;
    }

    bool equal(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool equal(const btTransform &a, const btTransform &b) {
        return equal(a.getOrigin(), b.getOrigin()) &&
               a.getRotation().x() == b.getRotation().x() &&
               a.getRotation().y() == b.getRotation().y() &&
               a.getRotation().z() == b.getRotation().z() &&
               a.getRotation().w() == b.getRotation().w();
    }

    bool equal(const Snapshot &a, const Snapshot &b) {
        if (a.bodies.size() != b.bodies.size() || a.contacts.size() != b.contacts.size())
            return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            if (!equal(a.bodies[i].transform, b.bodies[i].transform) ||
                !equal(a.bodies[i].linearVelocity, b.bodies[i].linearVelocity) ||
                !equal(a.bodies[i].angularVelocity, b.bodies[i].angularVelocity))
                return false;
        }
        for (std::size_t i = 0; i < a.contacts.size(); ++i) {
            const auto &lhs = a.contacts[i];
            const auto &rhs = b.contacts[i];
            if (lhs.bodyA != rhs.bodyA || lhs.bodyB != rhs.bodyB ||
                lhs.pointCount != rhs.pointCount || lhs.impulses != rhs.impulses)
                return false;
        }
        return true;
    }

    enum class Scenario { Separated,
                          Unsplit,
                          Chain,
                          LptChains,
                          LptUniformChains,
                          Kinematic,
                          ShuffledPairs,
                          RandomSolver };

    constexpr std::array<int, 8> kLptUnevenChainLengths = {257, 65, 65, 65,
                                                           257, 65, 65, 65};

    void configureSolver(btDiscreteDynamicsWorld &world, Scenario scenario) {
        btContactSolverInfo &info = world.getSolverInfo();
        info.m_splitImpulse = true;
        info.m_minimumSolverBatchSize = 128;
        if (scenario == Scenario::RandomSolver) info.m_solverMode |= SOLVER_RANDMIZE_ORDER;
        if (scenario == Scenario::Unsplit) world.getSimulationIslandManager()->setSplitIslands(false);
    }

    bool runScenario(const std::string &label, Scenario scenario, int ballCount, bool expectParallel,
                     bool expectLpt = false) {
        btStaticPlaneShape actualGroundShape(btVector3(0, 1, 0), 0);
        btStaticPlaneShape expectedGroundShape(btVector3(0, 1, 0), 0);
        btSphereShape actualBallShape(btScalar(0.5));
        btSphereShape expectedBallShape(btScalar(0.5));
        Scene derived(true);
        Scene exact(false);
        configureSolver(derived.world(), scenario);
        configureSolver(exact.world(), scenario);
        const bool kinematicGround = scenario == Scenario::Kinematic;
        exact.add(expectedGroundShape, 0, btVector3(0, 0, 0), kinematicGround);
        derived.add(actualGroundShape, 0, btVector3(0, 0, 0), kinematicGround);

        const std::vector<int> lptChainLengths = scenario == Scenario::LptUniformChains
                                                         ? std::vector<int>(8, 128)
                                                         : std::vector<int>(kLptUnevenChainLengths.begin(),
                                                                            kLptUnevenChainLengths.end());
        const int lptBallCount = std::accumulate(lptChainLengths.begin(),
                                                 lptChainLengths.end(), 0);
        std::vector<int> order(static_cast<std::size_t>(ballCount));
        std::iota(order.begin(), order.end(), 0);
        if (scenario == Scenario::ShuffledPairs) std::shuffle(order.begin(), order.end(), std::mt19937(0x282));
        for (const int index: order) {
            btScalar x = btScalar(index * 2);
            if (scenario == Scenario::Chain) x = btScalar(index) * btScalar(0.99);
            if (scenario == Scenario::LptChains || scenario == Scenario::LptUniformChains) {
                if (index >= lptBallCount) {
                    std::cerr << label << ": ball count exceeds configured LPT chains\n";
                    return false;
                }
                int chain = 0;
                int offset = index;
                while (offset >= lptChainLengths[static_cast<std::size_t>(chain)]) {
                    offset -= lptChainLengths[static_cast<std::size_t>(chain)];
                    ++chain;
                }
                x = btScalar(chain * 600) + btScalar(offset) * btScalar(0.99);
            }
            if (scenario == Scenario::ShuffledPairs) x = btScalar((index / 2) * 3) + (index % 2) * btScalar(0.95);
            const btVector3 position(x, btScalar(0.44), 0);
            exact.add(expectedBallShape, 1, position);
            derived.add(actualBallShape, 1, position);
        }

        for (int frame = 0; frame < 4; ++frame) {
            exact.world().stepSimulation(btScalar(1.0 / 60.0), 1,
                                         btScalar(1.0 / 60.0));
#ifdef BULLET282_PARALLEL_ISLANDS
            if (frame == 0 && bt282LastSolveParallel() != expectParallel) {
                std::cerr << label << ": exact solver parallel decision mismatch\n";
                return false;
            }
#else
            (void) expectParallel;
#endif
#ifdef BULLET282_ISLAND_LPT
            if (frame == 0 && bt282LastSolveLpt() != expectLpt) {
                std::cerr << label << ": exact solver LPT decision mismatch\n";
                return false;
            }
#else
            (void) expectLpt;
#endif
            if (frame == 0 && ballCount > 0) {
                int contacts = 0;
                for (int i = 0; i < exact.dispatcher().getNumManifolds(); ++i)
                    contacts += exact.dispatcher().getManifoldByIndexInternal(i)->getNumContacts();
                if (contacts == 0) {
                    std::cerr << label << ": first step produced no contacts\n";
                    return false;
                }
            }
            derived.world().stepSimulation(btScalar(1.0 / 60.0), 1,
                                           btScalar(1.0 / 60.0));
#ifdef BULLET282_PARALLEL_ISLANDS
            if (frame == 0 && bt282LastSolveParallel()) {
                std::cerr << label << ": derived solver did not fall back\n";
                return false;
            }
#endif
            if (!equal(capture(derived), capture(exact))) {
                std::cerr << label << ": state mismatch at frame " << frame << '\n';
                return false;
            }
        }
        return true;
    }

#ifdef BULLET282_MIXED_ISLANDS
    enum class MixedConstraintKind { Point2Point,
                                     Hinge,
                                     MixedExactTypes,
                                     DerivedPoint2Point };

    struct MixedConfig {
        const char *label;
        int jointCount;
        int minimumBatchSize = 128;
        bool splitIslands = true;
        bool kinematicEndpoint = false;
        bool disabledConstraint = false;
        MixedConstraintKind kind = MixedConstraintKind::Point2Point;
        bool expectParallel = false;
    };

    bool runMixedScenario(const MixedConfig &config) {
        constexpr int contactBallCount = 1024;
        btStaticPlaneShape actualGroundShape(btVector3(0, 1, 0), 0);
        btStaticPlaneShape expectedGroundShape(btVector3(0, 1, 0), 0);
        btSphereShape actualBallShape(btScalar(0.5));
        btSphereShape expectedBallShape(btScalar(0.5));
        btSphereShape actualJointShape(btScalar(0.1));
        btSphereShape expectedJointShape(btScalar(0.1));
        Scene derived(true);
        Scene exact(false);
        configureSolver(derived.world(), Scenario::Separated);
        configureSolver(exact.world(), Scenario::Separated);
        derived.world().getSolverInfo().m_minimumSolverBatchSize = config.minimumBatchSize;
        exact.world().getSolverInfo().m_minimumSolverBatchSize = config.minimumBatchSize;
        if (!config.splitIslands) {
            derived.world().getSimulationIslandManager()->setSplitIslands(false);
            exact.world().getSimulationIslandManager()->setSplitIslands(false);
        }
        const bool kinematic = config.kinematicEndpoint;
        auto *derivedGround = derived.add(actualGroundShape, 0, btVector3(0, 0, 0), kinematic);
        auto *exactGround = exact.add(expectedGroundShape, 0, btVector3(0, 0, 0), kinematic);
        for (int i = 0; i < contactBallCount; ++i) {
            const btVector3 position(btScalar(i * 2), btScalar(0.44), 0);
            exact.add(expectedBallShape, 1, position);
            derived.add(actualBallShape, 1, position);
        }

        for (int i = 0; i < config.jointCount; ++i) {
            const btVector3 position(btScalar(i * 3), btScalar(10), 0);
            auto *exactBody = exact.add(expectedJointShape, 1, position);
            auto *derivedBody = derived.add(actualJointShape, 1, position);
            const btVector3 pivot(0, 0, 0);
            const MixedConstraintKind kind = config.kind == MixedConstraintKind::MixedExactTypes
                                                     ? (i % 2 ? MixedConstraintKind::Hinge
                                                              : MixedConstraintKind::Point2Point)
                                                     : config.kind;
            btTypedConstraint *exactConstraint;
            btTypedConstraint *derivedConstraint;
            if (kind == MixedConstraintKind::Hinge) {
                exactConstraint = exact.addConstraint<btHingeConstraint>(
                        *exactGround, *exactBody, pivot, pivot, btVector3(0, 1, 0), btVector3(0, 1, 0));
                derivedConstraint = derived.addConstraint<btHingeConstraint>(
                        *derivedGround, *derivedBody, pivot, pivot, btVector3(0, 1, 0), btVector3(0, 1, 0));
            } else if (kind == MixedConstraintKind::DerivedPoint2Point) {
                exactConstraint = exact.addConstraint<DerivedPoint2PointConstraint>(
                        *exactGround, *exactBody, pivot, pivot);
                derivedConstraint = derived.addConstraint<DerivedPoint2PointConstraint>(
                        *derivedGround, *derivedBody, pivot, pivot);
            } else {
                exactConstraint = exact.addConstraint<btPoint2PointConstraint>(
                        *exactGround, *exactBody, pivot, pivot);
                derivedConstraint = derived.addConstraint<btPoint2PointConstraint>(
                        *derivedGround, *derivedBody, pivot, pivot);
            }
            if (config.disabledConstraint) {
                exactConstraint->setEnabled(false);
                derivedConstraint->setEnabled(false);
            }
        }

        exact.world().stepSimulation(btScalar(1.0 / 60.0), 1, btScalar(1.0 / 60.0));
        if (bt282LastSolveParallel() != config.expectParallel) {
            std::cerr << config.label << ": exact solver parallel decision mismatch\n";
            return false;
        }
        const int serialJointBatches = bt282LastSerialJointBatches();
        derived.world().stepSimulation(btScalar(1.0 / 60.0), 1, btScalar(1.0 / 60.0));
        const int reference = derived.referenceJointBatches();
        if (!reference || serialJointBatches != (config.expectParallel ? reference : 0)) {
            std::cerr << config.label << ": joint batches on mixed path=" << serialJointBatches
                      << " reference=" << reference << '\n';
            return false;
        }
        if (bt282LastSolveParallel()) {
            std::cerr << config.label << ": derived solver did not fall back\n";
            return false;
        }
        if (!equal(capture(derived), capture(exact))) {
            std::cerr << config.label << ": state mismatch against sequential reference\n";
            return false;
        }
        return true;
    }
#endif

}// namespace

int main() {
    if (!runScenario("below threshold", Scenario::Separated, 1023, false)) return EXIT_FAILURE;
    if (!runScenario("parallel separated contacts", Scenario::Separated, 1024, true)) return EXIT_FAILURE;
    if (!runScenario("split islands disabled", Scenario::Unsplit, 1024, false)) return EXIT_FAILURE;
    if (!runScenario("kinematic shared ground", Scenario::Kinematic, 1024, false)) return EXIT_FAILURE;
    if (!runScenario("shuffled touching pairs", Scenario::ShuffledPairs, 1024, true)) return EXIT_FAILURE;
    if (!runScenario("randomized solver order", Scenario::RandomSolver, 1024, false)) return EXIT_FAILURE;
    if (!runScenario("one physical island", Scenario::Chain, 1024, false)) return EXIT_FAILURE;
#ifdef BULLET282_ISLAND_LPT
    const int lptUnevenBallCount = std::accumulate(kLptUnevenChainLengths.begin(),
                                                   kLptUnevenChainLengths.end(), 0);
    if (!runScenario("LPT uneven contact islands", Scenario::LptChains, lptUnevenBallCount, true, true)) return EXIT_FAILURE;
    if (!runScenario("LPT uniform contact islands", Scenario::LptUniformChains, 1024, true, false)) return EXIT_FAILURE;
#endif
#ifdef BULLET282_MIXED_ISLANDS
    if (!runMixedScenario({"one supported point joint", 1, 128, true, false, false,
                           MixedConstraintKind::Point2Point, true})) return EXIT_FAILURE;
    if (!runMixedScenario({"64 supported mixed joints", 64, 128, true, false, false,
                           MixedConstraintKind::MixedExactTypes, true})) return EXIT_FAILURE;
    if (!runMixedScenario({"65 joints fall back globally", 65, 128, true, false, false,
                           MixedConstraintKind::Point2Point, false})) return EXIT_FAILURE;
    if (!runMixedScenario({"mixed tail carries joints", 8, 128, true, false, false,
                           MixedConstraintKind::Point2Point, true})) return EXIT_FAILURE;
    if (!runMixedScenario({"batch size one submits each island", 1, 1, true, false, false,
                           MixedConstraintKind::Point2Point, true})) return EXIT_FAILURE;
    if (!runMixedScenario({"split islands disabled", 1, 128, false, false, false,
                           MixedConstraintKind::Point2Point, false})) return EXIT_FAILURE;
    if (!runMixedScenario({"derived joint falls back", 1, 128, true, false, false,
                           MixedConstraintKind::DerivedPoint2Point, false})) return EXIT_FAILURE;
    if (!runMixedScenario({"kinematic joint endpoint falls back", 1, 128, true, true, false,
                           MixedConstraintKind::Point2Point, false})) return EXIT_FAILURE;
    if (!runMixedScenario({"disabled joint falls back", 1, 128, true, false, true,
                           MixedConstraintKind::Point2Point, false})) return EXIT_FAILURE;
    if (!runMixedScenario({"too few parallel batches", 1, 800, true, false, false,
                           MixedConstraintKind::Point2Point, false})) return EXIT_FAILURE;
#endif
    if (!runScenario("empty scene", Scenario::Separated, 0, false)) return EXIT_FAILURE;
    std::cout << "island solver matches the sequential reference\n";
    return EXIT_SUCCESS;
}
