#include "btBulletDynamicsCommon.h"
#include "LinearMath/btNeonTarget282.h"
#if defined(BULLET282_DISABLE_NEON) && (defined(BT282_HAS_NEON) || defined(BULLET282_TEST_NEON_PACKETS))
#error The fallback fixture must not compile the AArch64 NEON path
#endif
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"
#include "BulletDynamics/ConstraintSolver/btContactSolverInfo.h"
#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"
#ifdef BULLET282_TEST_SCRATCH
#include "LinearMath/btScratch282.h"
#endif

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <random>
#include <string>
#include <memory>
#include <vector>

extern void bt282EnableGiantSolver(bool convert, bool iterations);
extern int bt282ParallelConversions();
extern int bt282ParallelIterations();
#ifdef BULLET282_TEST_NEON_PACKETS
extern void bt282EnablePackets(bool);
extern unsigned bt282PacketKinds();
#endif
#ifdef BULLET282_FUSED_ROWS
#include <omp.h>
extern int bt282FusedTeams();
extern void bt282EnableFusedRows(bool);
#endif
#ifdef BULLET282_FUSED_SOLVE
extern int bt282FusedPlans();
extern int bt282FusedSolves();
extern void bt282EnableFusedSolve(bool);
#endif

namespace {
#if defined(BULLET282_PARALLEL_CONVERT)
    constexpr bool kExpectParallelConvert = true;
#else
    constexpr bool kExpectParallelConvert = false;
#endif
#if defined(BULLET282_PARALLEL_ROWS)
    constexpr bool kExpectParallelRows = true;
#else
    constexpr bool kExpectParallelRows = false;
#endif

    constexpr int kBodyCount = 8192;

    struct Scene {
        btSphereShape shape{btScalar(0.5)};
        std::vector<btDefaultMotionState> motion;
        std::vector<std::unique_ptr<btRigidBody>> bodies;
        std::vector<btPersistentManifold> ownedManifolds;
        std::vector<btPersistentManifold *> manifolds;
        std::vector<btCollisionObject *> objects;

        explicit Scene(unsigned seed)
            : motion(kBodyCount), bodies(), ownedManifolds(), manifolds(), objects() {
            bodies.reserve(kBodyCount);
            ownedManifolds.reserve(kBodyCount);
            manifolds.reserve(kBodyCount);
            objects.reserve(kBodyCount);
            std::mt19937 rng(seed);
            std::uniform_real_distribution<float> value(-0.2f, 0.2f);
            for (int i = 0; i < kBodyCount; ++i) {
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar(i), btScalar(value(rng)), 0));
                motion[static_cast<std::size_t>(i)].setWorldTransform(transform);
                btVector3 inertia;
                shape.calculateLocalInertia(btScalar(1), inertia);
                btRigidBody::btRigidBodyConstructionInfo ci(btScalar(1),
                                                            &motion[static_cast<std::size_t>(i)], &shape, inertia);
                bodies.push_back(std::make_unique<btRigidBody>(ci));
                btRigidBody &body = *bodies.back();
                body.setLinearVelocity(btVector3(btScalar(value(rng)), btScalar(value(rng)), btScalar(value(rng))));
                body.setAngularVelocity(btVector3(btScalar(value(rng)), btScalar(value(rng)), btScalar(value(rng))));
                body.applyCentralForce(btVector3(btScalar(value(rng)), btScalar(value(rng)), btScalar(value(rng))));
                objects.push_back(&body);
            }
            for (int i = 0; i < kBodyCount; ++i) {
                const int j = (i + 1) % kBodyCount;
                ownedManifolds.emplace_back(bodies[static_cast<std::size_t>(i)].get(),
                                            bodies[static_cast<std::size_t>(j)].get(), 0, btScalar(0.02), btScalar(0.02));
                btPersistentManifold &manifold = ownedManifolds.back();
                btManifoldPoint point(btVector3(btScalar(0.5), 0, 0),
                                      btVector3(btScalar(-0.5), 0, 0),
                                      btVector3(btScalar(0.2), btScalar(0.97), btScalar(0.1)).normalized(),
                                      btScalar(-0.01 * (1 + (i % 7))));
                point.m_positionWorldOnA = bodies[i]->getCenterOfMassPosition() + point.m_localPointA;
                point.m_positionWorldOnB = bodies[j]->getCenterOfMassPosition() + point.m_localPointB;
                point.m_partId0 = point.m_partId1 = point.m_index0 = point.m_index1 = -1;
                point.m_appliedImpulse = btScalar(0.03 + (i % 5) * 0.01);
                point.m_appliedImpulseLateral1 = btScalar(0.01 + (i % 3) * 0.005);
                point.m_appliedImpulseLateral2 = btScalar(-0.008);
                point.m_lateralFrictionDir1 = btVector3(1, 0, 0);
                point.m_lateralFrictionDir2 = btVector3(0, 0, 1);
                point.m_combinedFriction = btScalar(0.7);
                manifold.addManifoldPoint(point);
                manifolds.push_back(&manifold);
            }
        }

        void solve(btSequentialImpulseConstraintSolver &solver, const btContactSolverInfo &info,
                   bool enabled, bool ordered, bool duplicate, int count) {
            bt282EnableGiantSolver(enabled, enabled);
            std::vector<btPersistentManifold *> selected;
            selected.reserve(count);
            for (int i = 0; i < count; ++i)
                selected.push_back(manifolds[ordered ? i : (2 * i) % count + (i >= count / 2)]);
            if (duplicate) selected.back() = selected.front();
            solver.solveGroup(objects.data(), kBodyCount, selected.data(),
                              static_cast<int>(selected.size()), nullptr, 0, info, nullptr, nullptr);
        }
    };

    bool same(const Scene &a, const Scene &b) {
        for (int i = 0; i < kBodyCount; ++i) {
            const btRigidBody &x = *a.bodies[static_cast<std::size_t>(i)];
            const btRigidBody &y = *b.bodies[static_cast<std::size_t>(i)];
            const btTransform &tx = x.getWorldTransform();
            const btTransform &ty = y.getWorldTransform();
            for (int axis = 0; axis < 3; ++axis) {
                if (tx.getOrigin()[axis] != ty.getOrigin()[axis] ||
                    x.getLinearVelocity()[axis] != y.getLinearVelocity()[axis] ||
                    x.getAngularVelocity()[axis] != y.getAngularVelocity()[axis]) return false;
            }
            if (tx.getRotation().x() != ty.getRotation().x() || tx.getRotation().y() != ty.getRotation().y() ||
                tx.getRotation().z() != ty.getRotation().z() || tx.getRotation().w() != ty.getRotation().w()) return false;
        }
        for (int i = 0; i < kBodyCount; ++i) {
            if (a.bodies[i]->getCompanionId() != -1 || b.bodies[i]->getCompanionId() != -1 ||
                a.manifolds[i]->getNumContacts() != b.manifolds[i]->getNumContacts()) return false;
            for (int j = 0; j < a.manifolds[i]->getNumContacts(); ++j) {
                const auto &x = a.manifolds[i]->getContactPoint(j);
                const auto &y = b.manifolds[i]->getContactPoint(j);
                if (x.m_appliedImpulse != y.m_appliedImpulse || x.m_appliedImpulseLateral1 != y.m_appliedImpulseLateral1 ||
                    x.m_appliedImpulseLateral2 != y.m_appliedImpulseLateral2 ||
                    x.m_lateralFrictionInitialized != y.m_lateralFrictionInitialized ||
                    x.m_lateralFrictionDir1 != y.m_lateralFrictionDir1 ||
                    x.m_lateralFrictionDir2 != y.m_lateralFrictionDir2) return false;
            }
        }
        return true;
    }

    enum class Case { Ring,
                      Packets,
                      Cold,
                      Cached,
                      DoublePoint,
                      Fixed,
                      Chain,
                      Rolling,
                      Duplicate,
                      RandomOrder,
                      Interleave,
                      Small,
                      Multi };

    bool run(unsigned seed, Case kind, bool resizeTeam = false) {
        Scene reference(seed), candidate(seed);
        btContactSolverInfo info;
        info.m_numIterations = 8;
        if (kind == Case::Packets) info.m_splitImpulsePenetrationThreshold = 0;
#if defined(BULLET282_FUSED_SOLVE) && !defined(BULLET282_TEST_NEON_ROWS)
        info.m_solverMode &= ~SOLVER_SIMD;
#endif
        if (kind != Case::Cold && kind != Case::DoublePoint) info.m_solverMode |= SOLVER_USE_2_FRICTION_DIRECTIONS;
        if (kind == Case::Cold) {
            info.m_solverMode = 0;
            info.m_splitImpulse = false;
        }
        if (kind == Case::Cached)
            info.m_solverMode |= SOLVER_ENABLE_FRICTION_DIRECTION_CACHING | SOLVER_DISABLE_VELOCITY_DEPENDENT_FRICTION_DIRECTION;
        if (kind == Case::RandomOrder) info.m_solverMode |= SOLVER_RANDMIZE_ORDER;
        if (kind == Case::Interleave) info.m_solverMode |= SOLVER_INTERLEAVE_CONTACT_AND_FRICTION_CONSTRAINTS;
        for (Scene *scene: {&reference, &candidate}) {
            if (kind == Case::Packets) {
                // One extra row leaves a partial packet in a dependent level.
                auto &m = *scene->manifolds[0];
                auto extra = m.getContactPoint(0);
                extra.m_positionWorldOnA.setZ(0.25);
                extra.m_positionWorldOnB.setZ(0.25);
                m.addManifoldPoint(extra);
            }
            if (kind == Case::Rolling) scene->manifolds.back()->getContactPoint(0).m_combinedRollingFriction = 0.1;
            if (kind == Case::Fixed) {
                auto *fixed = scene->bodies.back().get();
                fixed->setMassProps(0, btVector3(0, 0, 0));
                for (int i = 0; i < kBodyCount; ++i) {
                    auto *body = scene->bodies[i % (kBodyCount - 1)].get();
                    scene->manifolds[i]->setBodies(body, fixed);
                    scene->manifolds[i]->getContactPoint(0).m_positionWorldOnB = fixed->getCenterOfMassPosition();
                }
            }
            if (kind == Case::Multi || kind == Case::DoublePoint) {
                for (int i = 0; i < kBodyCount; ++i) {
                    auto &m = *scene->manifolds[i];
                    if (kind == Case::Multi && i % 5 == 0) m.clearManifold();
                    else if (kind == Case::Multi && i % 5 == 1)
                        m.setContactProcessingThreshold(-1);
                    else if (kind == Case::DoublePoint || i % 5 == 2) {
                        auto extra = m.getContactPoint(0);
                        extra.m_positionWorldOnA.setZ(0.25);
                        extra.m_positionWorldOnB.setZ(0.25);
                        m.addManifoldPoint(extra);
                    }
                }
            }
        }
        const int count = kind == Case::Small ? 3070 : kBodyCount;
        const bool convert = kExpectParallelConvert && kind != Case::Rolling && kind != Case::Duplicate && kind != Case::Small;
        const bool rows = kExpectParallelRows && kind != Case::Fixed && kind != Case::Cold && kind != Case::Chain && kind != Case::Rolling && kind != Case::Multi &&
                          kind != Case::RandomOrder && kind != Case::Interleave && kind != Case::Small;
        btSequentialImpulseConstraintSolver referenceSolver;
        btSequentialImpulseConstraintSolver candidateSolver;
        for (int step = 0; step < 3; ++step) {
#ifdef BULLET282_FUSED_SOLVE
            if (resizeTeam) omp_set_num_threads(step == 1 ? 1 : (step == 0 ? 2 : 4));
#else
            (void) resizeTeam;
#endif
            auto serialInfo = info;
#ifdef BULLET282_TEST_NEON_ROWS
            if (kind != Case::Interleave) serialInfo.m_solverMode &= ~SOLVER_SIMD;
#endif
            reference.solve(referenceSolver, serialInfo, false, kind == Case::Chain, kind == Case::Duplicate, count);
            if (bt282ParallelConversions() || bt282ParallelIterations()) return false;
#ifdef BULLET282_FUSED_ROWS
            bt282EnableFusedRows(resizeTeam || step != 1);
#endif
#ifdef BULLET282_FUSED_SOLVE
            bt282EnableFusedSolve(resizeTeam || step != 2);
#endif
#ifdef BULLET282_TEST_SCRATCH
            btResetScratchCounters282();
#endif
#ifdef BULLET282_TEST_NEON_PACKETS
            bt282EnablePackets(true);
#endif
            candidate.solve(candidateSolver, info, true, kind == Case::Chain, kind == Case::Duplicate, count);
#ifdef BULLET282_TEST_NEON_PACKETS
            if ((rows && !(bt282PacketKinds() & 2)) || (!rows && bt282PacketKinds()) ||
                (kind == Case::Packets && bt282PacketKinds() != 7)) {
                std::cerr << "unexpected NEON packet path for case " << int(kind) << '\n';
                return false;
            }
#endif
#ifdef BULLET282_TEST_SCRATCH
            if (kind == Case::Ring && step > 0) {
                const auto scratch = btGetScratchCounters282();
                const unsigned expected = unsigned(convert) + 3 * unsigned(rows);
                if (scratch.acquisitions != expected || scratch.reuses != expected || scratch.nested) {
                    std::cerr << "unexpected solver scratch reuse\n";
                    return false;
                }
            }
#endif
#ifdef BULLET282_FUSED_ROWS
            const bool multiple = omp_get_max_threads() > 1 && !omp_in_parallel();
            if (bt282FusedTeams() != int(rows && (resizeTeam || step != 1) && multiple)) {
                std::cerr << "unexpected fused team count for case " << int(kind) << " step " << step << '\n';
                return false;
            }
#endif
#ifdef BULLET282_FUSED_SOLVE
            const bool full = multiple && (resizeTeam || step == 0) && convert && rows;
            const bool attempt = full || (multiple && step == 0 && (kind == Case::Chain || kind == Case::Fixed));
            if (bt282FusedSolves() != int(full) || bt282FusedPlans() != int(attempt)) {
                std::cerr << "unexpected fused plan/solve count for " << int(kind) << " step " << step << '\n';
                return false;
            }
#endif
            if (bt282ParallelConversions() != int(convert) || bt282ParallelIterations() != int(rows)) {
                std::cerr << "case " << int(kind) << " conversion/iteration counts " << bt282ParallelConversions()
                          << "/" << bt282ParallelIterations() << '\n';
                return false;
            }
            if (!same(reference, candidate)) {
                std::cerr << "solver state mismatch for case " << int(kind) << " step " << step << '\n';
                return false;
            }
        }
        return true;
    }
}// namespace

int main(int argc, char **argv) {
#ifdef BULLET282_FUSED_SOLVE
    if (argc == 2 && std::string(argv[1]) == "--resize-team") {
        omp_set_dynamic(0);
        return run(9012, Case::Ring, true) ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && std::string(argv[1]) == "--single") {
        omp_set_num_threads(1);
        return run(1234, Case::Ring) ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && std::string(argv[1]) == "--nested") {
        bool ok = false;
        omp_set_dynamic(0);
#pragma omp parallel num_threads(2)
        {
#pragma omp master
            { ok = omp_in_parallel() && run(5678, Case::Ring); }
        }
        return ok ? EXIT_SUCCESS : EXIT_FAILURE;
    }
#endif
    bool stress = argc > 1 && std::string(argv[1]) == "--stress";
    if (argc > 2 || (argc == 2 && !stress)) {
        std::cerr << "usage: giant_solver [--stress]\n";
        return EXIT_FAILURE;
    }
    unsigned seed = 0x28251u;
    std::mt19937 rng(seed);
    for (int i = 0; i < (stress ? 8 : 1); ++i) {
#ifdef BULLET282_TEST_NEON_PACKETS
        if (!run(rng(), Case::Packets)) return EXIT_FAILURE;
#endif
        for (auto kind: {Case::Ring, Case::Cold, Case::Cached, Case::DoublePoint, Case::Fixed, Case::Chain, Case::Rolling, Case::Duplicate,
                         Case::RandomOrder, Case::Interleave, Case::Small, Case::Multi})
            if (!run(rng(), kind)) return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
