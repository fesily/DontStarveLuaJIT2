#include "btBulletDynamicsCommon.h"
#include "BulletCollision/NarrowPhaseCollision/btPersistentManifold.h"
#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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
extern int bt282FusedTeams();
extern void bt282EnableFusedRows(bool);
#endif
#ifdef BULLET282_FUSED_SOLVE
extern void bt282EnableFusedSolve(bool);
extern int bt282FusedSolves();
#endif

namespace {
    using Clock = std::chrono::steady_clock;
    constexpr int kRounds = 7;
    constexpr btScalar kOverlap = btScalar(-0.06);

    struct Edge {
        int a;
        int b;
    };

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btSequentialImpulseConstraintSolver solver;
        btContactSolverInfo info;
        btSphereShape shape{btScalar(0.5)};
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;
        std::vector<std::unique_ptr<btPersistentManifold>> ownedManifolds;
        std::vector<btPersistentManifold *> manifolds;
        std::vector<btCollisionObject *> bodyPointers;

        explicit Scene(int count, bool layered) {
            motions.reserve(count);
            bodies.reserve(count);
            bodyPointers.reserve(count);
            for (int i = 0; i < count; ++i) {
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar(i), 0, 0));
                motions.emplace_back(new btDefaultMotionState(transform));
                btVector3 inertia(0, 0, 0);
                shape.calculateLocalInertia(btScalar(1), inertia);
                btRigidBody::btRigidBodyConstructionInfo construction(
                        btScalar(1), motions.back().get(), &shape, inertia);
                bodies.emplace_back(new btRigidBody(construction));
                bodies.back()->setActivationState(DISABLE_DEACTIVATION);
                bodyPointers.push_back(bodies.back().get());
            }

            std::vector<Edge> edges;
            edges.reserve(count);
            if (layered) {
                for (int parity = 0; parity < 2; ++parity)
                    for (int i = parity; i < count; i += 2)
                        edges.push_back({i, (i + 1) % count});
            } else {
                for (int i = 0; i + 1 < count; ++i)
                    edges.push_back({i, i + 1});
            }

            ownedManifolds.reserve(edges.size());
            manifolds.reserve(edges.size());
            for (const Edge &edge: edges) {
                auto manifold = std::make_unique<btPersistentManifold>(
                        bodies[edge.a].get(), bodies[edge.b].get(), 0, btScalar(0.02), btScalar(0.02));
                btManifoldPoint point(btVector3(0, 0, 0), btVector3(0, 0, 0),
                                      btVector3(0, 1, 0), kOverlap);
                point.m_positionWorldOnA = bodies[edge.a]->getCenterOfMassPosition() + btVector3(0, -0.5, 0);
                point.m_positionWorldOnB = bodies[edge.b]->getCenterOfMassPosition() + btVector3(0, 0.5, 0);
                point.m_partId0 = point.m_partId1 = point.m_index0 = point.m_index1 = -1;
                point.m_combinedFriction = btScalar(0.8);
                point.m_combinedRestitution = btScalar(0);
                point.m_appliedImpulse = btScalar(0);
                point.m_appliedImpulseLateral1 = btScalar(0.02);
                point.m_appliedImpulseLateral2 = btScalar(0.01);
                point.m_lateralFrictionDir1 = btVector3(1, 0, 0);
                point.m_lateralFrictionDir2 = btVector3(0, 0, 1);
                point.m_lateralFrictionInitialized = true;
                manifold->addManifoldPoint(point);
                manifolds.push_back(manifold.get());
                ownedManifolds.emplace_back(std::move(manifold));
            }

            info.m_numIterations = 10;
            info.m_timeStep = btScalar(1.0 / 60.0);
            info.m_solverMode |= SOLVER_USE_WARMSTARTING;
            info.m_solverMode &= ~SOLVER_RANDMIZE_ORDER;
#if defined(BULLET282_FUSED_SOLVE) && !defined(BULLET282_TEST_NEON_ROWS)
            info.m_solverMode &= ~SOLVER_SIMD;
#endif
        }

        void reset() {
            for (int i = 0; i < static_cast<int>(bodies.size()); ++i) {
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar(i), 0, 0));
                bodies[i]->setWorldTransform(transform);
                bodies[i]->setInterpolationWorldTransform(transform);
                bodies[i]->setLinearVelocity(btVector3(0, btScalar(i % 2 ? 0.1 : -0.1), 0));
                bodies[i]->setAngularVelocity(btVector3(0, 0, 0));
                bodies[i]->clearForces();
            }
            for (auto *manifold: manifolds) {
                btManifoldPoint &point = manifold->getContactPoint(0);
                point.m_appliedImpulse = btScalar(0.03);
                point.m_appliedImpulseLateral1 = btScalar(0.02);
                point.m_appliedImpulseLateral2 = btScalar(0.01);
            }
        }

        btScalar solve() {
            return solver.solveGroup(bodyPointers.data(), static_cast<int>(bodyPointers.size()),
                                     manifolds.data(), static_cast<int>(manifolds.size()),
                                     nullptr, 0, info, nullptr, &dispatcher);
        }

        bool hasSeparationImpulse() const {
            return bodies.front()->getWorldTransform().getOrigin().y() != 0;
        }
    };

    struct Mode {
        const char *name;
        bool convert;
        bool iterations;
        bool fused = false;
        bool full = false;
        bool packets = false;
    };
#ifdef BULLET282_TEST_NEON_PACKETS
    constexpr std::array<Mode, 2> kModes{{
#ifdef BULLET282_FUSED_SOLVE
        {"single", true, true, true, true}, {"packets", true, true, true, true, true}
#else
        {"single", true, true}, {"packets", true, true, false, false, true}
#endif
    }};
#elif defined(BULLET282_FUSED_SOLVE)
    constexpr std::array<Mode, 6> kModes{{{"original", false, false}, {"conversion", true, false}, {"iterations", false, true}, {"both", true, true}, {"fused", true, true, true}, {"full", true, true, true, true}}};
#elif defined(BULLET282_FUSED_ROWS)
    constexpr std::array<Mode, 5> kModes{{{"original", false, false}, {"conversion", true, false}, {"iterations", false, true}, {"both", true, true}, {"fused", true, true, true}}};
#else
    constexpr std::array<Mode, 4> kModes{{{"original", false, false}, {"conversion", true, false}, {"iterations", false, true}, {"both", true, true}}};
#endif

    double median(std::vector<double> values) {
        std::sort(values.begin(), values.end());
        return values[values.size() / 2];
    }

    double sample(Scene &scene, const Mode &mode) {
        scene.reset();
        bt282EnableGiantSolver(mode.convert, mode.iterations);
#ifdef BULLET282_TEST_NEON_PACKETS
        bt282EnablePackets(mode.packets);
#endif
#ifdef BULLET282_FUSED_ROWS
        bt282EnableFusedRows(mode.fused);
#endif
#ifdef BULLET282_FUSED_SOLVE
        bt282EnableFusedSolve(mode.full);
#endif
        const auto begin = Clock::now();
        scene.solve();
        const double elapsed = static_cast<double>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count());
        const int conversions = bt282ParallelConversions();
        const int iterations = bt282ParallelIterations();
#ifdef BULLET282_TEST_NEON_PACKETS
        if (bool(bt282PacketKinds()) != (mode.packets && iterations)) {
            std::fprintf(stderr, "packet activation mismatch\n");
            std::exit(EXIT_FAILURE);
        }
#endif
#ifdef BULLET282_FUSED_SOLVE
        if (bt282FusedSolves() != int(mode.full && iterations)) {
            std::fprintf(stderr, "full solve activation mismatch\n");
            std::exit(EXIT_FAILURE);
        }
#endif
#ifdef BULLET282_FUSED_ROWS
        if (bt282FusedTeams() != int(mode.fused && iterations)) {
            std::fprintf(stderr, "fused benchmark requires multiple OpenMP threads\n");
            std::exit(EXIT_FAILURE);
        }
#endif
        const bool layered = scene.manifolds.size() == scene.bodies.size();
        if (conversions != int(mode.convert) || iterations != int(mode.iterations && layered && scene.manifolds.size() >= 16384)) {
            std::fprintf(stderr, "%s path miss: conversions=%d iterations=%d\n",
                         mode.name, conversions, iterations);
            std::exit(EXIT_FAILURE);
        }
        if (!scene.hasSeparationImpulse()) {
            std::fprintf(stderr, "%s produced no separation impulse\n", mode.name);
            std::exit(EXIT_FAILURE);
        }
        return elapsed;
    }

    void run(int count, bool layered) {
        Scene scene(count, layered);
        for (const auto &mode: kModes) sample(scene, mode);
        std::array<std::vector<double>, kModes.size()> samples;
        for (int round = 0; round < kRounds; ++round) {
            for (std::size_t offset = 0; offset < kModes.size(); ++offset) {
                const std::size_t index = (offset + static_cast<std::size_t>(round)) % kModes.size();
                samples[index].push_back(sample(scene, kModes[index]));
            }
        }
        for (std::size_t i = 0; i < kModes.size(); ++i)
            std::printf("%d,%s,%s,%.1f\n", count, layered ? "two_layer" : "ordered_chain",
                        kModes[i].name, median(samples[i]));
    }
}// namespace

int main() {
    std::printf("bodies,layout,mode,median_ns\n");
#ifdef BULLET282_TEST_NEON_PACKETS
    for (int count: {16384, 16386, 32768}) run(count, true);
#else
    for (int count: {4096, 8192, 16384}) {
        run(count, true);
        run(count, false);
    }
#endif
}
