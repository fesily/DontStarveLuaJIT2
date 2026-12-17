#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "btBulletDynamicsCommon.h"

#ifdef BULLET282_TEST_LPT
extern void bt282EnableLpt(bool enabled);
extern bool bt282LastSolveLpt();
extern bool bt282LastSolveParallel();
#endif

#ifdef BULLET282_MIXED_ISLANDS
extern bool bt282LastSolveParallel();
extern int bt282LastSerialJointBatches();
#endif

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int chainLengths[] = {257, 65, 65, 65, 257, 65, 65, 65};

    // The island-parallel path accepts only the exact default solver type.
    class SerialSolver : public btSequentialImpulseConstraintSolver {};

    class TimedWorld : public btDiscreteDynamicsWorld {
    public:
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;

        std::uint64_t solveNanoseconds = 0;

        void calculateIslands() { calculateSimulationIslands(); }

        void solveConstraints(btContactSolverInfo &info) override {
            const auto begin = Clock::now();
            btDiscreteDynamicsWorld::solveConstraints(info);
            solveNanoseconds += static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count());
        }
    };

    struct Scene {
        std::unique_ptr<btDefaultCollisionConfiguration> config;
        std::unique_ptr<btCollisionDispatcher> dispatcher;
        std::unique_ptr<btDbvtBroadphase> broadphase;
        std::unique_ptr<btSequentialImpulseConstraintSolver> solver;
        std::unique_ptr<TimedWorld> world;
        std::unique_ptr<btStaticPlaneShape> plane;
        std::unique_ptr<btSphereShape> sphere;
        std::unique_ptr<btDefaultMotionState> planeMotion;
        std::unique_ptr<btRigidBody> ground;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> balls;
        std::vector<std::unique_ptr<btPoint2PointConstraint>> joints;

        Scene(int count, bool serial, bool skewed = false, int jointCount = 0)
            : config(new btDefaultCollisionConfiguration),
              dispatcher(new btCollisionDispatcher(config.get())),
              broadphase(new btDbvtBroadphase),
              solver(serial ? static_cast<btSequentialImpulseConstraintSolver *>(new SerialSolver)
                            : new btSequentialImpulseConstraintSolver),
              world(new TimedWorld(dispatcher.get(), broadphase.get(), solver.get(), config.get())),
              plane(new btStaticPlaneShape(btVector3(0, 1, 0), 0)),
              sphere(new btSphereShape(btScalar(0.5))),
              planeMotion(new btDefaultMotionState(btTransform::getIdentity())) {
            world->getSolverInfo().m_minimumSolverBatchSize = 128;

            btRigidBody::btRigidBodyConstructionInfo groundInfo(btScalar(0), planeMotion.get(), plane.get());
            ground.reset(new btRigidBody(groundInfo));
            world->addRigidBody(ground.get());

            motions.reserve(count);
            balls.reserve(count);
            const int chains = skewed ? 8 : 1;
            for (int chain = 0; chain < chains; ++chain) {
                const int chainCount = skewed ? chainLengths[chain] : count;
                for (int i = 0; i < chainCount; ++i) {
                    btTransform transform;
                    transform.setIdentity();
                    if (skewed)
                        transform.setOrigin(btVector3(btScalar(chain * 300) + btScalar(i) * btScalar(0.99),
                                                      btScalar(0.49), 0));
                    else
                        transform.setOrigin(btVector3(btScalar((i % 64) * 4),
                                                      btScalar(jointCount > 0 ? 0.49 : 0.55),
                                                      btScalar((i / 64) * 4)));
                    motions.emplace_back(new btDefaultMotionState(transform));

                    btVector3 inertia(0, 0, 0);
                    sphere->calculateLocalInertia(btScalar(1), inertia);
                    btRigidBody::btRigidBodyConstructionInfo bodyInfo(
                            btScalar(1), motions.back().get(), sphere.get(), inertia);
                    std::unique_ptr<btRigidBody> body(new btRigidBody(bodyInfo));
                    body->setSleepingThresholds(btScalar(0), btScalar(0));
                    body->setActivationState(DISABLE_DEACTIVATION);
                    world->addRigidBody(body.get());
                    balls.emplace_back(std::move(body));
                }
            }
            for (int i = 0; i < jointCount; ++i) {
                std::unique_ptr<btPoint2PointConstraint> joint(new btPoint2PointConstraint(
                        *balls[static_cast<std::size_t>(2 * i)],
                        *balls[static_cast<std::size_t>(2 * i + 1)],
                        btVector3(btScalar(2), 0, 0), btVector3(btScalar(-2), 0, 0)));
                world->addConstraint(joint.get(), true);
                joints.emplace_back(std::move(joint));
            }
        }

        ~Scene() {
            for (const auto &joint: joints)
                world->removeConstraint(joint.get());
            for (const auto &body: balls)
                world->removeRigidBody(body.get());
            world->removeRigidBody(ground.get());
        }

        void step(int count, btScalar dt) {
            for (int i = 0; i < count; ++i)
                world->stepSimulation(dt, 0, dt);
        }

        bool validateSkewedContacts() {
            world->performDiscreteCollisionDetection();
            std::vector<int> perChain(8, 0);
            for (int i = 0; i < dispatcher->getNumManifolds(); ++i) {
                const btPersistentManifold *manifold = dispatcher->getManifoldByIndexInternal(i);
                if (manifold->getNumContacts() == 0) continue;
                const btRigidBody *body = btRigidBody::upcast(manifold->getBody0());
                if (!body || body == ground.get()) body = btRigidBody::upcast(manifold->getBody1());
                if (!body || body == ground.get()) continue;
                const int chain = static_cast<int>(body->getWorldTransform().getOrigin().x() / btScalar(300));
                if (chain < 0 || chain >= 8) return false;
                ++perChain[static_cast<std::size_t>(chain)];
            }
            for (std::size_t i = 0; i < perChain.size(); ++i) {
                if (perChain[i] != 2 * chainLengths[i] - 1) {
                    std::fprintf(stderr, "skewed chain %zu: expected %d manifolds, got %d\n",
                                 i, 2 * chainLengths[i] - 1, perChain[i]);
                    return false;
                }
            }
            return true;
        }

#ifdef BULLET282_MIXED_ISLANDS
        bool validateContacts() {
            world->performDiscreteCollisionDetection();
            int contacts = 0;
            for (int i = 0; i < dispatcher->getNumManifolds(); ++i)
                contacts += dispatcher->getManifoldByIndexInternal(i)->getNumContacts();
            if (contacts == 0) {
                std::fprintf(stderr, "mixed scene has no contacts\n");
                return false;
            }
            return true;
        }

        int solveMixed(int count, bool expectedParallel) {
            world->solveNanoseconds = 0;
            int observedBatches = -1;
            for (int i = 0; i < count; ++i) {
                world->getSolverInfo().m_timeStep = btScalar(1.0 / 60.0);
                world->calculateIslands();
                world->solveConstraints(world->getSolverInfo());
                const int batches = bt282LastSerialJointBatches();
                if (observedBatches < 0) observedBatches = batches;
                if (bt282LastSolveParallel() != expectedParallel ||
                    ((batches > 0) != expectedParallel) ||
                    (i > 0 && batches != observedBatches)) {
                    std::fprintf(stderr,
                                 "mixed solver gate mismatch: parallel=%d batches=%d expected_parallel=%d prior_batches=%d solve=%d\n",
                                 bt282LastSolveParallel() ? 1 : 0, batches,
                                 expectedParallel ? 1 : 0,
                                 observedBatches, i);
                    std::exit(2);
                }
            }
            return observedBatches;
        }
#endif

#ifdef BULLET282_TEST_LPT
        void solveRepeated(int count, bool parallel, bool expectLpt) {
            world->solveNanoseconds = 0;
            for (int i = 0; i < count; ++i) {
                world->getSolverInfo().m_timeStep = btScalar(1.0 / 60.0);
                world->calculateIslands();
                world->solveConstraints(world->getSolverInfo());
                if (bt282LastSolveParallel() != parallel || bt282LastSolveLpt() != expectLpt) {
                    std::fprintf(stderr, "skewed solver gate mismatch: expected LPT=%d on solve %d\n",
                                 expectLpt ? 1 : 0, i);
                    std::exit(2);
                }
            }
        }
#endif
    };

    struct Sample {
        double solveNsPerStep;
        double wholeNsPerStep;
    };

    Sample measure(Scene &scene, btScalar dt) {
        scene.world->solveNanoseconds = 0;
        const auto begin = Clock::now();
        scene.step(60, dt);
        const double wholeNs = static_cast<double>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count());
        return {static_cast<double>(scene.world->solveNanoseconds) / 60.0, wholeNs / 60.0};
    }

    double median(std::vector<double> values) {
        std::sort(values.begin(), values.end());
        return values[values.size() / 2];
    }

    void printResult(int count, const char *solver, const std::vector<double> &solve,
                     const std::vector<double> &whole) {
        std::printf("%d,%s,%.1f,%.1f\n", count, solver, median(solve), median(whole));
    }

    void runSkewedMode() {
#ifndef BULLET282_TEST_LPT
        std::fprintf(stderr, "--skewed requires a BULLET282_TEST_LPT build\n");
        std::exit(2);
#else
        constexpr int iterations = 100;
        constexpr int rounds = 5;
        std::printf("mode=skewed chains=257,65,65,65,257,65,65,65 manifolds_per_chain=2*n-1 "
                    "warmup_solves=20 measured_solves=100 rounds=5\n");
        std::printf("mode,solver,solve_median_ns_per_solve\n");
        for (int mode = 0; mode < 3; ++mode) {
            bt282EnableLpt(mode == 2);
            Scene scene(904, mode == 0, true);
            if (!scene.validateSkewedContacts()) {
                std::fprintf(stderr, "skewed scene contact validation failed\n");
                std::exit(2);
            }
            scene.solveRepeated(20, mode != 0, mode == 2);
            std::vector<double> samples;
            for (int round = 0; round < rounds; ++round) {
                scene.solveRepeated(iterations, mode != 0, mode == 2);
                samples.push_back(static_cast<double>(scene.world->solveNanoseconds) / iterations);
            }
            const char *names[] = {"serial", "round-robin", "LPT"};
            std::printf("skewed,%s,%.1f\n", names[mode], median(samples));
        }
#endif
    }

#ifdef BULLET282_MIXED_ISLANDS
    void runMixedMode() {
        constexpr int rounds = 5;
        constexpr int warmupSolves = 20;
        constexpr int measuredSolves = 100;
        const int counts[] = {2048, 4096};
        const int jointCounts[] = {1, 16, 64, 65};
        std::printf("mode=mixed warmup_solves=%d measured_solves=%d rounds=%d\n",
                    warmupSolves, measuredSolves, rounds);
        std::printf("balls,joints,solver,parallel,serial_joint_batches,median_ns_per_solve\n");
        for (int count: counts) {
            for (int jointCount: jointCounts) {
                std::vector<double> samples[2];
                int batchCounts[2] = {0, 0};
                std::unique_ptr<Scene> scenes[2];
                for (int mode = 0; mode < 2; ++mode) {
                    scenes[mode].reset(new Scene(count, mode == 0, false, jointCount));
                    if (!scenes[mode]->validateContacts()) std::exit(2);
                }
                for (int warmup = 0; warmup < warmupSolves; ++warmup) {
                    const int first = warmup & 1;
                    for (int offset = 0; offset < 2; ++offset) {
                        const int mode = offset == 0 ? first : 1 - first;
                        const bool expectedParallel = mode != 0 && jointCount <= 64;
                        batchCounts[mode] = scenes[mode]->solveMixed(1, expectedParallel);
                    }
                }
                for (int round = 0; round < rounds; ++round) {
                    const int first = round & 1;
                    for (int offset = 0; offset < 2; ++offset) {
                        const int mode = offset == 0 ? first : 1 - first;
                        const bool expectedParallel = mode != 0 && jointCount <= 64;
                        batchCounts[mode] = scenes[mode]->solveMixed(measuredSolves, expectedParallel);
                        samples[mode].push_back(
                                static_cast<double>(scenes[mode]->world->solveNanoseconds) /
                                measuredSolves);
                    }
                }
                for (int mode = 0; mode < 2; ++mode)
                    std::printf("%d,%d,%s,%d,%d,%.1f\n", count, jointCount,
                                mode == 0 ? "serial-derived" : "exact",
                                mode != 0 && jointCount <= 64 ? 1 : 0,
                                batchCounts[mode], median(samples[mode]));
            }
        }
    }
#endif

}// namespace

int main(int argc, char **argv) {
#ifdef BULLET282_MIXED_ISLANDS
    if (argc == 2 && std::string(argv[1]) == "--mixed") {
        runMixedMode();
        return 0;
    }
#else
    if (argc == 2 && std::string(argv[1]) == "--mixed") {
        std::fprintf(stderr, "--mixed requires a BULLET282_MIXED_ISLANDS testing build\n");
        return 2;
    }
#endif
    if (argc == 2 && std::string(argv[1]) == "--skewed") {
        runSkewedMode();
        return 0;
    }
    constexpr int warmupSteps = 60;
    constexpr int rounds = 5;
    const btScalar dt = btScalar(1.0 / 60.0);
    const int counts[] = {512, 1024, 2048, 4096};

    std::printf("Bullet version=%d scalar_bytes=%zu min_batch=128 warmup_steps=60 measured_steps=60 rounds=5\n",
                btGetVersion(), sizeof(btScalar));
    std::printf("count,solver,solve_median_ns_per_step,whole_median_ns_per_step\n");
    for (int count: counts) {
        Scene normal(count, false);
        Scene serial(count, true);
        normal.step(warmupSteps, dt);
        serial.step(warmupSteps, dt);

        std::vector<double> normalSolve, normalWhole, serialSolve, serialWhole;
        for (int round = 0; round < rounds; ++round) {
            Sample normalSample;
            Sample serialSample;
            if ((round & 1) == 0) {
                normalSample = measure(normal, dt);
                serialSample = measure(serial, dt);
            } else {
                serialSample = measure(serial, dt);
                normalSample = measure(normal, dt);
            }
            normalSolve.push_back(normalSample.solveNsPerStep);
            normalWhole.push_back(normalSample.wholeNsPerStep);
            serialSolve.push_back(serialSample.solveNsPerStep);
            serialWhole.push_back(serialSample.wholeNsPerStep);
        }
        printResult(count, "default", normalSolve, normalWhole);
        printResult(count, "serial-subclass", serialSolve, serialWhole);
    }
}
