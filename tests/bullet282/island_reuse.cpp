#include "btBulletDynamicsCommon.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"
#include "LinearMath/btAlignedAllocator.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef BULLET282_PARALLEL_ISLANDS
extern bool bt282LastSolveParallel();
#endif
#if defined(BULLET282_REUSE_SOLVERS)
extern unsigned long long bt282IslandSolverLaneCreations();
extern int bt282LastIslandSolverAlignedAllocations();
#endif
#if defined(BULLET282_REUSE_SCRATCH)
extern unsigned long long bt282IslandScratchCapacityGrowths();
#endif
extern int bt282AlignedAllocations();
extern int bt282AlignedFrees();

namespace {
    using Clock = std::chrono::steady_clock;
    constexpr int kBodies = 1024;
    std::atomic<int> customAllocCalls{0};
    std::atomic<int> customFreeCalls{0};
    void *probeAlloc(size_t size) {
        ++customAllocCalls;
        return std::malloc(size);
    }
    void probeFree(void *ptr) {
        ++customFreeCalls;
        std::free(ptr);
    }

    class FallbackSolver : public btSequentialImpulseConstraintSolver {};

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver exact;
        FallbackSolver fallback;
        btDiscreteDynamicsWorld world;
        btStaticPlaneShape groundShape{btVector3(0, 1, 0), 0};
        btSphereShape ballShape{btScalar(0.5)};
        btDefaultMotionState groundMotion{btTransform::getIdentity()};
        std::unique_ptr<btRigidBody> ground;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> balls;

        explicit Scene(bool reference)
            : world(&dispatcher, &broadphase, reference ? static_cast<btConstraintSolver *>(&fallback) : static_cast<btConstraintSolver *>(&exact),
                    &configuration) {
            world.getSolverInfo().m_minimumSolverBatchSize = 128;
            btRigidBody::btRigidBodyConstructionInfo groundInfo(0, &groundMotion, &groundShape);
            ground.reset(new btRigidBody(groundInfo));
            world.addRigidBody(ground.get());
            motions.reserve(kBodies);
            balls.reserve(kBodies);
            for (int i = 0; i < kBodies; ++i) {
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar(i * 2), btScalar(0.49), 0));
                motions.emplace_back(new btDefaultMotionState(transform));
                btVector3 inertia(0, 0, 0);
                ballShape.calculateLocalInertia(1, inertia);
                btRigidBody::btRigidBodyConstructionInfo bodyInfo(1, motions.back().get(),
                                                                  &ballShape, inertia);
                balls.emplace_back(new btRigidBody(bodyInfo));
                balls.back()->setActivationState(DISABLE_DEACTIVATION);
                world.addRigidBody(balls.back().get());
            }
        }

        ~Scene() {
            for (auto &ball: balls) world.removeRigidBody(ball.get());
            world.removeRigidBody(ground.get());
        }

        void step() { world.stepSimulation(btScalar(1.0 / 60.0), 1, btScalar(1.0 / 60.0)); }
    };

    bool sameState(const Scene &a, const Scene &b) {
        if (a.balls.size() != b.balls.size()) return false;
        for (std::size_t i = 0; i < a.balls.size(); ++i) {
            const btRigidBody &lhs = *a.balls[i];
            const btRigidBody &rhs = *b.balls[i];
            for (int axis = 0; axis != 3; ++axis) {
                if (lhs.getWorldTransform().getOrigin()[axis] != rhs.getWorldTransform().getOrigin()[axis] ||
                    lhs.getLinearVelocity()[axis] != rhs.getLinearVelocity()[axis] ||
                    lhs.getAngularVelocity()[axis] != rhs.getAngularVelocity()[axis])
                    return false;
            }
        }
        return true;
    }

    bool differentialRun(int steps, bool requireActivation) {
        Scene parallel(false);
        Scene reference(true);
        for (int frame = 0; frame < steps; ++frame) {
            reference.step();
            parallel.step();
#ifdef BULLET282_PARALLEL_ISLANDS
            if (requireActivation && !bt282LastSolveParallel()) {
                std::cerr << "parallel island solver was not activated\n";
                return false;
            }
#else
            (void) requireActivation;
#endif
            if (!sameState(parallel, reference)) {
                std::cerr << "solver state diverged at frame " << frame << '\n';
                return false;
            }
#ifdef BULLET282_REUSE_SOLVERS
            if (bt282LastIslandSolverAlignedAllocations() != 0) {
                std::cerr << "warm solver path allocated aligned workspace at frame " << frame << '\n';
                return false;
            }
#endif
        }
        return true;
    }

    bool runWarmChurn(int steps = 20) {
#ifdef BULLET282_REUSE_SOLVERS
        const bool coldLanes = bt282IslandSolverLaneCreations() == 0;
#endif
        Scene parallel(false);
        Scene reference(true);
        for (int i = 0; i < 2; ++i) {
            reference.step();
            parallel.step();
#ifdef BULLET282_PARALLEL_ISLANDS
            if (!bt282LastSolveParallel()) {
                std::cerr << "parallel island solver was not activated during warmup\n";
                return false;
            }
#endif
            if (!sameState(parallel, reference)) {
                std::cerr << "solver state diverged during warmup\n";
                return false;
            }
#ifdef BULLET282_REUSE_SOLVERS
            if (i == 0 && coldLanes && bt282LastIslandSolverAlignedAllocations() == 0) {
                std::cerr << "first island solve did not report workspace allocations\n";
                return false;
            }
            if (i == 1 && bt282LastIslandSolverAlignedAllocations() != 0) {
                std::cerr << "solver workspace did not warm after the first step\n";
                return false;
            }
#endif
        }
#ifdef BULLET282_REUSE_SOLVERS
        const auto warmedSolverLanes = bt282IslandSolverLaneCreations();
#endif
#ifdef BULLET282_REUSE_SCRATCH
        const auto warmedScratchGrowths = bt282IslandScratchCapacityGrowths();
#endif
        for (int i = 0; i < steps; ++i) {
            if (i % 13 == 0) {
                const int ball = (i * 37) % kBodies;
                for (Scene *scene: {&reference, &parallel})
                    scene->balls[ball]->applyCentralImpulse(btVector3(0, -0.1f, 0));
            }
            reference.step();
            parallel.step();
            if (bt282LastIslandSolverAlignedAllocations() != 0) {
                std::cerr << "unexpected warm workspace allocation at frame " << i << '\n';
                return false;
            }
#ifdef BULLET282_PARALLEL_ISLANDS
            if (!bt282LastSolveParallel()) {
                std::cerr << "parallel island solver was not active during warm churn\n";
                return false;
            }
#endif
            if (!sameState(parallel, reference)) {
                std::cerr << "solver state diverged during warm churn at frame " << i << '\n';
                return false;
            }
        }
#ifdef BULLET282_REUSE_SOLVERS
        if (bt282IslandSolverLaneCreations() != warmedSolverLanes) {
            std::cerr << "solver lane objects were recreated during warm churn\n";
            return false;
        }
#endif
#ifdef BULLET282_REUSE_SCRATCH
        if (bt282IslandScratchCapacityGrowths() != warmedScratchGrowths) {
            std::cerr << "island scratch capacity grew during warm churn\n";
            return false;
        }
#endif
        return true;
    }

    bool allocatorLifetimeProbe() {
        const int allocBefore = bt282AlignedAllocations();
        const int freeBefore = bt282AlignedFrees();
        std::thread caller([] {
            {
                Scene scene(false);
                scene.step();
                if (!bt282LastSolveParallel()) std::abort();
            }
            // Change the global callbacks after the world is gone. The caller's
            // TLS lane destructor must still free its cached Bullet arrays safely.
            btAlignedAllocSetCustom(&probeAlloc, &probeFree);
        });
        caller.join();
        btAlignedAllocSetCustom(nullptr, nullptr);
        if (bt282AlignedAllocations() - allocBefore != bt282AlignedFrees() - freeBefore) {
            std::cerr << "cached solver aligned allocations were not fully freed at thread exit\n";
            return false;
        }
        if (customAllocCalls.load() != 0 || customFreeCalls.load() != 0) {
            std::cerr << "allocator callback changed while world-owned memory was still live\n";
            return false;
        }
        return true;
    }

    bool runRecreation(int rounds) {
        for (int i = 0; i < rounds; ++i)
            if (!differentialRun(2, true)) {
                std::cerr << "world recreation round " << i << " failed\n";
                return false;
            }
        return true;
    }

    int runBench(int steps) {
        Scene scene(false);
        const auto begin = Clock::now();
        for (int i = 0; i < steps; ++i) scene.step();
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin).count();
        std::cout << "island reuse benchmark: " << steps << " steps, " << elapsed << " ms\n";
        return EXIT_SUCCESS;
    }
}// namespace

int main(int argc, char **argv) {
    bool stress = false;
    bool bench = false;
    int iterations = 100;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--stress") stress = true;
        else if (arg == "--bench")
            bench = true;
        else if (arg == "--iterations" && i + 1 < argc)
            iterations = std::max(1, std::atoi(argv[++i]));
        else {
            std::cerr << "usage: island_reuse_test [--stress] [--bench] [--iterations N]\n";
            return EXIT_FAILURE;
        }
    }
    if (bench) return runBench(stress ? iterations : 200);
    if (!runWarmChurn()) return EXIT_FAILURE;
    if (!runRecreation(stress ? iterations : 8)) return EXIT_FAILURE;
    if (!allocatorLifetimeProbe()) return EXIT_FAILURE;
    if (stress && !runWarmChurn(2048)) return EXIT_FAILURE;
    std::cout << "island reuse activation, differential churn, and recreation passed\n";
    return EXIT_SUCCESS;
}
