#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <vector>

#include "btBulletDynamicsCommon.h"

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int kWarmupCalls = 20;
    constexpr int kCallsPerRound = 100;
    constexpr int kRounds = 5;

    class ExposedWorld : public btDiscreteDynamicsWorld {
    public:
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        using btDiscreteDynamicsWorld::integrateTransforms;
    };

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        ExposedWorld world{&dispatcher, &broadphase, &solver, &config};
        btSphereShape shape{btScalar(0.5)};
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;

        Scene(int count, bool fallback) {
            world.getDispatchInfo().m_useContinuous = true;
            motions.reserve(count);
            bodies.reserve(count);
            for (int i = 0; i < count; ++i) {
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar((i % 64) * 4), btScalar((i / 64) * 4), 0));
                motions.emplace_back(new btDefaultMotionState(transform));

                btVector3 inertia(0, 0, 0);
                shape.calculateLocalInertia(btScalar(1), inertia);
                btRigidBody::btRigidBodyConstructionInfo info(btScalar(1), motions.back().get(),
                                                              &shape, inertia);
                std::unique_ptr<btRigidBody> body(new btRigidBody(info));
                body->setLinearVelocity(btVector3(btScalar(0.25), btScalar(-0.125), btScalar(0.0625)));
                body->setAngularVelocity(btVector3(btScalar(0.01), btScalar(0.02), btScalar(-0.03)));
                body->setSleepingThresholds(btScalar(0), btScalar(0));
                body->setActivationState(DISABLE_DEACTIVATION);
                if (fallback && i == 0) {
                    body->setCcdMotionThreshold(btScalar(1000000));
                    body->setCcdSweptSphereRadius(btScalar(0.25));
                }
                world.addRigidBody(body.get());
                bodies.emplace_back(std::move(body));
            }
        }

        ~Scene() {
            for (const auto &body: bodies)
                world.removeRigidBody(body.get());
        }

        void integrate(int calls, btScalar dt) {
            for (int i = 0; i < calls; ++i)
                world.integrateTransforms(dt);
        }
    };

    bool sameResults(const Scene &a, const Scene &b) {
        if (a.bodies.size() != b.bodies.size()) return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            const btRigidBody &left = *a.bodies[i];
            const btRigidBody &right = *b.bodies[i];
            const btTransform &leftTransform = left.getWorldTransform();
            const btTransform &rightTransform = right.getWorldTransform();
            for (int axis = 0; axis < 3; ++axis) {
                if (leftTransform.getOrigin()[axis] != rightTransform.getOrigin()[axis]) return false;
                if (leftTransform.getBasis()[axis] != rightTransform.getBasis()[axis]) return false;
            }
            if (left.getHitFraction() != right.getHitFraction()) return false;
        }
        return true;
    }

    double measure(Scene &scene, btScalar dt) {
        const auto begin = Clock::now();
        scene.integrate(kCallsPerRound, dt);
        return static_cast<double>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count()) /
               kCallsPerRound;
    }

    double median(std::vector<double> samples) {
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2];
    }

}// namespace

int main() {
    const int counts[] = {512, 1024, 2048, 4096};
    const btScalar dt = btScalar(1.0 / 60.0);
    std::printf("Bullet version=%d scalar_bytes=%zu warmup_calls=%d calls_per_round=%d rounds=%d\n",
                btGetVersion(), sizeof(btScalar), kWarmupCalls, kCallsPerRound, kRounds);
    std::printf("bodies,serial_fallback_median_ns,zero_threshold_median_ns\n");

    for (int count: counts) {
        Scene serial(count, true);
        Scene parallel(count, false);
        serial.integrate(kWarmupCalls, dt);
        parallel.integrate(kWarmupCalls, dt);
        if (!sameResults(serial, parallel)) {
            std::fprintf(stderr, "warmup result mismatch at %d bodies\n", count);
            return 1;
        }

        std::vector<double> serialSamples;
        std::vector<double> parallelSamples;
        for (int round = 0; round < kRounds; ++round) {
            if ((round & 1) == 0) {
                serialSamples.push_back(measure(serial, dt));
                parallelSamples.push_back(measure(parallel, dt));
            } else {
                parallelSamples.push_back(measure(parallel, dt));
                serialSamples.push_back(measure(serial, dt));
            }
            if (!sameResults(serial, parallel)) {
                std::fprintf(stderr, "result mismatch at %d bodies, round %d\n", count, round + 1);
                return 1;
            }
        }

        std::printf("%d,%.1f,%.1f\n", count, median(serialSamples), median(parallelSamples));
    }
}
