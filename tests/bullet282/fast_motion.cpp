#include "btBulletDynamicsCommon.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

extern void bt282EnableFastMotion(bool);
extern int bt282FastInertia();
extern int bt282FastIntegration();
extern int bt282FastActivation();

namespace {

    using Clock = std::chrono::steady_clock;

    struct TestWorld : btDiscreteDynamicsWorld {
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        using btDiscreteDynamicsWorld::integrateTransforms;
        using btDiscreteDynamicsWorld::updateActivationState;
    };

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        TestWorld world{&dispatcher, &broadphase, &solver, &configuration};
        btSphereShape sphere{btScalar(0.5)};
        btStaticPlaneShape wallShape{btVector3(-1, 0, 0), btScalar(-2)};
        btCollisionObject wall;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;

        Scene(bool ccd) {
            world.getDispatchInfo().m_useContinuous = ccd;
            if (ccd) {
                wall.setCollisionShape(&wallShape);
                world.addCollisionObject(&wall);
            }
        }

        ~Scene() {
            for (const auto &body: bodies) world.removeRigidBody(body.get());
            if (wall.getBroadphaseHandle()) world.removeCollisionObject(&wall);
        }

        btRigidBody &add(const btTransform &transform, const btVector3 &linear,
                         const btVector3 &angular, int activation, bool ccd) {
            btVector3 inertia(0, 0, 0);
            sphere.calculateLocalInertia(btScalar(1), inertia);
            motions.emplace_back(new btDefaultMotionState(transform));
            btRigidBody::btRigidBodyConstructionInfo info(btScalar(1), motions.back().get(),
                                                          &sphere, inertia);
            bodies.emplace_back(new btRigidBody(info));
            btRigidBody &body = *bodies.back();
            body.setLinearVelocity(linear);
            body.setAngularVelocity(angular);
            body.setSleepingThresholds(btScalar(0.01), btScalar(0.01));
            body.setDamping(btScalar(0.03), btScalar(0.02));
            if (ccd) {
                body.setCcdMotionThreshold(btScalar(0.1));
                body.setCcdSweptSphereRadius(btScalar(0.2));
            }
            world.addRigidBody(&body);
            if (activation != ACTIVE_TAG) body.forceActivationState(activation);
            return body;
        }
    };

    bool sameScalar(btScalar a, btScalar b) {
        return std::memcmp(&a, &b, sizeof(a)) == 0;
    }

    bool sameVector(const btVector3 &a, const btVector3 &b) {
        for (int i = 0; i != 3; ++i)
            if (!sameScalar(a[i], b[i])) return false;
        return true;
    }

    bool sameTransform(const btTransform &a, const btTransform &b) {
        if (!sameVector(a.getOrigin(), b.getOrigin())) return false;
        for (int row = 0; row != 3; ++row)
            if (!sameVector(a.getBasis().getRow(row), b.getBasis().getRow(row))) return false;
        return true;
    }

    bool sameBody(const btRigidBody &a, const btRigidBody &b) {
        if (!sameTransform(a.getWorldTransform(), b.getWorldTransform()) ||
            !sameTransform(a.getInterpolationWorldTransform(), b.getInterpolationWorldTransform()) ||
            !sameVector(a.getLinearVelocity(), b.getLinearVelocity()) ||
            !sameVector(a.getAngularVelocity(), b.getAngularVelocity()) ||
            !sameVector(a.getInterpolationLinearVelocity(), b.getInterpolationLinearVelocity()) ||
            !sameVector(a.getInterpolationAngularVelocity(), b.getInterpolationAngularVelocity()) ||
            a.getActivationState() != b.getActivationState() ||
            !sameScalar(a.getDeactivationTime(), b.getDeactivationTime()) ||
            !sameScalar(a.getHitFraction(), b.getHitFraction())) return false;
        const btMatrix3x3 &ia = a.getInvInertiaTensorWorld();
        const btMatrix3x3 &ib = b.getInvInertiaTensorWorld();
        for (int row = 0; row != 3; ++row)
            for (int col = 0; col != 3; ++col)
                if (!sameScalar(ia[row][col], ib[row][col])) return false;
        return true;
    }

    struct Counts {
        int inertia = 0;
        int integration = 0;
        int activation = 0;
        void add() {
            inertia += bt282FastInertia();
            integration += bt282FastIntegration();
            activation += bt282FastActivation();
        }
    };

    bool compare(const Scene &a, const Scene &b, const char *label, int step) {
        if (a.bodies.size() != b.bodies.size()) return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            if (!sameBody(*a.bodies[i], *b.bodies[i])) {
                std::fprintf(stderr, "%s: mismatch at step %d body %zu\n", label, step, i);
                return false;
            }
        }
        return true;
    }

    void seedScenes(Scene &reference, Scene &optimized, int count, unsigned seed,
                    bool stress, bool includeCcd) {
        std::mt19937 rng(seed);
        std::uniform_real_distribution<float> angle(-3.0f, 3.0f);
        std::uniform_real_distribution<float> velocity(-8.0f, 8.0f);
        const btScalar plusZero = btScalar(0.0);
        const btScalar minusZero = std::copysign(btScalar(0.0), btScalar(-1.0));
        for (int i = 0; i < count; ++i) {
            btTransform t;
            t.setIdentity();
            btVector3 angular(plusZero, plusZero, plusZero);
            btVector3 linear(btScalar(velocity(rng)), btScalar(velocity(rng)), btScalar(velocity(rng)));
            int activation = ACTIVE_TAG;
            bool ccd = false;

            // Keep the common path eligible: identity basis, +0 angular velocity, no CCD.
            if (i % 32 == 1) {
                angular = btVector3(minusZero, plusZero, minusZero);
            } else if (i % 32 == 2) {
                t.setRotation(btQuaternion(btVector3(btScalar(0.3), btScalar(0.7), btScalar(-0.2)).normalized(),
                                           btScalar(angle(rng))));
                angular = btVector3(btScalar(velocity(rng) * 0.03f),
                                    btScalar(velocity(rng) * 0.03f),
                                    btScalar(velocity(rng) * 0.03f));
            } else if (i % 32 == 3) {
                activation = DISABLE_DEACTIVATION;
            } else if (i % 32 == 4) {
                activation = ISLAND_SLEEPING;
            } else if (stress && i % 32 == 5) {
                activation = WANTS_DEACTIVATION;
            }
            if (includeCcd && i == count - 1) {
                ccd = true;
                t.setOrigin(btVector3(0, 0, 0));
                linear = btVector3(100, 0, 0);
            } else {
                t.setOrigin(btVector3(btScalar(-((i % 40) * 3 + 20)),
                                      btScalar((i / 40) * 3), btScalar(0)));
            }
            if (stress && !ccd && i % 7 == 0) activation = ISLAND_SLEEPING;
            reference.add(t, linear, angular, activation, ccd);
            optimized.add(t, linear, angular, activation, ccd);
        }
    }

    bool checkDiscreteKernels() {
        Scene stock(false), fast(false);
        seedScenes(stock, fast, 2048, 282, false, false);
        for (int step = 0; step < 16; ++step) {
            for (Scene *scene: {&stock, &fast}) {
                bt282EnableFastMotion(scene == &fast);
                scene->bodies[0]->setInvInertiaDiagLocal(btVector3(0, 1.25, 2.75));
                scene->world.integrateTransforms(btScalar(1.0 / 60.0));
                scene->world.updateActivationState(btScalar(1.0 / 60.0));
                const int expected = scene == &fast;
                if (bt282FastIntegration() != expected || bt282FastInertia() != expected ||
                    bt282FastActivation() != expected) return false;
            }
            if (!compare(stock, fast, "discrete", step)) return false;
        }
        auto &body = *fast.bodies[0];
        for (btScalar bad: {btScalar(-0.0), btScalar(-1), std::numeric_limits<btScalar>::infinity()}) {
            bt282EnableFastMotion(true);
            body.setInvInertiaDiagLocal(btVector3(bad, 2, 3));
            body.updateInertiaTensor();
            if (bt282FastInertia()) return false;
        }
        return true;
    }

    std::pair<double, double> runTrial(const char *label, int count, int steps, unsigned seed,
                                       bool stress, bool includeCcd, bool alternateOrder,
                                       Counts &hits, bool report) {
        Scene reference(includeCcd);
        Scene optimized(includeCcd);
        seedScenes(reference, optimized, count, seed, stress, includeCcd);
        double referenceNs = 0.0, optimizedNs = 0.0;
        for (int step = 0; step < steps; ++step) {
            if (stress && step % 3 == 0) {
                for (std::size_t i = 0; i < reference.bodies.size(); i += 7)
                    reference.bodies[i]->activate(true);
                for (std::size_t i = 0; i < optimized.bodies.size(); i += 7)
                    optimized.bodies[i]->activate(true);
            }
            const auto advance = [&](Scene &scene, bool fast, double &elapsed) {
                bt282EnableFastMotion(fast);// Resets counters for this mode/frame.
                const auto begin = Clock::now();
                scene.world.stepSimulation(btScalar(1.0 / 60.0), 0);
                elapsed += std::chrono::duration<double, std::nano>(Clock::now() - begin).count();
                if (fast) hits.add();
            };
            if (alternateOrder) {
                advance(optimized, true, optimizedNs);
                advance(reference, false, referenceNs);
            } else {
                advance(reference, false, referenceNs);
                advance(optimized, true, optimizedNs);
            }
            if (!compare(optimized, reference, label, step)) {
                bt282EnableFastMotion(false);
                return {-1.0, -1.0};
            }
        }
        if (report) {
            std::printf("%s: matched %d bodies x %d frames\n", label, count, steps);
        }
        bt282EnableFastMotion(false);
        return {referenceNs, optimizedNs};
    }

    double median(std::vector<double> values) {
        std::sort(values.begin(), values.end());
        return values[values.size() / 2];
    }

}// namespace

int main(int argc, char **argv) {
    bool stress = false, bench = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--stress") stress = true;
        else if (arg == "--bench")
            bench = true;
        else {
            std::fprintf(stderr, "usage: %s [--stress|--bench]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }

    const int count = stress ? 4096 : (bench ? 2048 : 128);
    if (!checkDiscreteKernels()) {
        std::fprintf(stderr, "discrete kernel differential or branch check failed\n");
        return EXIT_FAILURE;
    }
    const int steps = stress ? 180 : (bench ? 300 : 24);
    Counts hits;
    if (bench) {
        std::vector<double> referenceSamples, optimizedSamples;
        for (int trial = 0; trial < 7; ++trial) {
            const auto sample = runTrial("bench", count, steps, 0x28211u, false,
                                         true, trial % 2 != 0, hits, trial == 0);
            if (sample.first < 0 || sample.second < 0) return EXIT_FAILURE;
            referenceSamples.push_back(sample.first);
            optimizedSamples.push_back(sample.second);
        }
        const double referenceNs = median(referenceSamples);
        const double optimizedNs = median(optimizedSamples);
        std::printf("bench median: reference %.0f ns (%.2f ns/frame), optimized %.0f ns "
                    "(%.2f ns/frame), speedup %.3fx\n",
                    referenceNs, referenceNs / steps, optimizedNs, optimizedNs / steps,
                    referenceNs / optimizedNs);
    } else {
        const auto result = runTrial(stress ? "stress" : "default", count, steps,
                                     0x28211u, stress, true, false, hits, true);
        if (result.first < 0 || result.second < 0) return EXIT_FAILURE;
    }

    bt282EnableFastMotion(false);
    if (hits.inertia <= 0 || hits.integration <= 0 || hits.activation <= 0) {
        std::fprintf(stderr, "fast path coverage missing: inertia=%d integration=%d activation=%d\n",
                     hits.inertia, hits.integration, hits.activation);
        return EXIT_FAILURE;
    }
    std::printf("fast path hits: inertia=%d integration=%d activation=%d\n",
                hits.inertia, hits.integration, hits.activation);
    return EXIT_SUCCESS;
}
