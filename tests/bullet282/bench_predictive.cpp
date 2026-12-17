#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <vector>

#include "btBulletDynamicsCommon.h"

extern void bt282EnablePredictiveFilter(bool enabled);

namespace {

    using Clock = std::chrono::steady_clock;
    constexpr int kWarmupCalls = 20;
    constexpr int kCallsPerRound = 100;
    constexpr int kRounds = 5;

    enum class Load { ZeroThresholdSphere,
                      CompoundCapsule,
                      HighThresholdSphere };

    class ExposedWorld : public btDiscreteDynamicsWorld {
    public:
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        using btDiscreteDynamicsWorld::createPredictiveContacts;
    };

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        ExposedWorld world{&dispatcher, &broadphase, &solver, &config};
        btSphereShape sphere{btScalar(0.25)};
        btCapsuleShape capsule{btScalar(0.2), btScalar(0.6)};
        btCompoundShape compound;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;

        Scene(int count, Load load) {
            btTransform child;
            child.setIdentity();
            child.setOrigin(btVector3(0, btScalar(0.3), 0));
            compound.addChildShape(child, &capsule);
            world.getDispatchInfo().m_useContinuous = true;
            motions.reserve(count);
            bodies.reserve(count);

            for (int i = 0; i < count; ++i) {
                btCollisionShape *shape = load == Load::CompoundCapsule
                                                  ? static_cast<btCollisionShape *>(&compound)
                                                  : static_cast<btCollisionShape *>(&sphere);
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(btScalar((i % 64) * 4), btScalar((i / 64) * 4), 0));
                motions.emplace_back(new btDefaultMotionState(transform));

                btVector3 inertia(0, 0, 0);
                shape->calculateLocalInertia(btScalar(1), inertia);
                btRigidBody::btRigidBodyConstructionInfo info(btScalar(1), motions.back().get(), shape,
                                                              inertia);
                std::unique_ptr<btRigidBody> body(new btRigidBody(info));
                const btScalar speed = load == Load::CompoundCapsule ? btScalar(0.2) : btScalar(0.01);
                body->setLinearVelocity(btVector3(speed, -speed * btScalar(2), speed * btScalar(1.5)));
                body->setAngularVelocity(btVector3(btScalar(0.01), btScalar(0.02), btScalar(-0.03)));
                body->setSleepingThresholds(btScalar(0), btScalar(0));
                body->setActivationState(DISABLE_DEACTIVATION);
                if (load == Load::CompoundCapsule) {
                    body->setCcdMotionThreshold(btScalar(0.001));
                    body->setCcdSweptSphereRadius(btScalar(0.1));
                } else if (load == Load::HighThresholdSphere) {
                    body->setCcdMotionThreshold(btScalar(1000000));
                    body->setCcdSweptSphereRadius(btScalar(0.1));
                }
                world.addRigidBody(body.get());
                bodies.emplace_back(std::move(body));
            }
        }

        ~Scene() {
            for (const auto &body: bodies)
                world.removeRigidBody(body.get());
        }

        bool valid() const {
            if (dispatcher.getNumManifolds() != 0) return false;
            for (const auto &body: bodies)
                if (body->getHitFraction() != btScalar(1)) return false;
            return true;
        }

        double measure(bool filter, btScalar dt) {
            bt282EnablePredictiveFilter(filter);
            const auto begin = Clock::now();
            for (int i = 0; i < kCallsPerRound; ++i)
                world.createPredictiveContacts(dt);
            return std::chrono::duration<double, std::micro>(Clock::now() - begin).count() /
                   kCallsPerRound;
        }
    };

    double median(std::vector<double> samples) {
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2];
    }

}// namespace

int main() {
    const int counts[] = {256, 2048, 8192};
    const Load loads[] = {Load::ZeroThresholdSphere, Load::CompoundCapsule, Load::HighThresholdSphere};
    const char *names[] = {"sphere_zero_threshold", "compound_capsule_nonzero_threshold",
                           "sphere_high_threshold"};
    const btScalar dt = btScalar(1.0 / 60.0);
    std::printf("count,shape,original_us_per_call,filtered_us_per_call\n");
    for (Load load: loads) {
        const char *name = names[static_cast<int>(load)];
        for (int count: counts) {
            Scene scene(count, load);
            for (int i = 0; i < kWarmupCalls; ++i) {
                scene.measure(false, dt);
                scene.measure(true, dt);
                if (!scene.valid()) {
                    std::fprintf(stderr, "warmup validation failed at %d bodies\n", count);
                    return 1;
                }
            }

            std::vector<double> original, filtered;
            for (int round = 0; round < kRounds; ++round) {
                if ((round & 1) == 0) {
                    original.push_back(scene.measure(false, dt));
                    filtered.push_back(scene.measure(true, dt));
                } else {
                    filtered.push_back(scene.measure(true, dt));
                    original.push_back(scene.measure(false, dt));
                }
                if (!scene.valid()) {
                    std::fprintf(stderr, "validation failed at %d bodies, round %d\n", count, round + 1);
                    return 1;
                }
            }
            std::printf("%d,%s,%.2f,%.2f\n", count, name, median(original), median(filtered));
        }
    }
}
