#include "btBulletDynamicsCommon.h"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

    class TestWorld : public btDiscreteDynamicsWorld {
    public:
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        void predict(btScalar step) { predictUnconstraintMotion(step); }
    };

    struct PhysicsContext {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        TestWorld world{&dispatcher, &broadphase, &solver, &configuration};
    };

    struct BodyState {
        btTransform world;
        btTransform interpolation;
        btVector3 linear;
        btVector3 angular;
        int activationState;
    };

    class Scenario {
    public:
        explicit Scenario(btCollisionShape &shape) : shape_(shape) {}
        Scenario(const Scenario &) = delete;
        Scenario &operator=(const Scenario &) = delete;

        ~Scenario() {
            for (const auto &body: bodies_) context_.world.removeRigidBody(body.get());
            bodies_.clear();
            motions_.clear();
        }

        PhysicsContext &context() { return context_; }

        void add(btScalar mass, bool kinematic, bool sleeping, int index) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(btScalar(index % 17), btScalar(index % 11),
                                          btScalar(index % 7)));
            btVector3 inertia(0, 0, 0);
            if (mass != btScalar(0)) shape_.calculateLocalInertia(mass, inertia);
            auto motion = std::make_unique<btDefaultMotionState>(transform);
            btRigidBody::btRigidBodyConstructionInfo info(mass, motion.get(), &shape_,
                                                          inertia);
            auto body = std::make_unique<btRigidBody>(info);
            if (mass != btScalar(0)) {
                body->setLinearVelocity(btVector3(btScalar(0.25 + index % 3),
                                                  btScalar(-0.5 - index % 5), btScalar(0.75)));
                body->setAngularVelocity(btVector3(btScalar(0.01 * (index % 5 + 1)),
                                                   btScalar(-0.02), btScalar(0.03)));
                body->setDamping(btScalar(0.13), btScalar(0.21));
            }
            if (kinematic) {
                body->setCollisionFlags(body->getCollisionFlags() |
                                        btCollisionObject::CF_KINEMATIC_OBJECT);
                body->setActivationState(DISABLE_DEACTIVATION);
            }
            context_.world.addRigidBody(body.get());
            if (sleeping) body->forceActivationState(ISLAND_SLEEPING);
            motions_.push_back(std::move(motion));
            bodies_.push_back(std::move(body));
        }

    private:
        PhysicsContext context_;
        btCollisionShape &shape_;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions_;
        std::vector<std::unique_ptr<btRigidBody>> bodies_;
    };

    std::vector<BodyState> capture(const PhysicsContext &context) {
        std::vector<BodyState> result;
        const btCollisionObjectArray &objects = context.world.getCollisionObjectArray();
        result.reserve(static_cast<std::size_t>(objects.size()));
        for (int i = 0; i < objects.size(); ++i) {
            const auto *body = btRigidBody::upcast(objects[i]);
            if (!body) continue;
            result.push_back({body->getWorldTransform(),
                              body->getInterpolationWorldTransform(), body->getLinearVelocity(),
                              body->getAngularVelocity(), body->getActivationState()});
        }
        return result;
    }

    void serialReference(PhysicsContext &context, btScalar step) {
        const btCollisionObjectArray &objects = context.world.getCollisionObjectArray();
        for (int i = 0; i < objects.size(); ++i) {
            auto *body = btRigidBody::upcast(objects[i]);
            if (!body || body->isStaticOrKinematicObject()) continue;
            body->applyDamping(step);
            body->predictIntegratedTransform(step,
                                             body->getInterpolationWorldTransform());
        }
    }

    bool equal(btScalar a, btScalar b) { return a == b; }

    bool equal(const btVector3 &a, const btVector3 &b) {
        return equal(a.x(), b.x()) && equal(a.y(), b.y()) && equal(a.z(), b.z());
    }

    bool equal(const btQuaternion &a, const btQuaternion &b) {
        return equal(a.x(), b.x()) && equal(a.y(), b.y()) && equal(a.z(), b.z()) &&
               equal(a.w(), b.w());
    }

    bool equal(const btTransform &a, const btTransform &b) {
        return equal(a.getOrigin(), b.getOrigin()) &&
               equal(a.getRotation(), b.getRotation());
    }

    bool equal(const BodyState &a, const BodyState &b) {
        return equal(a.world, b.world) && equal(a.interpolation, b.interpolation) &&
               equal(a.linear, b.linear) && equal(a.angular, b.angular) &&
               a.activationState == b.activationState;
    }

    bool runCase(int count, int steps, bool mixed, const std::string &label) {
        btSphereShape testedShape(btScalar(0.5));
        btSphereShape referenceShape(btScalar(0.5));
        Scenario tested(testedShape);
        Scenario reference(referenceShape);
        for (int i = 0; i < count; ++i) {
            const int kind = mixed ? i % 20 : 0;
            const bool isStatic = mixed && kind >= 15 && kind < 17;
            const bool isKinematic = mixed && kind >= 17 && kind < 19;
            const bool isSleeping = mixed && kind == 19;
            const btScalar mass = isStatic ? btScalar(0) : btScalar(1);
            tested.add(mass, isKinematic, isSleeping, i);
            reference.add(mass, isKinematic, isSleeping, i);
        }
        for (int step = 0; step < steps; ++step) {
            const btScalar dt = btScalar(1.0 / 60.0 + (step % 3) * 0.0001);
            tested.context().world.predict(dt);
            serialReference(reference.context(), dt);
            const auto actual = capture(tested.context());
            const auto expected = capture(reference.context());
            if (actual.size() != expected.size()) return false;
            for (std::size_t i = 0; i < actual.size(); ++i) {
                if (!equal(actual[i], expected[i])) {
                    std::cerr << label << ": state mismatch at step " << step
                              << ", body " << i << '\n';
                    return false;
                }
            }
        }
        return true;
    }

}// namespace

int main() {
    const int counts[] = {0, 50, 51, 511, 512, 513, 2048, 4097};
    for (int count: counts) {
        if (!runCase(count, 1, false, "dynamic")) return EXIT_FAILURE;
    }
    if (!runCase(800, 8, true, "mixed repeated steps")) return EXIT_FAILURE;
    std::cout << "predictUnconstraintMotion matches the serial reference\n";
    return EXIT_SUCCESS;
}
