#include "btBulletDynamicsCommon.h"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

#if defined(BULLET282_PARALLEL_INTEGRATION) && BULLET282_PARALLEL_INTEGRATION
extern int bt282LastIntegratedBodies();
#endif

namespace {

    constexpr int kParallelThreshold = 2048;

    class TestWorld : public btDiscreteDynamicsWorld {
    public:
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        void integrate(btScalar step) { integrateTransforms(step); }
    };

    struct Context {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        TestWorld world{&dispatcher, &broadphase, &solver, &configuration};
    };

    struct Scene {
        Context context;
        btSphereShape shape{btScalar(0.4)};
        btCompoundShape compoundShape;
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;

        Scene() { compoundShape.addChildShape(btTransform::getIdentity(), &shape); }

        ~Scene() {
            for (const auto &body: bodies) context.world.removeRigidBody(body.get());
        }

        btRigidBody *add(int index, int kind, bool threshold, bool compound = false) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(btScalar(index % 31), btScalar(index % 13),
                                          btScalar(index % 7)));
            btVector3 inertia(0, 0, 0);
            const btScalar mass = kind == 0 ? btScalar(0) : btScalar(1);
            btCollisionShape *geometry = &shape;
            if (compound) geometry = &compoundShape;
            if (mass) geometry->calculateLocalInertia(mass, inertia);
            auto motion = std::make_unique<btDefaultMotionState>(transform);
            btRigidBody::btRigidBodyConstructionInfo info(mass, motion.get(), geometry,
                                                          inertia);
            auto body = std::make_unique<btRigidBody>(info);
            if (kind == 1 || kind == 3) {
                body->setLinearVelocity(btVector3(btScalar(1 + index % 3),
                                                  btScalar(-2 - index % 5), btScalar(0.75)));
                body->setAngularVelocity(btVector3(btScalar(0.1 + index % 5),
                                                   btScalar(-0.2), btScalar(0.3)));
                body->setDamping(btScalar(0.13), btScalar(0.21));
            }
            if (kind == 2) {
                body->setCollisionFlags(body->getCollisionFlags() |
                                        btCollisionObject::CF_KINEMATIC_OBJECT);
                body->setActivationState(DISABLE_DEACTIVATION);
            }
            if (threshold) {
                body->setCcdMotionThreshold(btScalar(1000000));
                body->setCcdSweptSphereRadius(btScalar(0.2));
            }
            body->setHitFraction(btScalar(0.25));
            context.world.addRigidBody(body.get());
            if (kind == 3) body->forceActivationState(ISLAND_SLEEPING);
            btRigidBody *result = body.get();
            motions.push_back(std::move(motion));
            bodies.push_back(std::move(body));
            return result;
        }
    };

    bool equal(btScalar a, btScalar b) { return a == b; }
    bool equal(const btVector3 &a, const btVector3 &b) {
        return equal(a.x(), b.x()) && equal(a.y(), b.y()) && equal(a.z(), b.z());
    }
    bool equal(const btQuaternion &a, const btQuaternion &b) {
        return equal(a.x(), b.x()) && equal(a.y(), b.y()) && equal(a.z(), b.z()) &&
               equal(a.w(), b.w());
    }
    bool equal(const btTransform &a, const btTransform &b) {
        return equal(a.getOrigin(), b.getOrigin()) && equal(a.getRotation(), b.getRotation());
    }

    void serialReference(Scene &scene, btScalar step) {
        const btCollisionObjectArray &objects = scene.context.world.getCollisionObjectArray();
        for (int i = 0; i < objects.size(); ++i) {
            btRigidBody *body = btRigidBody::upcast(objects[i]);
            if (!body || body->isStaticObject()) continue;
            body->setHitFraction(1.f);
            if (body->isActive() && !body->isStaticOrKinematicObject()) {
                btTransform predicted;
                body->predictIntegratedTransform(step, predicted);
                body->proceedToTransform(predicted);
            }
        }
    }

    bool compare(const Scene &actual, const Scene &expected, const char *label) {
        if (actual.bodies.size() != expected.bodies.size()) return false;
        for (std::size_t i = 0; i < actual.bodies.size(); ++i) {
            const btRigidBody &a = *actual.bodies[i];
            const btRigidBody &e = *expected.bodies[i];
            if (!equal(a.getWorldTransform(), e.getWorldTransform()) ||
                !equal(a.getInterpolationWorldTransform(), e.getInterpolationWorldTransform()) ||
                !equal(a.getLinearVelocity(), e.getLinearVelocity()) ||
                !equal(a.getAngularVelocity(), e.getAngularVelocity()) ||
                !equal(a.getInterpolationLinearVelocity(), e.getInterpolationLinearVelocity()) ||
                !equal(a.getInterpolationAngularVelocity(), e.getInterpolationAngularVelocity()) ||
                !equal(a.getInvInertiaTensorWorld().getRow(0), e.getInvInertiaTensorWorld().getRow(0)) ||
                !equal(a.getInvInertiaTensorWorld().getRow(1), e.getInvInertiaTensorWorld().getRow(1)) ||
                !equal(a.getInvInertiaTensorWorld().getRow(2), e.getInvInertiaTensorWorld().getRow(2)) ||
                a.getActivationState() != e.getActivationState() ||
                a.getHitFraction() != e.getHitFraction()) {
                std::cerr << label << ": mismatch at body " << i << '\n';
                return false;
            }
        }
        return true;
    }

    enum class Ccd { None,
                     Disabled,
                     InactiveOnly,
                     LastDynamic };

    bool runBatch(Ccd ccd, bool speculativeRestitution = false, int count = 2303) {
        Scene tested, expected;
        tested.context.world.getDispatchInfo().m_useContinuous = ccd != Ccd::Disabled;
        tested.context.world.setApplySpeculativeContactRestitution(speculativeRestitution);
        expected.context.world.setApplySpeculativeContactRestitution(speculativeRestitution);
        int nonStaticEntries = 0;
        for (int i = 0; i < count; ++i) {
            const int kind = count <= kParallelThreshold ? 1
                             : (i % 19 == 17)            ? 0
                             : (i % 19 == 18)            ? 2
                             : (i % 19 == 16)            ? 3
                                                         : 1;
            if (kind != 0) ++nonStaticEntries;
            const bool hasThreshold = ccd == Ccd::Disabled || (ccd == Ccd::InactiveOnly && kind != 1) ||
                                      (ccd == Ccd::LastDynamic && i == count - 1);
            tested.add(i, kind, hasThreshold);
            expected.add(i, kind, hasThreshold);
        }
        for (int step = 0; step < 4; ++step) {
            tested.context.world.integrate(btScalar(1.0 / 60.0));
            serialReference(expected, btScalar(1.0 / 60.0));
            if (!compare(tested, expected, "integration")) return false;
#if defined(BULLET282_PARALLEL_INTEGRATION) && BULLET282_PARALLEL_INTEGRATION
            const int reported = bt282LastIntegratedBodies();
            const bool parallel = nonStaticEntries >= kParallelThreshold && !speculativeRestitution &&
                                  ccd != Ccd::LastDynamic;
            if (reported != (parallel ? nonStaticEntries : 0)) {
                std::cerr << "unexpected integration coverage: " << reported << '\n';
                return false;
            }
#endif
        }
        return true;
    }

    bool runCcdWall() {
        Scene scene;
        btStaticPlaneShape wallShape(btVector3(-1, 0, 0), btScalar(-2));
        btCollisionObject wall;
        wall.setCollisionShape(&wallShape);
        scene.context.world.addCollisionObject(&wall);
        scene.context.world.getDispatchInfo().m_useContinuous = true;
        btRigidBody *ball = scene.add(0, 1, true);
        for (int i = 1; i < kParallelThreshold; ++i) {
            btRigidBody *filler = scene.add(i, 1, false);
            btTransform transform = filler->getWorldTransform();
            transform.setOrigin(btVector3(btScalar(100 + i * 3), btScalar(50), btScalar(50)));
            filler->setWorldTransform(transform);
            scene.context.world.updateSingleAabb(filler);
        }
        btTransform start = ball->getWorldTransform();
        start.setOrigin(btVector3(0, 0, 0));
        ball->setWorldTransform(start);
        scene.context.world.updateSingleAabb(ball);
        ball->setLinearVelocity(btVector3(100, 0, 0));
        ball->setCcdMotionThreshold(btScalar(0.1));
        ball->setCcdSweptSphereRadius(btScalar(0.2));
        scene.context.world.integrate(btScalar(0.1));
        const auto x = ball->getWorldTransform().getOrigin().x();
        const bool clamped = ball->getHitFraction() == btScalar(0) && x > btScalar(1.7) && x < btScalar(2);
        scene.context.world.removeCollisionObject(&wall);
#if defined(BULLET282_PARALLEL_INTEGRATION) && BULLET282_PARALLEL_INTEGRATION
        if (bt282LastIntegratedBodies() != 0) return false;
#endif
        if (!clamped) std::cerr << "CCD sphere did not clamp against wall\n";
        return clamped;
    }

    bool runCompoundCcd(bool convexTail) {
        Scene tested, expected;
        for (Scene *scene: {&tested, &expected}) {
            scene->context.world.getDispatchInfo().m_useContinuous = true;
            for (int i = 0; i < kParallelThreshold; ++i) {
                auto *body = scene->add(i, 1, true, true);
                body->setLinearVelocity(btVector3(10, 0, 0));
                body->setCcdMotionThreshold(btScalar(0.1));
            }
            // This convex body's high threshold blocks parallelism without a real sweep.
            if (convexTail) scene->add(kParallelThreshold, 1, true);
        }

        const btScalar step = btScalar(0.1);
        tested.context.world.integrate(step);
        serialReference(expected, step);
        if (!compare(tested, expected, "compound CCD integration")) return false;
#if defined(BULLET282_PARALLEL_INTEGRATION) && BULLET282_PARALLEL_INTEGRATION
        const int expectedIntegrated = convexTail ? 0 : kParallelThreshold;
        if (bt282LastIntegratedBodies() != expectedIntegrated) {
            std::cerr << "unexpected compound CCD integration coverage: "
                      << bt282LastIntegratedBodies() << '\n';
            return false;
        }
#endif
        if (tested.bodies.front()->getWorldTransform().getOrigin().x() <= btScalar(0.1)) {
            std::cerr << "compound CCD displacement did not exceed its threshold\n";
            return false;
        }
        return true;
    }

}// namespace

int main() {
    if (!runBatch(Ccd::Disabled) || !runBatch(Ccd::None) || !runBatch(Ccd::InactiveOnly) ||
        !runBatch(Ccd::LastDynamic) || !runBatch(Ccd::None, true) ||
        !runBatch(Ccd::None, false, kParallelThreshold - 1) ||
        !runBatch(Ccd::None, false, kParallelThreshold) ||
        !runCompoundCcd(false) || !runCompoundCcd(true) ||
        !runCcdWall())
        return EXIT_FAILURE;
    std::cout << "integrateTransforms matches serial semantics\n";
    return EXIT_SUCCESS;
}
