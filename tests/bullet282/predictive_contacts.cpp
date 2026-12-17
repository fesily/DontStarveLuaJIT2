#include "btBulletDynamicsCommon.h"

#include <cstdlib>
#include <iostream>

#ifdef BULLET282_TEST_PREDICTIVE_FILTER
extern void bt282EnablePredictiveFilter(bool enabled);
#endif

namespace {
    struct World : btDiscreteDynamicsWorld {
        using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
        using btDiscreteDynamicsWorld::createPredictiveContacts;
    };

    struct Dispatcher : btCollisionDispatcher {
        using btCollisionDispatcher::btCollisionDispatcher;
        btRigidBody *next = nullptr;

        btPersistentManifold *getNewManifold(const btCollisionObject *a, const btCollisionObject *b) override {
            // A synchronous callback can change eligibility later in the same loop.
            if (next) {
                next->setCcdMotionThreshold(btScalar(0.1));
                next = nullptr;
            }
            return btCollisionDispatcher::getNewManifold(a, b);
        }
    };

    bool run() {
        btDefaultCollisionConfiguration config;
        Dispatcher dispatcher(&config);
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        World world(&dispatcher, &broadphase, &solver, &config);
        btStaticPlaneShape plane(btVector3(-1, 0, 0), -2);
        btCollisionObject wall;
        wall.setCollisionShape(&plane);
        world.addCollisionObject(&wall);

        btSphereShape sphere(btScalar(0.4));
        btCompoundShape compound;
        compound.addChildShape(btTransform::getIdentity(), &sphere);
        btRigidBody first(1, nullptr, &sphere), next(1, nullptr, &sphere), wrapped(1, nullptr, &compound);
        btRigidBody asleep(1, nullptr, &sphere), kinematic(0, nullptr, &sphere), zero(1, nullptr, &sphere);
        kinematic.setCollisionFlags(btCollisionObject::CF_KINEMATIC_OBJECT);
        btRigidBody *bodies[] = {&first, &next, &wrapped, &asleep, &kinematic, &zero};
        int index = 0;
        for (auto *body: bodies) {
            btTransform start = btTransform::getIdentity();
            start.setOrigin(btVector3(0, 0, 4 * index++));
            body->setWorldTransform(start);
            body->setLinearVelocity(btVector3(100, 0, 0));
            body->setCcdSweptSphereRadius(btScalar(0.2));
            body->setCcdMotionThreshold(btScalar(0.1));
            body->setHitFraction(btScalar(0.25));
            world.addRigidBody(body);
        }
        asleep.forceActivationState(ISLAND_SLEEPING);
        zero.setCcdMotionThreshold(0);
        next.setCcdMotionThreshold(0);
        dispatcher.next = &next;
        world.getDispatchInfo().m_useContinuous = true;
        world.createPredictiveContacts(btScalar(0.1));

        bool ok = !dispatcher.next && dispatcher.getNumManifolds() == 2;
        for (int i = 0; ok && i < 2; ++i) {
            auto *m = dispatcher.getManifoldByIndexInternal(i);
            ok = m->getBody0() == bodies[i] && m->getBody1() == &wall && m->getNumContacts() == 1;
            if (ok) {
                const auto &point = m->getContactPoint(0);
                ok = point.getDistance() > btScalar(1.7) && point.getDistance() < 2 &&
                     point.m_normalWorldOnB.x() < btScalar(-0.99);
            }
        }
        for (auto *body: bodies) {
            ok = ok && body->getHitFraction() == 1 && body->getWorldTransform().getOrigin().x() == 0;
            body->setHitFraction(btScalar(0.5));
        }

        // Turning CCD off must still release the previous contacts and reset all entries.
        world.getDispatchInfo().m_useContinuous = false;
        world.createPredictiveContacts(btScalar(0.1));
        ok = ok && dispatcher.getNumManifolds() == 0;
        for (auto *body: bodies) {
            ok = ok && body->getHitFraction() == 1;
            world.removeRigidBody(body);
        }
        world.removeCollisionObject(&wall);
        return ok;
    }
}// namespace

int main() {
#ifdef BULLET282_TEST_PREDICTIVE_FILTER
    bt282EnablePredictiveFilter(false);
    if (!run()) {
        std::cerr << "original predictive contact sequence failed\n";
        return EXIT_FAILURE;
    }
    bt282EnablePredictiveFilter(true);
#endif
    if (!run()) {
        std::cerr << "predictive contacts, sweep order or cleanup differed\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
