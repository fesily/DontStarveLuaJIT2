#include <btBulletDynamicsCommon.h>
#include <cstdio>
#include <cstdlib>
#include "dbvt_freeze.hpp"
#include "motion_batch.hpp"

#define CHECK(expr)                                                 \
    do {                                                            \
        if (!(expr)) {                                              \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
            std::abort();                                           \
        }                                                           \
    } while (0)

struct State : btDefaultMotionState {
    unsigned writes = 0;
    void setWorldTransform(const btTransform &value) override {
        ++writes;
        btDefaultMotionState::setWorldTransform(value);
    }
};

static btTransform at(float x) {
    return btTransform(btQuaternion::getIdentity(), {x, 0, 0});
}

int main() {
    btDefaultCollisionConfiguration config;
    btCollisionDispatcher dispatcher(&config);
    btDbvtBroadphase bp;
    btSequentialImpulseConstraintSolver solver;
    btDiscreteDynamicsWorld world(&dispatcher, &bp, &solver, &config);
    btSphereShape shape(.5f);
    State state;
    btRigidBody body(1, &state, &shape, {1, 1, 1});
    world.addRigidBody(&body);
    btAlignedObjectArray<btRigidBody *> bodies;
    bodies.push_back(&body);
    MotionBatch<1> batch;
    body.setInterpolationWorldTransform(at(1));
    auto first = batch.sync(&world, bodies, true, true, 0, 0);
    CHECK(first.published == 1 && batch.pending && state.writes == 0);
    body.setInterpolationWorldTransform(at(2));
    auto final = batch.sync(&world, bodies, false, true, 0, 0);
    CHECK(final.saved == 1 && !final.rescued && !batch.pending);
    CHECK(state.writes == 1 && state.m_graphicsWorldTrans.getOrigin().x() == 2);

    // A sleeping body needs the last active interpolation, not its current pose.
    body.setInterpolationLinearVelocity({4, 0, 0});
    batch.sync(&world, bodies, true, true, .25f, .125f);
    body.setInterpolationWorldTransform(at(8));
    body.setActivationState(ISLAND_SLEEPING);
    auto asleep = batch.sync(&world, bodies, false, true, 0, 0);
    CHECK(!asleep.saved && asleep.rescued == 1 && !batch.pending);
    CHECK(state.writes == 2 && state.m_graphicsWorldTrans.getOrigin().x() == 1.5f);
    batch.sync(&world, bodies, false, true, 0, 0);
    CHECK(state.writes == 2);

    auto hit = [&](float x) {
        btVector3 a(x, 2, 0), b(x, -2, 0);
        btCollisionWorld::ClosestRayResultCallback ray(a, b);
        world.rayTest(a, b, ray);
        return ray.m_collisionObject == &body;
    };
    CHECK(hit(0) && !hit(8));
    bool frozen = false;
    dj_dbvt::freeze(bp, frozen);
    CHECK(frozen && bp.m_deferedcollide);
    body.setWorldTransform(at(8));
    CHECK(dj_dbvt::restore(world, bp, frozen) == 1);
    CHECK(!frozen && !bp.m_deferedcollide);
    CHECK(!hit(0) && hit(8));
    world.removeRigidBody(&body);
}
