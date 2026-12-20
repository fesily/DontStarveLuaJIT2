#include "input_sync.hpp"
#include "btBulletDynamicsCommon.h"
#include <cstdio>

#define CHECK(expr)                                                 \
    do {                                                            \
        if (!(expr)) {                                              \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
            return 1;                                               \
        }                                                           \
    } while (0)

int main() {
    btDefaultCollisionConfiguration config;
    btCollisionDispatcher dispatcher(&config);
    btDbvtBroadphase broadphase;
    btSequentialImpulseConstraintSolver solver;
    btDiscreteDynamicsWorld world(&dispatcher, &broadphase, &solver, &config);
    world.setGravity(btVector3(0, -40, 0));
    btStaticPlaneShape plane(btVector3(0, 1, 0), 0);
    btRigidBody ground(0, nullptr, &plane);
    btCapsuleShape capsule(.2f, .2f);
    btCompoundShape compound;
    btTransform local = btTransform::getIdentity();
    local.setOrigin(btVector3(0, .3f, 0));
    compound.addChildShape(local, &capsule);
    btRigidBody drop(1, nullptr, &compound);
    drop.translate(btVector3(0, 2, 0));
    world.addRigidBody(&ground);
    world.addRigidBody(&drop, 1024, 32);

    dj::InputSync sync(2);
    std::vector<DJCommand> cmds;
    CHECK(!sync.prepare(world, cmds));
    drop.setAngularFactor(0.f);
    auto &objects = world.getCollisionObjectArray();
    objects[1] = &ground;
    CHECK(!sync.prepare(world, cmds) && cmds.empty());
    objects[1] = &drop;
    CHECK(sync.prepare(world, cmds) && cmds.size() == 2);
    CHECK(cmds[0].op == DJ_CREATE && cmds[0].body.shape == DJ_PLANE);
    const auto floorHandle = cmds[0].body.motion.handle;
    const auto initial = cmds[1].body;
    CHECK(initial.shape == DJ_CAPSULE && initial.radius == .2f && initial.half_height == .1f);
    CHECK(initial.offset.y == .3f && initial.motion.position.y == 2 && initial.lock_rotation);
    CHECK(initial.group == 1024 && initial.mask == 32);
    const auto handle = initial.motion.handle;
    CHECK(sync.resolve(handle) == &drop);
    for (int i = 0; i < 60; ++i) {
        world.stepSimulation(1.f / 60, 1);
        const auto y = drop.getCenterOfMassPosition().y();
        CHECK(sync.commit(world) && y == drop.getCenterOfMassPosition().y());
        CHECK(sync.prepare(world, cmds) && cmds.empty());
    }
    CHECK(drop.getCenterOfMassPosition().y() < .1f);
    CHECK(sync.commit(world));
    drop.applyCentralForce(btVector3(0, 1, 0));
    CHECK(!sync.prepare(world, cmds) && cmds.empty());
    drop.clearForces();
    drop.translate(btVector3(0, 1, 0));
    auto v = drop.getLinearVelocity();
    v.setX(2);
    drop.setLinearVelocity(v);
    drop.setDamping(.2f, .4f);
    drop.getBroadphaseProxy()->m_collisionFilterMask = -1;
    CHECK(sync.prepare(world, cmds) && cmds.size() == 4);
    CHECK(cmds[0].op == DJ_TELEPORT && cmds[1].op == DJ_VELOCITY && cmds[1].velocity_axes == 1);
    CHECK(cmds[2].op == DJ_DAMPING && cmds[2].body.angular_damping == .4f);
    CHECK(cmds[3].op == DJ_FILTER && cmds[3].body.mask == 65535);
    CHECK(sync.commit(world));

    btSphereShape sphere(.5f);
    btRigidBody ball(1, nullptr, &sphere, btVector3(.1f, .1f, .1f));
    world.addRigidBody(&ball);
    CHECK(!sync.prepare(world, cmds) && cmds.empty());
    world.removeRigidBody(&ball);
    CHECK(sync.prepare(world, cmds) && cmds.empty() && sync.commit(world));
    world.removeRigidBody(&ground);
    CHECK(!sync.resolve(floorHandle) && sync.resolve(handle) == &drop);
    world.addRigidBody(&ball);
    CHECK(sync.prepare(world, cmds) && cmds.size() == 2);
    CHECK(cmds[0].op == DJ_DESTROY && cmds[1].op == DJ_CREATE && cmds[1].body.shape == DJ_SPHERE);
    const auto ballHandle = cmds[1].body.motion.handle;
    CHECK(ballHandle.slot == floorHandle.slot && ballHandle.generation != floorHandle.generation);
    CHECK(sync.commit(world));
    world.removeRigidBody(&ball);
    world.addRigidBody(&ball);
    CHECK(!sync.resolve(ballHandle));
    CHECK(sync.prepare(world, cmds) && cmds.size() == 2 && sync.commit(world));
    CHECK(!sync.resolve(ballHandle) && sync.resolve(cmds[1].body.motion.handle) == &ball);
    world.removeRigidBody(&ball);
    world.removeRigidBody(&drop);
    CHECK(sync.prepare(world, cmds) && cmds.size() == 2 && sync.commit(world));
    return 0;
}
