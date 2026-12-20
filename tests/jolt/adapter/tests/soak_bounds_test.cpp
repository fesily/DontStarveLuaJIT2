#include <btBulletDynamicsCommon.h>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>

using u64 = unsigned long long;
constexpr int kClockMonotonic = 0;
u64 now_ns(int) { return 0; }
void emit_model(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    std::vfprintf(stderr, fmt, args);
    va_end(args);
    std::fflush(stderr);
}
#define DJ_BACKEND_PATH ""
#define DJ_EVENTS
#define DJ_EXPERIMENTS
#include "live.hpp"
#define pthread_self fixture_thread
#include "replace_live.hpp"
#undef pthread_self

// Force bad output through the actual commit branch, not a stand-alone logger.
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *kind = argv[1];
    btDefaultCollisionConfiguration config;
    btCollisionDispatcher dispatcher(&config);
    btDbvtBroadphase broadphase;
    btSequentialImpulseConstraintSolver solver;
    btDiscreteDynamicsWorld world(&dispatcher, &broadphase, &solver, &config);
    btCapsuleShape capsule(.25f, .75f);
    btCompoundShape compound;
    compound.addChildShape(btTransform(btQuaternion::getIdentity(), {0, .5f, 0}), &capsule);
    btRigidBody body(2, nullptr, &compound);
    body.setWorldTransform(btTransform(btQuaternion::getIdentity(), {1, 2, 3}));
    body.setLinearVelocity({4, 5, 6});
    body.setAngularFactor(0);
    world.addRigidBody(&body, 128, -1);
    body.applyCentralForce({7, 8, 9});
    static takeover::Solver guest{};
    guest.last = guest.alive = 1;
    guest.epoch = 42;
    guest.phase_id = 4;
    auto &entry = guest.entries[1];
    entry.identity = &body;
    entry.array_index = 0;
    entry.previous = live::read_body(&body);
    entry.active = true;
    entry.generation = 3;
    entry.seen = guest.epoch;
    auto &force = guest.push(1, DJ_FORCE, {});
    force.motion.linear = {1, 2, 3};
    DJMotion out{{1, 3}, {1, 2, 3}, {0, 0, 0, 1}, {4, 5, 6}, {}, 1};
    if (!std::strcmp(kind, "active")) out.active = 2;
    else if (!std::strcmp(kind, "angular")) out.angular.x = 1;
    else if (!std::strcmp(kind, "rotation")) out.rotation.w = .5f;
    else if (!std::strcmp(kind, "speed")) out.linear.x = 200;
    else if (!std::strcmp(kind, "x")) out.position.x = 1024;
    else if (!std::strcmp(kind, "y")) out.position.y = 1024;
    else if (!std::strcmp(kind, "z")) out.position.z = -1024;
    else if (!std::strcmp(kind, "floor")) out.position.y = -2.001f;
    else if (!std::strcmp(kind, "nan")) out.linear.x = std::numeric_limits<float>::quiet_NaN();
    else return 2;
    guest.output = {&out, nullptr, 1, 0};
    guest.commit(&world);
    return 3; // An invalid output must never reach here.
}
