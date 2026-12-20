#include <btBulletDynamicsCommon.h>
#include <cstdio>
#include <cstdlib>
#include <vector>

// Supply the Android fixture hooks without loading the game's runtime.
using u64 = unsigned long long;
constexpr int kClockMonotonic = 0;
u64 now_ns(int) { return 0; }
void emit_model(const char *, ...) {}
#define DJ_BACKEND_PATH ""
#define DJ_EVENTS
#define DJ_EXPERIMENTS
#define DJ_MULTI
static struct { unsigned step_calls; } g_metrics;
#include "live.hpp"
#define pthread_self fixture_thread
#include "replace_live.hpp"
#include "multi.hpp"
#undef pthread_self

static unsigned received;
static btCollisionObject bodies[2];
static btDiscreteDynamicsWorld *active_world;
static btCollisionObject survivor;

static bool remove_first(btManifoldPoint &, void *a, void *b) {
    if (b != bodies + 1 || a != (received ? &survivor : bodies)) std::abort();
    if (!received++) {
        active_world->removeCollisionObject(bodies);
        active_world->addCollisionObject(bodies);
    }
    return true;
}

static bool receive(btManifoldPoint &point, void *a, void *b) {
    if (a != bodies || b != bodies + 1 || point.m_positionWorldOnA.x() != float(received) ||
        point.m_normalWorldOnB != btVector3(0, 1, 0))
        std::abort();
    ++received;
    return true;
}

struct TestWorld : btDiscreteDynamicsWorld {
    using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
    takeover::Solver *backend = nullptr;
    void internalSingleStepSimulation(btScalar dt) override {
        backend->begin(this, dt);
        backend->clear_warmup(this);
        backend->validate(this);
        backend->solve();
        backend->commit(this);
    }
};

static void registry_test() {
    // The registry uses opaque world keys; no solver step is needed for this check.
    int keys[3]{};
    for (auto &key : keys) multi::attach(&key);
    auto *a = multi::find(keys);
    auto *b = multi::find(keys + 1);
    auto *c = multi::find(keys + 2);
    if (!a || !b || !c || a == b || b == c || a == c) std::abort();
    const auto serial = b->serial;
    DJContact point{};
    b->output = {nullptr, &point, 0, 1};
    b->enqueue();
    if (a->queued || c->queued || b->queued != 1) std::abort();
    b->queued = 0;
    multi::detach(keys + 1);
    if (multi::find(keys + 1) || multi::find(keys) != a || multi::find(keys + 2) != c) std::abort();
    multi::attach(keys + 1);
    b = multi::find(keys + 1);
    if (!b || b->serial == serial || b->pending || b->peak) std::abort();
    for (auto &key : keys) multi::detach(&key);
}

int main() {
    registry_test();
    btDefaultCollisionConfiguration config;
    btCollisionDispatcher dispatcher(&config);
    btDbvtBroadphase broadphase;
    btSequentialImpulseConstraintSolver solver;
    TestWorld world(&dispatcher, &broadphase, &solver, &config);
    btSphereShape shape(1);
    static takeover::Solver guest{};
    guest.last = 2;
    for (int i = 0; i < 2; ++i) {
        bodies[i].setCollisionShape(&shape);
        bodies[i].setWorldTransform(btTransform::getIdentity());
        world.addCollisionObject(&bodies[i]);
        auto &entry = guest.entries[i + 1];
        entry.identity = &bodies[i];
        entry.array_index = i;
        entry.previous.id = bodies[i].getBroadphaseHandle()->m_uniqueId;
        entry.generation = 1;
    }
    gContactProcessedCallback = receive;
    guest.stepping = true;
    unsigned sent = 0;
    for (unsigned n : {0u, 1u, 65535u, 1u, 196607u, 1u}) {
        std::vector<DJContact> batch(n);
        for (auto &c : batch)
            c = {{1, 1}, {2, 1}, {float(sent++), 0, 0}, {0, 1, 0}};
        guest.output = {nullptr, batch.data(), 0, n};
        guest.enqueue();
    }
    if (received || guest.queued != sent || guest.peak != sent) return 1;
    guest.dispatch(&world);
    guest.report();
    if (received != sent || guest.delivered != sent || guest.queued || !guest.pending) return 2;
    active_world = &world;
    survivor.setCollisionShape(&shape);
    survivor.setWorldTransform(btTransform::getIdentity());
    world.addCollisionObject(&survivor);
    auto &s = guest.entries[++guest.last];
    s.identity = &survivor;
    s.array_index = 2;
    s.previous.id = survivor.getBroadphaseHandle()->m_uniqueId;
    s.generation = 1;
    received = 0;
    gContactProcessedCallback = remove_first;
    DJContact batch[] = {{{1, 1}, {2, 1}, {}, {0, 1, 0}},
                         {{1, 1}, {2, 1}, {}, {0, 1, 0}},
                         {{3, 1}, {2, 1}, {}, {0, 1, 0}}};
    guest.output = {nullptr, batch, 0, 3};
    guest.stepping = true;
    guest.enqueue();
    guest.dispatch(&world);
    if (received != 2 || guest.delivered != sent + 2 || guest.skipped != 1 || s.array_index != 0) return 4;
    world.removeCollisionObject(&survivor);
    guest.report();
    guest.reset_events();
    if (guest.pending || guest.reserved || guest.peak) return 3;
    gContactProcessedCallback = nullptr;
    for (auto &body : bodies) world.removeCollisionObject(&body);

    world.setGravity({0, -40, 0});
    btRigidBody ball(1, nullptr, &shape);
    ball.setAngularFactor(0);
    ball.setWorldTransform(btTransform(btQuaternion::getIdentity(), {0, 10, 0}));
    world.addRigidBody(&ball);
    ball.forceActivationState(ISLAND_SLEEPING);
    static takeover::Solver sync{};
    sync.api = dj_get_api(DJ_ABI_VERSION);
    DJConfig cfg{live::capacity, 1, {0, -40, 0}};
    sync.host = sync.api->create(&cfg);
    if (!sync.host) return 5;
    world.backend = &sync;
    constexpr float dt = 1.f / 60;
    auto step = [&](int n = 1) {
        sync.stepping = true;
        if (world.stepSimulation(n * dt, 2, dt) != n) std::abort();
        sync.dispatch(&world);
    };
    ball.applyCentralForce({120, 0, 0});
    step();
    if (ball.isActive() || sync.force_commands || !ball.getTotalForce().isZero()) return 6;
    ball.activate();
    step();
    if (!ball.isActive() || ball.getLinearVelocity().y() >= 0) return 7;
    shape.setUnscaledRadius(.5f);
    step();
    if (sync.count != 2 || sync.commands[0].op != DJ_DESTROY || sync.commands[1].op != DJ_CREATE ||
        sync.commands[1].body.radius != .5f) return 8;
    ball.setMassProps(2, {0, 0, 0});
    step();
    if (sync.count != 2 || sync.commands[1].body.mass != 2) return 9;
    btCapsuleShape capsule(.25f, 1);
    ball.setCollisionShape(&capsule);
    step();
    if (sync.count != 2 || sync.commands[1].body.shape != DJ_CAPSULE ||
        sync.commands[1].body.motion.handle.generation != 1) return 10;
    ball.setFriction(.75f);
    step();
    if (sync.count != 2 || sync.commands[1].body.friction != .75f) return 12;
    ball.setRestitution(.25f);
    step();
    if (sync.count != 2 || sync.commands[1].body.restitution != .25f) return 13;
    btCompoundShape compound;
    compound.addChildShape(btTransform(btQuaternion::getIdentity(), {0, .5f, 0}), &capsule);
    ball.setCollisionShape(&compound);
    step();
    if (sync.count != 2 || sync.commands[1].body.offset.y != .5f) return 14;
    step();
    if (sync.count) return 11;
    ball.setLinearVelocity({0, 0, 0});
    ball.applyCentralForce({120, 0, 0});
    step(0);
    if (!ball.getTotalForce().isZero()) return 15;
    ball.applyCentralImpulse({4, 0, 0});
    ball.applyCentralForce({120, 80, 0});
    step(2);
    auto near = [&](btVector3 expected) {
        return (ball.getLinearVelocity() - expected).length2() < 1e-10f;
    };
    if (!near({4, 0, 0}) || sync.force_commands != 2 || !ball.getTotalForce().isZero()) return 16;
    ball.applyCentralForce({0, 80, 0});
    step();
    if (!near({4, 0, 0}) || sync.force_commands != 3) return 17;
    step();
    if (!near({4, -40 * dt, 0}) || sync.force_commands != 3) return 18;
    btRigidBody other(0, nullptr, &shape);
    world.addRigidBody(&other);
    step();
    gContactProcessedCallback = [](btManifoldPoint &, void *a, void *) {
        static_cast<btRigidBody *>(a)->applyCentralForce({0, 0, 120});
        return true;
    };
    sync.stepping = true;
    DJContact contact{{1, 1}, {2, 1}, {}, {0, 1, 0}};
    sync.output = {nullptr, &contact, 0, 1};
    sync.enqueue();
    sync.dispatch(&world);
    gContactProcessedCallback = nullptr;
    if (!near({4, -80 * dt, 0})) return 19;
    step();
    if (!near({4, -120 * dt, 1})) return 20;
    world.removeRigidBody(&other);
    // The host has accepted removal, but this outer step still owns the slot.
    sync.stepping = true;
    if (world.stepSimulation(dt, 2, dt) != 1) return 21;
    if (sync.current(contact.b) || sync.retired_count != 1 || sync.free_count ||
        sync.retired[0] != contact.b.slot || sync.ops[DJ_DESTROY] != 1) return 22;
    sync.dispatch(&world);
    if (sync.retired_count || sync.free_count != 1 || sync.destroyed != 1) return 23;
    world.addRigidBody(&other);
    step();
    const DJHandle replacement{contact.b.slot, contact.b.generation + 1};
    if (sync.current(contact.b) || !sync.current(replacement) || sync.reused != 1 ||
        sync.lookup(other.getBroadphaseHandle()->m_uniqueId) != replacement.slot ||
        sync.entries[replacement.slot].identity != &other) return 24;
    world.removeRigidBody(&other);
    world.removeRigidBody(&ball);
    sync.report();
    sync.reset_events();
    sync.finish();
}
