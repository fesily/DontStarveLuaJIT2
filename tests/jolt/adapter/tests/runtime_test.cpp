#include <btBulletDynamicsCommon.h>
#include <cstdio>
#include <cstdlib>

using u64 = unsigned long long;
using World = btDiscreteDynamicsWorld;
using ContactSolverInfo = btContactSolverInfo;
static unsigned logs;
template<class... Args>
static void emit_model(const char *fmt, Args... args) {
    ++logs;
    std::fprintf(stderr, fmt, args...);
}

static int g_orig_step(void *world, float dt, int limit, float fixed) {
    return static_cast<btDiscreteDynamicsWorld *>(world)->stepSimulation(dt, limit, fixed);
}
static void g_orig_predict(void *, float) { std::abort(); }
static void g_orig_collision(void *) { std::abort(); }
static void g_orig_islands(void *) { std::abort(); }
static void g_orig_solve(World *, ContactSolverInfo &) { std::abort(); }
static void g_orig_integrate(void *, float) { std::abort(); }

extern "C" {
unsigned long fixture_thread() { return 1; }
unsigned char _ZN12cApplication19gUseThreadedPhysicsE = 0;
}
#define pthread_self fixture_thread
#include "runtime_step.hpp"
#undef pthread_self

// Stand in for the hosted module's virtual entries, retaining Bullet's real step loop.
struct FixtureWorld : btDiscreteDynamicsWorld {
    using btDiscreteDynamicsWorld::btDiscreteDynamicsWorld;
    void predictUnconstraintMotion(btScalar dt) override { replace_predict_probe(this, dt); }
    void performDiscreteCollisionDetection() override { replace_collision_probe(this); }
    void calculateSimulationIslands() override { replace_islands_probe(this); }
    void solveConstraints(btContactSolverInfo &info) override { replace_solve_probe(this, info); }
    void integrateTransforms(btScalar dt) override { replace_integrate_probe(this, dt); }
};

struct Scene {
    btDefaultCollisionConfiguration config;
    btCollisionDispatcher dispatcher{&config};
    btDbvtBroadphase bp;
    btSequentialImpulseConstraintSolver solver;
    FixtureWorld world{&dispatcher, &bp, &solver, &config};
    btStaticPlaneShape plane{{0, 1, 0}, 0};
    btSphereShape shape{.5f};
    btRigidBody floor{0, nullptr, &plane};
    btRigidBody ball{1, nullptr, &shape};
    unsigned hits = 0;

    explicit Scene(bool subscribe) {
#ifndef DJ_RUNTIME_OPTIMIZED
        multi::attach(&world);
#endif
        world.setGravity({0, -40, 0});
        ball.setWorldTransform(btTransform(btQuaternion::getIdentity(), {0, 2, 0}));
        ball.setAngularFactor(0);
        if (subscribe) floor.setCollisionFlags(floor.getCollisionFlags() | btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
        floor.setUserPointer(this);
        ball.setUserPointer(this);
        world.addRigidBody(&floor, 32, -1);
        world.addRigidBody(&ball, 1024, 32);
    }
    ~Scene() {
        world.removeRigidBody(&ball);
        world.removeRigidBody(&floor);
#ifndef DJ_RUNTIME_OPTIMIZED
        multi::detach(&world);
        if (multi::find(&world)) std::abort();
#endif
    }
    void step(int n) {
        constexpr float dt = 1.f / 60;
        if (replace_step_probe(&world, n * dt, 2, dt) != n) std::abort();
    }
};

#ifdef DJ_RUNTIME_OPTIMIZED
static int lifecycle() {
    struct State : btDefaultMotionState {
        unsigned writes = 0;
        void setWorldTransform(const btTransform &value) override {
            ++writes;
            btDefaultMotionState::setWorldTransform(value);
        }
    } state;
    Scene a(false), b(false);
    auto *ctx = multi::find(&a.world);
    a.step(0);
    if (!ctx || ctx->confirmed || ctx->frozen) return 10;
    a.step(1);
    if (!ctx->confirmed || ctx->frozen) return 11;
    state.m_graphicsWorldTrans = a.ball.getWorldTransform();
    a.ball.setMotionState(&state);
    a.step(2);
    if (!ctx->frozen || !a.bp.m_deferedcollide || state.writes != 1 || ctx->batch.pending) return 12;
    b.step(1);
    b.step(1);
    b.world.removeRigidBody(&b.ball);
    b.world.addRigidBody(&b.ball, 1024, 32);
    if (!multi::find(&b.world)->frozen) return 13;
    a.ball.setWorldTransform(btTransform(btQuaternion::getIdentity(), {8, 2, 0}));
    btVector3 from(8, 4, 0), to(8, 1, 0);
    btCollisionWorld::ClosestRayResultCallback ray(from, to);
    ray.m_collisionFilterGroup = 32;
    a.world.rayTest(from, to, ray);
    if (ray.m_collisionObject != &a.ball || ctx->frozen || a.bp.m_deferedcollide) return 14;
    a.step(2);
    if (ctx->frozen || !b.bp.m_deferedcollide || state.writes != 3) return 15;
    b.world.getPairCache();
    if (b.bp.m_deferedcollide) return 16;
    btDbvtBroadphase reused;
    for (int i = 0; i < 36; ++i) {
        btDiscreteDynamicsWorld w(&b.dispatcher, &reused, &b.solver, &b.config);
        auto *c = multi::find(&w);
        if (!c || c->confirmed || c->disabled || c->frozen || reused.m_deferedcollide) return 17;
        c->busy = true;
        c->phase_id = 4;
        reused.calculateOverlappingPairs(&b.dispatcher);
        c->busy = false;
        c->phase_id = 0;
        c->try_freeze();
        if (!c->frozen) return 18;
    }
    return reused.m_deferedcollide ? 19 : 0;
}
#endif

int main() {
#ifdef DJ_RUNTIME_OPTIMIZED
    if (int failure = lifecycle()) {
        std::fprintf(stderr, "runtime lifecycle check %d failed\n", failure);
        return failure;
    }
#endif
    gContactProcessedCallback = [](btManifoldPoint &, void *a, void *b) {
        auto *scene = static_cast<Scene *>(static_cast<btCollisionObject *>(a)->getUserPointer());
        if (!scene || scene != static_cast<btCollisionObject *>(b)->getUserPointer()) std::abort();
        ++scene->hits;
        return true;
    };
    Scene client(true), surface(false);
    {
        Scene caves(true);
        client.step(0);
        auto *ctx = multi::find(&client.world);
        if (!ctx || ctx->host || ctx->steps) return 1;
        client.step(3);
        if (!ctx->host || ctx->epoch != 2 || ctx->busy || ctx->queued) return 2;
        for (int i = 0; i < 60; ++i) {
            surface.step(1);
            caves.step(1);
            client.step(1);
        }
        if (!client.hits || !caves.hits || surface.hits) return 3;
        auto *other = multi::find(&surface.world);
        if (!other->host || ctx->host == other->host || !other->physical) return 4;
    }
    auto hits = client.hits;
    client.step(0);
    if (client.hits != hits) return 5;
    surface.step(2);
    if (multi::find(&surface.world)->epoch != 62 || surface.hits) return 6;
    gContactProcessedCallback = nullptr;
    return logs ? 7 : 0;
}
