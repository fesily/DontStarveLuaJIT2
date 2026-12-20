#include "world_adapter.hpp"
#include <btBulletDynamicsCommon.h>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <thread>

#define CHECK(expr)                                                 \
    do {                                                            \
        if (!(expr)) {                                              \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
            std::abort();                                           \
        }                                                           \
    } while (0)

namespace {
    constexpr float dt = 1.f / 60;
    const DJApi *api = dj_get_api(DJ_ABI_VERSION);

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        btDiscreteDynamicsWorld world{&dispatcher, &broadphase, &solver, &config};
        btStaticPlaneShape plane{{0, 1, 0}, 0};
        btRigidBody ground{0, nullptr, &plane};
        btCapsuleShape capsule{.2f, .2f};
        btCompoundShape compound;
        btDefaultMotionState state{btTransform(btQuaternion::getIdentity(), {0, 2, 0})};
        btRigidBody item{1, &state, &compound, {1, 1, 1}};

        Scene() {
            compound.addChildShape(btTransform(btQuaternion::getIdentity(), {0, .3f, 0}), &capsule);
            world.setGravity({0, -40, 0});
            item.setAngularFactor({0, 0, 0});
            ground.setRestitution(.5f);
            item.setRestitution(.5f);
            world.addRigidBody(&ground, 32, -1);
            world.addRigidBody(&item, 1024, 32);
        }
        ~Scene() {
            world.removeRigidBody(&item);
            world.removeRigidBody(&ground);
        }
    };

    void protocol() {
        CHECK(api && api->version == DJ_ABI_VERSION && !dj_get_api(0));
        DJConfig cfg{16, 1, {0, -40, 0}};
        auto *handle = api->create(&cfg);
        CHECK(handle);
        DJOutput out{};
        CHECK(api->step(handle, nullptr, 1, dt, 1, &out) == DJ_INVALID);
        CHECK(api->step(handle, nullptr, 0, dt, 0, &out) == DJ_OK);
        CHECK(api->size >= sizeof(DJApi) && api->timing && api->timing(handle).update_us == 0);
#ifdef DJ_EXPERIMENTS
        CHECK(api->profile && api->block_budget);
#else
        CHECK(!api->profile && !api->block_budget);
#endif
        CHECK(api->step(handle, nullptr, 0, dt, 0, &out) == DJ_BUSY);
        api->release(handle);
        CHECK(api->supports_force);
        DJCommand force{};
        force.op = DJ_FORCE;
        force.body.motion.handle = {1, 1};
        for (unsigned steps : {0u, 2u})
            CHECK(api->step(handle, &force, 1, dt, steps, &out) == DJ_INVALID);
        force.body.motion.linear.x = NAN;
        CHECK(api->step(handle, &force, 1, dt, 1, &out) == DJ_INVALID);
        DJCommand stale{};
        stale.op = DJ_DESTROY;
        stale.body.motion.handle = {0, 1};
        CHECK(api->step(handle, &stale, 1, dt, 1, &out) == DJ_FAILED);
        CHECK(api->step(handle, nullptr, 0, dt, 1, &out) == DJ_FAILED);
        api->destroy(handle);
        cfg.threads = 4;
        CHECK(api->create_adaptive && api->update_budget);
        for (bool adaptive : {false, true}) {
            handle = adaptive ? api->create_adaptive(&cfg) : api->create(&cfg);
            CHECK(handle && api->step(handle, nullptr, 0, dt, 1, &out) == DJ_OK);
            CHECK(api->update_budget(handle) == (adaptive ? 1u : 4u));
            api->release(handle);
            api->destroy(handle);
        }
    }

    void sparseContacts() {
        CHECK(api->size >= sizeof(DJApi) && api->step_sparse);
        DJConfig cfg{16, 4, {0, -40, 0}};
        auto *world = api->create(&cfg);
        DJCommand create[2]{};
        for (unsigned i = 0; i < 2; ++i) {
            auto &body = create[i].body;
            body.motion.handle = {i, 1};
            body.motion.rotation.w = 1;
            body.group = body.mask = 1;
            body.shape = i ? DJ_SPHERE : DJ_PLANE;
        }
        auto &ball = create[1].body;
        ball.motion.position.y = ball.radius = .5f;
        ball.motion.active = 1;
        ball.mass = 1;
        uint32_t listeners[16]{}, points = 0;
        DJOutput out{};
        auto run = [&](unsigned count, unsigned size) {
            return api->step_sparse(world, create, count, dt, 1, &out, nullptr, 0, listeners, size, &points);
        };
        CHECK(run(2, 15) == DJ_INVALID);
        for (unsigned i = 0; i < 6; ++i) {
            listeners[0] = i == 1 || i == 3;
            listeners[1] = i == 4 ? 2 : (i == 2 || i == 3);
            CHECK(run(i ? 0 : 2, 16) == DJ_OK);
            CHECK(points && out.contact_count == (i >= 1 && i <= 3 ? points : 0));
            CHECK(out.motion_count == 2 && out.motions[1].position.y > .45f);
            api->release(world);
        }
        CHECK(api->step(world, nullptr, 0, dt, 1, &out) == DJ_OK && out.contact_count);
        api->release(world);
        api->destroy(world);
    }

    void independentWorlds() {
        DJConfig cfg{16, 4, {0, -40, 0}};
        void *worlds[3]{};
        auto run = [&](unsigned i) {
            auto *world = worlds[i];
            DJCommand create{};
            create.op = DJ_CREATE;
            auto &b = create.body;
            b.shape = DJ_SPHERE;
            b.mass = b.radius = 1;
            b.motion.handle = {1, 1};
            b.motion.position = {float(i * 10), 10, 0};
            b.motion.rotation.w = 1;
            b.motion.active = 1;
            for (unsigned tick = 0; tick < 30; ++tick) {
                DJOutput out{};
                CHECK(api->step(world, &create, tick ? 0 : 1, dt, 1, &out) == DJ_OK);
                CHECK(out.motion_count == 1 && !out.contact_count);
                CHECK(out.motions[0].position.x == b.motion.position.x);
                CHECK(out.motions[0].position.y < 10);
                api->release(world);
            }
        };
        for (auto &world : worlds) {
            world = api->create(&cfg);
            CHECK(world);
        }
        std::thread first(run, 0), second(run, 1);
        run(2);
        first.join();
        second.join();
        api->destroy(worlds[1]);
        worlds[1] = api->create(&cfg);
        CHECK(worlds[1]);
        run(1);
        for (unsigned i : {0u, 2u}) {
            DJOutput out{};
            CHECK(api->step(worlds[i], nullptr, 0, dt, 1, &out) == DJ_OK);
            CHECK(out.motion_count == 1 && out.motions[0].position.y < 5);
            api->release(worlds[i]);
        }
        for (auto *world : worlds) api->destroy(world);
    }

    void shadow() {
        Scene scene;
        dj::WorldAdapter adapter(scene.world, api, 16, 1);
        CHECK(!adapter.finishShadow(dt, 1));
        unsigned contacts = 0;
        for (int i = 0; i < 60; ++i) {
            if (i == 4) scene.item.setLinearVelocity({3, scene.item.getLinearVelocity().y(), 0});
            CHECK(adapter.beginShadow());
            CHECK(!adapter.beginShadow());
            CHECK(scene.world.stepSimulation(2 * dt, 2, dt) == 2);
            const auto pose = scene.item.getWorldTransform();
            const auto speed = scene.item.getLinearVelocity();
            const auto motion = scene.state.m_graphicsWorldTrans;
            CHECK(adapter.finishShadow(dt, 2));
            CHECK(scene.item.getWorldTransform() == pose && scene.item.getLinearVelocity() == speed);
            CHECK(scene.state.m_graphicsWorldTrans == motion);
            auto batch = adapter.lastBatch();
            CHECK(batch.motions == 2 && batch.commands == (i == 0 ? 2u : i == 4 ? 1u
                                                                                : 0u));
            contacts += batch.contacts;
        }
        CHECK(contacts && !adapter.simulateFixture(dt, 1, nullptr, nullptr));
        scene.item.applyCentralForce({1, 0, 0});
        CHECK(!adapter.beginShadow());
        CHECK(scene.item.getTotalForce().x() == 1);
    }

    void terrain() {
        CHECK(api->size >= sizeof(DJApi) && api->step_mesh);
        DJConfig cfg{16, 1, {}};
        auto *world = api->create(&cfg);
        DJOutput out{};
        DJCommand batch[3]{};
        for (unsigned i = 0; i < 3; ++i) {
            auto &b = batch[i].body;
            b.motion.handle = {i, 1};
            b.motion.rotation.w = 1;
            b.group = i ? 256 : 128;
            b.mask = i ? 128 : 256;
            b.shape = i ? DJ_SPHERE : DJ_TERRAIN;
            if (i) {
                b.motion.active = 1;
                b.motion.position.x = i == 1 ? -2.f : 2.f;
                b.motion.linear.x = -b.motion.position.x * 3;
                b.radius = .5f;
                b.mass = 1;
            }
        }
        DJVec3 vertices[] = {{0, -5, -5}, {0, 5, -5}, {0, 0, 5}};
        DJMesh mesh{1, 1, vertices};
        auto upload = [&] { return api->step_mesh(world, batch, 3, dt, 1, &out, &mesh, 1); };
        CHECK(api->step(world, batch, 3, dt, 1, &out) == DJ_INVALID);
        CHECK(upload() == DJ_INVALID);
        mesh.command_index = 0;
        vertices[0].x = NAN;
        CHECK(upload() == DJ_INVALID);
        vertices[0].x = 0;
        CHECK(upload() == DJ_OK);
        api->release(world);
        for (auto &v : vertices) v.x = 100;
        CHECK(api->step(world, nullptr, 0, dt, 40, &out) == DJ_OK && out.motion_count == 3);
        unsigned sides = 0;
        for (unsigned i = 0; i < out.contact_count; ++i) {
            const auto &c = out.contacts[i];
            CHECK(c.a.slot == 0 && std::abs(c.normal.x) > .99f);
            sides |= 1u << c.b.slot;
        }
        CHECK(sides == 6 && out.motions[1].position.x < -.4f && out.motions[2].position.x > .4f);
        api->release(world);
        api->destroy(world);
    }

    void boats() {
        DJApi old = *api;
        old.size = offsetof(DJApi, supports_boats);
        old.supports_boats = 0;
        Scene scene;
        dj::WorldAdapter adapter(scene.world, &old, 16, 1);
        CHECK(adapter.simulateFixture(dt, 1, nullptr, nullptr));
        CHECK(api->size >= sizeof(DJApi) && api->supports_boats);
        DJConfig cfg{16, 1, {}};
        auto *world = api->create(&cfg);
        DJOutput out{};
        DJCommand batch[3]{};
        for (unsigned i = 0; i < 2; ++i) {
            auto &b = batch[i].body;
            b.motion.handle = {i, 7};
            b.motion.rotation.w = 1;
            b.motion.active = b.lock_rotation = 1;
            b.shape = i ? DJ_BOAT_RIM : DJ_CYLINDER;
            b.radius = i ? 4.2f : 4.f;
            b.half_height = b.offset.y = 1.5f;
            b.mass = i ? 1000 : 500;
        }
        auto &pair = batch[2];
        pair.op = DJ_BIND_FIXED;
        pair.body.motion.handle = {1, 7};
        pair.body.group = 0;
        CHECK(api->step(world, batch, 3, dt, 1, &out) == DJ_INVALID);
        pair.body.mask = 7;
        CHECK(api->step(world, batch, 3, dt, 1, &out) == DJ_OK && out.motion_count == 2);
        api->release(world);
        pair.op = DJ_UNBIND_FIXED;
        CHECK(api->step(world, &pair, 1, dt, 1, &out) == DJ_OK);
        api->release(world);
        pair.op = DJ_BIND_FIXED;
        pair.body.mask = 6;
        CHECK(api->step(world, &pair, 1, dt, 1, &out) == DJ_FAILED);
        api->destroy(world);
    }

    void lifecycle() {
        Scene scene;
        dj::InputSync input(2);
        std::vector<DJCommand> commands;
        CHECK(input.prepare(scene.world, commands) && commands.size() == 2);
        auto old = commands[1].body.motion.handle;
        CHECK(input.resolve(old) == &scene.item && input.commit(scene.world));
        scene.world.removeRigidBody(&scene.item);
        scene.world.addRigidBody(&scene.item, 1024, 32);
        CHECK(input.prepare(scene.world, commands) && commands.size() == 2);
        CHECK(commands[0].op == DJ_DESTROY && commands[1].op == DJ_CREATE);
        CHECK(!input.resolve(old) && input.resolve(commands[1].body.motion.handle) == &scene.item);
    }

    void rejectInvalidBatch() {
        Scene scene;
        dj::InputSync input(2);
        std::vector<DJCommand> commands;
        CHECK(input.prepare(scene.world, commands));
        auto resolve = [](void *ctx, DJHandle handle) { return static_cast<dj::InputSync *>(ctx)->resolve(handle); };
        DJMotion motions[] = {commands[1].body.motion, commands[0].body.motion};
        motions[0].position.y = 8;
        ++motions[1].handle.generation;
        DJOutput out{motions, nullptr, 2, 0};
        CHECK(!dj::applyOutput(scene.world, out, resolve, &input));
        CHECK(scene.item.getWorldTransform().getOrigin().y() == 2);
        DJContact stale{motions[0].handle, motions[1].handle, {}, {0, 1, 0}};
        out.contacts = &stale;
        out.contact_count = 1;
        auto never = [](void *, const DJContact &, btRigidBody *, btRigidBody *) -> bool { std::abort(); };
        const auto result = dj::consumeContacts(out, resolve, &input, never, nullptr);
        CHECK(result.skipped == 1 && !result.delivered);
    }

    void disableFloor() {
        Scene scene;
        dj::WorldAdapter adapter(scene.world, api, 16, 1);
        CHECK(adapter.simulateFixture(dt, 1, nullptr, nullptr));
        scene.item.getBroadphaseHandle()->m_collisionFilterMask = 0;
        CHECK(adapter.simulateFixture(dt, 30, nullptr, nullptr));
        CHECK(adapter.lastBatch().commands == 1 && !adapter.lastBatch().contacts);
        CHECK(scene.item.getWorldTransform().getOrigin().y() < -2);
    }

    void fixture(uint32_t threads) {
        Scene scene;
        dj::WorldAdapter adapter(scene.world, api, 16, threads);
        unsigned hits = 0;
        auto visit = [](void *ctx, const DJContact &c, btRigidBody *a, btRigidBody *b) {
            CHECK(a != b && std::abs(c.normal.y) > .99f);
            ++*static_cast<unsigned *>(ctx);
            return true;
        };
        for (int i = 0; i < 120; ++i) {
            CHECK(adapter.simulateFixture(dt, 1, visit, &hits));
            CHECK(adapter.lastBatch().commands == (i ? 0u : 2u));
            if (!i) CHECK(scene.item.getLinearVelocity().y() < 0);
        }
        CHECK(hits && !adapter.beginShadow());
        CHECK(std::abs(scene.item.getWorldTransform().getOrigin().y()) < .05f);
        auto pose = scene.item.getWorldTransform();
        pose.setOrigin({10, 2, 0});
        scene.item.setWorldTransform(pose);
        scene.item.activate();
        CHECK(adapter.simulateFixture(dt, 0, nullptr, nullptr));
        CHECK(scene.state.m_graphicsWorldTrans.getOrigin().x() == 10);
        const btVector3 from(10, 4, 0), to(10, 1, 0);
        btCollisionWorld::ClosestRayResultCallback ray(from, to);
        ray.m_collisionFilterGroup = 32;
        ray.m_collisionFilterMask = 1024;
        scene.world.rayTest(from, to, ray);
        CHECK(ray.m_collisionObject == &scene.item);
    }
}// namespace

int main() {
    protocol();
    sparseContacts();
    independentWorlds();
    terrain();
    boats();
    lifecycle();
    rejectInvalidBatch();
    shadow();
    disableFloor();
    fixture(1);
    fixture(4);
}
