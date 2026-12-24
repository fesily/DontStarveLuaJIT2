// Offline integration tests for the Linux Jolt/Bullet bridge provider and the
// business Jolt engine:
//   * dj_backend stepping, contacts, ray/aabb queries, multi-world/destroy
//   * Bullet 2.82 layout read/write through the real provider Bridge (real
//     Gum detour + cloned world/broadphase vtables on in-process fake objects)
//   * plugin engine body sync, contacts dispatch, query callbacks, lifecycle
//   * absent/disabled, missing backend/init refusal and native Bullet fallback

#include "PhysicsJoltSdk.hpp"
#include "Bridge.hpp"
#include "PhysicsJoltEngine.hpp"
#include "BulletLayout.hpp"
#include "backend_api.h"

#include <frida-gum.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

namespace bb = physics_jolt::bullet;
using physics_jolt::Bridge;

int g_failures = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (!(expr)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

template <class T>
void store_at(void* base, std::size_t offset, T value) {
    std::memcpy(static_cast<std::uint8_t*>(base) + offset, &value, sizeof(T));
}

template <class T>
T load_at(const void* base, std::size_t offset) {
    T value{};
    std::memcpy(&value, static_cast<const std::uint8_t*>(base) + offset, sizeof(T));
    return value;
}

void write_position(void* body, float x, float y, float z) {
    const float position[3] = {x, y, z};
    bb::write_identity_transform(body, bb::object::kWorldTransform, position);
    bb::write_identity_transform(body, bb::object::kInterpolationWorldTransform, position);
}

float read_position_y(const void* body) {
    return bb::load_f32(body, bb::object::kWorldTransform + 0x34);
}

// ---- fake original game entry points (hooked by the provider) --------------
std::atomic<int> g_original_steps{0};
std::atomic<int> g_original_dtor_complete{0};
std::atomic<int> g_original_dtor_deleting{0};
std::atomic<int> g_original_rays{0};
std::atomic<int> g_original_bp_rays{0};
std::atomic<int> g_original_aabbs{0};
std::atomic<int> g_original_sync{0};

__attribute__((noinline)) int fake_step_simulation(void*, float, int max_substeps, float) {
    g_original_steps.fetch_add(1);
    return max_substeps;
}

void fake_world_dtor_complete(void*) { g_original_dtor_complete.fetch_add(1); }
void fake_world_dtor_deleting(void*) { g_original_dtor_deleting.fetch_add(1); }
void fake_world_sync(void*) { g_original_sync.fetch_add(1); }

void fake_ray_original(void*, const void*, const void*, void*) {
    g_original_rays.fetch_add(1);
}
void fake_bp_ray_original(void*, const void*, const void*, void*, const void*, const void*) {
    g_original_bp_rays.fetch_add(1);
}
void fake_aabb_original(void*, const void*, const void*, void*) {
    g_original_aabbs.fetch_add(1);
}

// ---- fake gContactProcessedCallback slot + refreshContactPoints bytes ------
void* g_contact_callback_slot = nullptr;
alignas(16) unsigned char g_refresh_code[0x300]{};
std::atomic<int> g_contacts_dispatched{0};
void* g_last_contact_body0 = nullptr;
void* g_last_contact_body1 = nullptr;
float g_last_contact_point[3] = {0, 0, 0};
float g_last_contact_normal[3] = {0, 0, 0};
int g_last_contact_lifetime = 0;

bool fake_contact_callback(void* manifold, void* body0, void* body1) {
    g_contacts_dispatched.fetch_add(1);
    g_last_contact_body0 = body0;
    g_last_contact_body1 = body1;
    const auto* bytes = static_cast<const unsigned char*>(manifold);
    std::memcpy(g_last_contact_point, bytes + 0x20, 3 * sizeof(float));
    std::memcpy(g_last_contact_normal, bytes + 0x40, 3 * sizeof(float));
    int lifetime = 0;
    std::memcpy(&lifetime, bytes + 0x98, sizeof(lifetime));
    g_last_contact_lifetime = lifetime;
    return false;
}

void build_refresh_code() {
    constexpr std::size_t offset = 0x40;
    unsigned char* p = g_refresh_code + offset;
    const std::uint8_t prefix[3] = {0x48, 0x8B, 0x05};
    std::memcpy(p, prefix, sizeof(prefix));
    const std::intptr_t next = reinterpret_cast<std::intptr_t>(p + 7);
    const std::intptr_t target = reinterpret_cast<std::intptr_t>(&g_contact_callback_slot);
    const std::int32_t disp = static_cast<std::int32_t>(target - next);
    std::memcpy(p + 3, &disp, sizeof(disp));
    p[7] = 0x48;
    p[8] = 0x85;
    p[9] = 0xC0;
    p[10] = 0x74;
    p[11] = 0x10;
    const std::uint8_t suffix[8] = {0x49, 0x8B, 0x94, 0x24, 0x10, 0x03, 0x00, 0x00};
    std::memcpy(p + 12, suffix, sizeof(suffix));
}

// ---- fake Bullet world/objects using BulletLayout offsets ------------------
struct FakeWorld {
    std::vector<std::unique_ptr<std::uint8_t[]>> blocks;
    std::uint8_t* world = nullptr;
    std::uint8_t* broadphase = nullptr;
    void** vtable = nullptr;
    void** bp_vtable = nullptr;
    std::vector<void*> objects;
    std::vector<void*> bodies;
    std::vector<void*> shapes;
    std::vector<void*> proxies;

    std::uint8_t* alloc(std::size_t size) {
        auto block = std::make_unique<std::uint8_t[]>(size);
        std::memset(block.get(), 0, size);
        std::uint8_t* ptr = block.get();
        blocks.push_back(std::move(block));
        return ptr;
    }

    void init() {
        world = alloc(0x200);
        broadphase = alloc(0x100);
        vtable = reinterpret_cast<void**>(alloc(48 * sizeof(void*)));
        bp_vtable = reinterpret_cast<void**>(alloc(16 * sizeof(void*)));
        vtable[0] = reinterpret_cast<void*>(&fake_world_dtor_complete);
        vtable[1] = reinterpret_cast<void*>(&fake_world_dtor_deleting);
        vtable[8] = reinterpret_cast<void*>(&fake_ray_original);
        vtable[13] = reinterpret_cast<void*>(&fake_step_simulation);
        vtable[20] = reinterpret_cast<void*>(&fake_world_sync);
        bp_vtable[6] = reinterpret_cast<void*>(&fake_bp_ray_original);
        bp_vtable[7] = reinterpret_cast<void*>(&fake_aabb_original);
        objects.reserve(64);
        store_at<void*>(world, 0, vtable);
        store_at<void*>(world, bb::world::kCollisionObjectsData, objects.data());
        store_at<std::int32_t>(world, bb::world::kCollisionObjectsSize, 0);
        store_at<std::int32_t>(world, bb::world::kConstraintsSize, 0);
        store_at<void*>(world, bb::world::kBroadphase, broadphase);
        const float gravity[3] = {0.0f, -10.0f, 0.0f};
        bb::write_vec3(world, bb::world::kGravity, gravity);
        store_at<void*>(broadphase, 0, bp_vtable);
    }

    void configure_plane_shape(std::uint8_t* shape) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_STATIC_PLANE);
        const float normal[3] = {0.0f, 1.0f, 0.0f};
        bb::write_vec3(shape, bb::shape::kPlaneNormal, normal);
        store_at<float>(shape, bb::shape::kPlaneConstant, 0.0f);
    }

    void configure_box_shape(std::uint8_t* shape, float hx, float hy, float hz) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_BOX);
        const float scale[3] = {1.0f, 1.0f, 1.0f};
        bb::write_vec3(shape, bb::shape::kLocalScaling, scale);
        const float dims[3] = {hx - 0.04f, hy - 0.04f, hz - 0.04f};
        bb::write_vec3(shape, bb::shape::kImplicitDimensions, dims);
        store_at<float>(shape, bb::shape::kCollisionMargin, 0.04f);
    }

    void configure_sphere_shape(std::uint8_t* shape, float radius) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_SPHERE);
        const float scale[3] = {1.0f, 1.0f, 1.0f};
        bb::write_vec3(shape, bb::shape::kLocalScaling, scale);
        store_at<float>(shape, bb::shape::kImplicitDimensions, radius);
        store_at<float>(shape, bb::shape::kCollisionMargin, radius);
    }

    void configure_compound_shape(std::uint8_t* shape, int children) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_COMPOUND);
        store_at<std::int32_t>(shape, bb::shape::kCompoundChildrenSize, children);
    }

    void* add_body(std::uint8_t* shape, float x, float y, float z, float mass,
                   unsigned short group, unsigned short mask, bool lock_rotation = true) {
        std::uint8_t* body = alloc(0x300);
        std::uint8_t* proxy = alloc(0x40);
        store_at<void*>(proxy, 0, body);
        store_at<std::int16_t>(proxy, bb::proxy::kCollisionFilterGroup,
                               static_cast<std::int16_t>(group));
        store_at<std::int16_t>(proxy, bb::proxy::kCollisionFilterMask,
                               static_cast<std::int16_t>(mask));
        store_at<void*>(body, bb::object::kBroadphaseHandle, proxy);
        store_at<void*>(body, bb::object::kCollisionShape, shape);
        store_at<std::uint32_t>(body, bb::object::kInternalType, bb::CO_RIGID_BODY);
        const int flags = mass > 0.0f ? 0 : bb::CF_STATIC_OBJECT;
        store_at<std::int32_t>(body, bb::object::kCollisionFlags, flags);
        store_at<std::uint32_t>(body, bb::object::kActivationState, bb::ACTIVE_TAG);
        store_at<float>(body, bb::object::kFriction, 0.5f);
        store_at<float>(body, bb::object::kRestitution, 0.0f);
        write_position(body, x, y, z);
        const float inv_mass = mass > 0.0f ? 1.0f / mass : 0.0f;
        store_at<float>(body, bb::rigidbody::kInverseMass, inv_mass);
        store_at<float>(body, bb::rigidbody::kLinearDamping, 0.0f);
        store_at<float>(body, bb::rigidbody::kAngularDamping, 0.0f);
        store_at<float>(body, bb::rigidbody::kGravity, 0.0f);
        store_at<float>(body, bb::rigidbody::kGravity + 4, -10.0f * mass);
        store_at<float>(body, bb::rigidbody::kAngularFactor, lock_rotation ? 0.0f : 1.0f);
        store_at<float>(body, bb::rigidbody::kAngularFactor + 4, lock_rotation ? 0.0f : 1.0f);
        store_at<float>(body, bb::rigidbody::kAngularFactor + 8, lock_rotation ? 0.0f : 1.0f);
        objects.push_back(body);
        store_at<std::int32_t>(world, bb::world::kCollisionObjectsSize,
                               static_cast<std::int32_t>(objects.size()));
        store_at<void*>(world, bb::world::kCollisionObjectsData, objects.data());
        bodies.push_back(body);
        shapes.push_back(shape);
        proxies.push_back(proxy);
        return body;
    }

    std::uint8_t* new_shape() { return alloc(0x80); }
};

using StepFn = int (*)(void*, float, int, float);
using RayFn = void (*)(void*, const void*, const void*, void*);
using AabbFn = void (*)(void*, const void*, const void*, void*);
using DtorFn = void (*)(void*);

void** world_clone_vtable(const FakeWorld& w) {
    return reinterpret_cast<void**>(load_at<void*>(w.world, 0));
}

// ---- fake RayResultCallback / btBroadphaseAabbCallback ABI -----------------
struct FakeRayCallback {
    void** vtable;
    float closest_hit_fraction;
    const void* collision_object;
    short collision_filter_group;
    short collision_filter_mask;
    unsigned int flags;
    int needs_calls;
    int add_calls;
    void* hit_body;
    float hit_fraction;
    float hit_normal[3];

    explicit FakeRayCallback() : FakeRayCallback(1, static_cast<short>(0xffff)) {}
    FakeRayCallback(short group, short mask)
            : vtable(nullptr),
              closest_hit_fraction(1.0f),
              collision_object(nullptr),
              collision_filter_group(group),
              collision_filter_mask(mask),
              flags(0),
              needs_calls(0),
              add_calls(0),
              hit_body(nullptr),
              hit_fraction(0.0f),
              hit_normal{0, 0, 0} {}
};

bool fake_ray_needs_collision(const void* self, void* proxy) {
    auto* cb = const_cast<FakeRayCallback*>(static_cast<const FakeRayCallback*>(self));
    ++cb->needs_calls;
    return proxy != nullptr;
}

float fake_ray_add_result(void* self, void* local, bool) {
    auto* cb = static_cast<FakeRayCallback*>(self);
    ++cb->add_calls;
    const auto* bytes = static_cast<const unsigned char*>(local);
    std::memcpy(&cb->hit_body, bytes, sizeof(void*));
    std::memcpy(cb->hit_normal, bytes + 0x10, 3 * sizeof(float));
    std::memcpy(&cb->hit_fraction, bytes + 0x20, sizeof(float));
    return cb->hit_fraction;
}

void fake_ray_dtor0(void*) {}
void fake_ray_dtor1(void*) {}
void* g_ray_callback_vtable[4] = {
        reinterpret_cast<void*>(&fake_ray_dtor0),
        reinterpret_cast<void*>(&fake_ray_dtor1),
        reinterpret_cast<void*>(&fake_ray_needs_collision),
        reinterpret_cast<void*>(&fake_ray_add_result),
};

struct FakeAabbCallback {
    void** vtable;
    std::vector<void*> proxies;
    explicit FakeAabbCallback() : vtable(g_aabb_vtable) {}
    static void* g_aabb_vtable[3];
};

bool fake_aabb_process(const void* self, void* proxy) {
    auto* cb = const_cast<FakeAabbCallback*>(static_cast<const FakeAabbCallback*>(self));
    void* client = nullptr;
    std::memcpy(&client, proxy, sizeof(client));
    cb->proxies.push_back(client != nullptr ? client : proxy);
    return true;
}

void fake_aabb_dtor0(void*) {}
void fake_aabb_dtor1(void*) {}
void* FakeAabbCallback::g_aabb_vtable[3] = {
        reinterpret_cast<void*>(&fake_aabb_dtor0),
        reinterpret_cast<void*>(&fake_aabb_dtor1),
        reinterpret_cast<void*>(&fake_aabb_process),
};

// ---- log capture -----------------------------------------------------------
std::vector<std::string> g_logs;
void capture_log(void*, int, const char* message) {
    if (message) g_logs.emplace_back(message);
}
bool any_log_contains(const char* needle) {
    for (const auto& line : g_logs)
        if (line.find(needle) != std::string::npos) return true;
    return false;
}

// ---- adapter-level test ----------------------------------------------------
void test_adapter() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);
    if (!api) return;
    CHECK(api->version == DJ_ABI_VERSION);
    CHECK(api->size >= sizeof(DJApi));
    CHECK(api->ray_test != nullptr && api->aabb_test != nullptr);
    CHECK(dj_get_api(0) == nullptr);

    DJConfig config{};
    config.capacity = 64;
    config.threads = 1;
    config.gravity = {0.0f, -10.0f, 0.0f};
    void* world = api->create(&config);
    CHECK(world != nullptr);
    if (!world) return;

    DJCommand create[2]{};
    create[0].op = DJ_CREATE;
    create[0].body.motion.handle = {1, 1};
    create[0].body.motion.rotation = {0, 0, 0, 1};
    create[0].body.shape = DJ_PLANE;
    create[0].body.group = 2;
    create[0].body.mask = 0xffff;
    create[1].op = DJ_CREATE;
    create[1].body.motion.handle = {2, 1};
    create[1].body.motion.position = {0.0f, 3.0f, 0.0f};
    create[1].body.motion.rotation = {0, 0, 0, 1};
    create[1].body.motion.active = 1;
    create[1].body.shape = DJ_SPHERE;
    create[1].body.radius = 0.5f;
    create[1].body.mass = 1.0f;
    create[1].body.lock_rotation = 1;
    create[1].body.group = 1;
    create[1].body.mask = 0xffff;

    DJOutput out{};
    int rc = api->step(world, create, 2, 1.0f / 60.0f, 1, &out);
    CHECK(rc == DJ_OK);
    api->release(world);
    bool saw_contacts = false;
    bool fell = false;
    float last_y = 3.0f;
    for (int i = 0; i < 120; ++i) {
        rc = api->step(world, nullptr, 0, 1.0f / 60.0f, 1, &out);
        if (rc != DJ_OK) {
            CHECK(false);
            break;
        }
        for (uint32_t m = 0; m < out.motion_count; ++m) {
            if (out.motions[m].handle.slot == 2) {
                last_y = out.motions[m].position.y;
                if (last_y < 2.0f) fell = true;
            }
        }
        if (out.contact_count > 0) saw_contacts = true;
        api->release(world);
    }
    CHECK(fell);
    CHECK(last_y > 0.1f && last_y < 0.8f);
    CHECK(saw_contacts);

    DJRayHit hit{};
    uint32_t hit_count = 0;
    rc = api->ray_test(world, {0.0f, 5.0f, 0.0f}, {0.0f, -1.0f, 0.0f}, 1, 0xffff,
                       &hit, 1, &hit_count);
    CHECK(rc == DJ_OK && hit_count == 1);
    CHECK(hit.handle.slot == 2);
    CHECK(hit.fraction > 0.0f && hit.fraction < 1.0f);

    DJHandle handles[8]{};
    uint32_t handle_count = 0;
    rc = api->aabb_test(world, {-1.0f, 0.0f, -1.0f}, {1.0f, 2.0f, 1.0f}, 0, 0,
                        handles, 8, &handle_count);
    CHECK(rc == DJ_OK && handle_count >= 1);
    bool found_sphere = false;
    for (uint32_t i = 0; i < handle_count; ++i)
        if (handles[i].slot == 2) found_sphere = true;
    CHECK(found_sphere);

    // Multi-world independence: a second world with its own sphere.
    void* world2 = api->create(&config);
    CHECK(world2 != nullptr);
    DJCommand one{};
    one.op = DJ_CREATE;
    one.body.motion.handle = {7, 1};
    one.body.motion.position = {5.0f, 2.0f, 0.0f};
    one.body.motion.rotation = {0, 0, 0, 1};
    one.body.motion.active = 1;
    one.body.shape = DJ_SPHERE;
    one.body.radius = 0.5f;
    one.body.mass = 1.0f;
    one.body.group = one.body.mask = 1;
    DJOutput out2{};
    CHECK(api->step(world2, &one, 1, 1.0f / 60.0f, 1, &out2) == DJ_OK);
    CHECK(out2.motion_count == 1);
    api->release(world2);
    DJOutput out1{};
    CHECK(api->step(world, nullptr, 0, 1.0f / 60.0f, 1, &out1) == DJ_OK);
    api->release(world);
    api->destroy(world2);
    api->destroy(world);
}

// ---- bridge + engine integration test --------------------------------------
void test_bridge_and_engine() {
    build_refresh_code();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    g_original_steps = 0;
    g_original_dtor_complete = 0;
    g_original_dtor_deleting = 0;
    g_original_rays = 0;
    g_original_bp_rays = 0;
    g_original_aabbs = 0;
    g_original_sync = 0;
    g_contacts_dispatched = 0;
    g_logs.clear();

    physics_jolt::Anchors anchors;
    anchors.step_simulation = reinterpret_cast<void*>(&fake_step_simulation);
    anchors.refresh_contact_points = g_refresh_code;
    Bridge bridge(anchors);
    CHECK(reinterpret_cast<const void*>(&g_contact_callback_slot) ==
          bridge.contact_callback_slot());
    CHECK(bridge.HasContactCallback());
    CHECK(bridge.IsPhysicsWorld(nullptr) == false);

    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);
    physics_jolt_plugin::Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    engine.options.log_every = 1000;
    // Missing backend: init refuses, no hook installed, native Bullet intact.
    CHECK(!engine.Initialize(&bridge, nullptr));
    CHECK(!bridge.Installed());
    {
        FakeWorld probe;
        probe.init();
        int out_steps = 0;
        CHECK(engine.StepWorld(probe.world, 1.0f / 60.0f, 1, 1.0f / 60.0f, &out_steps) == 0);
        CHECK(g_original_steps.load() == 0);
    }
    // Provider init refusal when the step anchor is missing.
    {
        Bridge broken(physics_jolt::Anchors{});
        physics_jolt_plugin::Engine broken_engine;
        CHECK(!broken_engine.Initialize(&broken, api));
        CHECK(!broken.Installed());
    }

    CHECK(engine.Initialize(&bridge, api));
    CHECK(bridge.Installed());
    CHECK(engine.Started());
    CHECK(any_log_contains("[physics_jolt] installed"));

    FakeWorld w1;
    w1.init();
    std::uint8_t* plane_shape = w1.new_shape();
    w1.configure_plane_shape(plane_shape);
    void* plane_body = w1.add_body(plane_shape, 0.0f, 0.0f, 0.0f, 0.0f, 2, 0xffff);
    std::uint8_t* sphere_shape = w1.new_shape();
    w1.configure_sphere_shape(sphere_shape, 0.5f);
    void* sphere_body = w1.add_body(sphere_shape, 0.0f, 3.0f, 0.0f, 1.0f, 1, 0xffff);

    CHECK(bridge.IsPhysicsWorld(w1.world));
    CHECK(bridge.WorldBodyCount(w1.world) == 2);
    float gravity[3]{};
    CHECK(bridge.WorldGravity(w1.world, gravity));
    CHECK(std::fabs(gravity[1] + 10.0f) < 1.0e-5f);
    PhysicsJoltSdk::BodyInfo sphere_info{};
    CHECK(bridge.WorldBody(w1.world, 1, &sphere_info));
    CHECK(sphere_info.body == sphere_body);
    CHECK(sphere_info.dynamic == 1);
    CHECK(sphere_info.shape.kind == PhysicsJoltSdk::ShapeKind::Sphere);
    CHECK(std::fabs(sphere_info.shape.radius - 0.5f) < 1.0e-4f);

    auto step_world = [&](FakeWorld& w, float dt, int max_steps, float fixed) {
        auto** vtable = world_clone_vtable(w);
        auto step = reinterpret_cast<StepFn>(vtable[13]);
        return step(w.world, dt, max_steps, fixed);
    };

    for (int i = 0; i < 120; ++i) {
        CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    }
    CHECK(g_original_steps.load() == 0); // Jolt handled every step; no dual stepping
    CHECK(engine.stats().worlds_registered == 1);
    CHECK(engine.stats().steps == 120);
    CHECK(engine.stats().substeps == 120);
    CHECK(engine.stats().bodies_created == 2);
    CHECK(engine.stats().body_writes > 0);
    CHECK(g_original_sync.load() >= 120);
    CHECK(read_position_y(sphere_body) < 1.0f);
    CHECK(read_position_y(plane_body) == 0.0f);
    CHECK(engine.stats().contacts > 0);
    CHECK(g_contacts_dispatched.load() > 0);
    CHECK(g_last_contact_body0 != nullptr && g_last_contact_body1 != nullptr);
    CHECK(std::isfinite(g_last_contact_point[1]));
    CHECK(std::isfinite(g_last_contact_normal[1]));
    CHECK(g_last_contact_lifetime == 1);
    // Bullet forces are cleared after each takeover step.
    CHECK(bb::load_f32(sphere_body, bb::rigidbody::kTotalForce) == 0.0f);
    CHECK(bb::load_f32(sphere_body, bb::rigidbody::kTotalForce + 4) == 0.0f);

    // World rayTest is routed through Jolt and the real callback ABI.
    FakeRayCallback ray_cb;
    ray_cb.vtable = g_ray_callback_vtable;
    auto** clone_vtable = world_clone_vtable(w1);
    auto ray_fn = reinterpret_cast<RayFn>(clone_vtable[bb::world_vtable::kRayTest]);
    const float ray_from[4] = {0.0f, 5.0f, 0.0f, 0.0f};
    const float ray_to[4] = {0.0f, -1.0f, 0.0f, 0.0f};
    const auto before_ray_original = g_original_rays.load();
    ray_fn(w1.world, ray_from, ray_to, &ray_cb);
    CHECK(g_original_rays.load() == before_ray_original);
    CHECK(engine.stats().ray_queries == 1);
    CHECK(engine.stats().ray_hits == 1);
    CHECK(ray_cb.add_calls == 1);
    CHECK(ray_cb.hit_body == sphere_body);
    CHECK(ray_cb.hit_fraction > 0.0f && ray_cb.hit_fraction < 1.0f);
    CHECK(ray_cb.needs_calls >= 1);

    // Broadphase aabbTest is routed through the cloned broadphase vtable.
    FakeAabbCallback aabb_cb;
    auto* bp_clone = reinterpret_cast<void**>(load_at<void*>(w1.broadphase, 0));
    auto aabb_fn = reinterpret_cast<AabbFn>(bp_clone[bb::broadphase_vtable::kAabbTest]);
    const float aabb_min[4] = {-1.0f, 0.0f, -1.0f, 0.0f};
    const float aabb_max[4] = {1.0f, 2.0f, 1.0f, 0.0f};
    const auto before_aabb_original = g_original_aabbs.load();
    aabb_fn(w1.broadphase, aabb_min, aabb_max, &aabb_cb);
    CHECK(g_original_aabbs.load() == before_aabb_original);
    CHECK(engine.stats().aabb_queries == 1);
    CHECK(engine.stats().aabb_hits >= 1);
    CHECK(std::find(aabb_cb.proxies.begin(), aabb_cb.proxies.end(), sphere_body) !=
          aabb_cb.proxies.end());

    // Second world: independent state and clean destroy notification.
    FakeWorld w2;
    w2.init();
    std::uint8_t* box_shape = w2.new_shape();
    w2.configure_box_shape(box_shape, 1.0f, 1.0f, 1.0f);
    void* box_body = w2.add_body(box_shape, 4.0f, 4.0f, 0.0f, 2.0f, 1, 0xffff, false);
    for (int i = 0; i < 10; ++i)
        CHECK(step_world(w2, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(engine.stats().worlds_registered == 2);
    CHECK(engine.stats().steps == 130);
    CHECK(read_position_y(box_body) < 4.0f);
    auto** w2_vtable = world_clone_vtable(w2);
    auto w2_dtor = reinterpret_cast<DtorFn>(w2_vtable[1]);
    const auto before_dtor = g_original_dtor_deleting.load();
    w2_dtor(w2.world);
    CHECK(g_original_dtor_deleting.load() == before_dtor + 1);
    CHECK(engine.stats().worlds_destroyed == 1);
    CHECK(any_log_contains("world destroyed"));
    // World 1 keeps stepping after world 2 was destroyed.
    CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);

    // Unsupported world (compound shape) refuses cleanly before any vtable
    // clone is installed: native Bullet steps and no query hook is active.
    FakeWorld refused;
    refused.init();
    std::uint8_t* compound_shape = refused.new_shape();
    refused.configure_compound_shape(compound_shape, 2);
    refused.add_body(compound_shape, 0.0f, 1.0f, 0.0f, 1.0f, 1, 0xffff);
    const auto before_refused_step = g_original_steps.load();
    CHECK(step_world(refused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_refused_step + 1);
    CHECK(load_at<void*>(refused.world, 0) == static_cast<void*>(refused.vtable));
    CHECK(engine.stats().worlds_refused >= 1);
    CHECK(any_log_contains("world refused"));
    FakeRayCallback refused_ray;
    refused_ray.vtable = g_ray_callback_vtable;
    auto** refused_vtable = world_clone_vtable(refused);
    auto refused_ray_fn = reinterpret_cast<RayFn>(refused_vtable[bb::world_vtable::kRayTest]);
    const auto before_refused_ray = g_original_rays.load();
    refused_ray_fn(refused.world, ray_from, ray_to, &refused_ray);
    CHECK(g_original_rays.load() == before_refused_ray + 1);
    CHECK(refused_ray.add_calls == 0);

    // Post-takeover failure: after Jolt handled a step, an unsupported body is
    // added; the engine must fall back, restore the original vtable and keep
    // using native Bullet without leaving query/dtor hooks behind.
    FakeWorld post_fail;
    post_fail.init();
    std::uint8_t* pf_plane_shape = post_fail.new_shape();
    post_fail.configure_plane_shape(pf_plane_shape);
    post_fail.add_body(pf_plane_shape, 0.0f, 0.0f, 0.0f, 0.0f, 2, 0xffff);
    CHECK(step_world(post_fail, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(world_clone_vtable(post_fail) != static_cast<void**>(post_fail.vtable));
    std::uint8_t* pf_compound = post_fail.new_shape();
    post_fail.configure_compound_shape(pf_compound, 2);
    post_fail.add_body(pf_compound, 0.0f, 1.0f, 0.0f, 1.0f, 1, 0xffff);
    const auto before_fail_step = g_original_steps.load();
    CHECK(step_world(post_fail, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_fail_step + 1);
    CHECK(load_at<void*>(post_fail.world, 0) == static_cast<void*>(post_fail.vtable));
    CHECK(any_log_contains("world unsupported after takeover"));
    const auto before_after_fail = g_original_steps.load();
    CHECK(step_world(post_fail, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_after_fail + 1);

    // Dynamic triangle-mesh colliders (boat collision templates) are skipped
    // instead of failing the world; the remaining plane world stays on Jolt.
    FakeWorld skipped_terrain;
    skipped_terrain.init();
    std::uint8_t* st_plane = skipped_terrain.new_shape();
    skipped_terrain.configure_plane_shape(st_plane);
    skipped_terrain.add_body(st_plane, 0.0f, 0.0f, 0.0f, 0.0f, 2, 0xffff);
    std::uint8_t* st_mesh = skipped_terrain.new_shape();
    store_at<std::int32_t>(st_mesh, bb::shape::kShapeType, bb::SHAPE_TRIANGLE_MESH);
    skipped_terrain.add_body(st_mesh, 0.0f, 2.0f, 0.0f, 1.0f, 1, 0xffff);
    const auto before_skip_step = g_original_steps.load();
    CHECK(step_world(skipped_terrain, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_skip_step);
    CHECK(any_log_contains("skipping dynamic triangle-mesh"));

    // Shutdown restores vptrs and reverts the step detour; native Bullet resumes.
    engine.Shutdown();
    CHECK(!bridge.Installed());
    CHECK(!engine.Started());
    CHECK(load_at<void*>(w1.world, 0) == static_cast<void*>(w1.vtable));
    CHECK(load_at<void*>(w1.broadphase, 0) == static_cast<void*>(w1.bp_vtable));
    const auto before_after_shutdown = g_original_steps.load();
    CHECK(fake_step_simulation(w1.world, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_after_shutdown + 1);
    CHECK(any_log_contains("[physics_jolt] shutdown"));
}

// ---- absent/disabled world behavior and failure boundaries -----------------
void test_failure_boundaries() {
    g_original_steps = 0;
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);

    // Plugin absent/disabled: no provider installed, native step runs.
    {
        FakeWorld w;
        w.init();
        auto** vtable = reinterpret_cast<void**>(load_at<void*>(w.world, 0));
        auto step = reinterpret_cast<StepFn>(vtable[13]);
        CHECK(step(w.world, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == 1);
    }
    // Missing backend (null API): engine init refuses before installation.
    {
        build_refresh_code();
        Bridge bridge({reinterpret_cast<void*>(&fake_step_simulation), g_refresh_code});
        physics_jolt_plugin::Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(!engine.Initialize(&bridge, nullptr));
        CHECK(!bridge.Installed());
        CHECK(any_log_contains("backend"));
        FakeWorld w;
        w.init();
        auto** vtable = world_clone_vtable(w);
        auto step = reinterpret_cast<StepFn>(vtable[13]);
        const auto before = g_original_steps.load();
        CHECK(step(w.world, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);
    }
    // Null provider contract: refused cleanly.
    {
        physics_jolt_plugin::Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(!engine.Initialize(nullptr, api));
        CHECK(!engine.Started());
    }
    // Contact callback absent: provider still succeeds, DispatchContact no-op.
    {
        g_contact_callback_slot = nullptr;
        Bridge bridge({reinterpret_cast<void*>(&fake_step_simulation), nullptr});
        CHECK(bridge.contact_callback_slot() == nullptr);
        CHECK(!bridge.HasContactCallback());
        bridge.DispatchContact(nullptr, nullptr, nullptr, nullptr, 0.0f);
    }
}

} // namespace

int main() {
    gum_init_embedded();
    test_adapter();
    test_bridge_and_engine();
    test_failure_boundaries();
    if (g_failures == 0) {
        std::printf("physics_jolt bridge + engine tests passed\n");
        return 0;
    }
    for (const auto& line : g_logs) std::fprintf(stderr, "log: %s\n", line.c_str());
    std::fprintf(stderr, "%d physics_jolt check(s) failed\n", g_failures);
    return 1;
}
