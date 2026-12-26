// Offline integration tests for the Jolt/Bullet bridge provider and the
// business Jolt engine. Exercises the real Gum detour, platform-cloned vtables
// (Itanium on Linux, MSVC on Windows), real dj_backend, callback ABI, lifecycle
// guards, transactional fallback, compound/boat/terrain geometry, query
// semantics and failure boundaries.

#include "PhysicsJoltSdk.hpp"
#include "Bridge.hpp"
#include "PhysicsJoltEngine.hpp"
#include "BulletLayout.hpp"
#include "BackendLoader.hpp"
#include "backend_api.h"

#include <frida-gum.h>
#include "util/PathText.hpp"

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#  include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <typeinfo>
#include <unordered_set>
#include <vector>

namespace {

namespace bb = physics_jolt::bullet;
using physics_jolt::Bridge;
using physics_jolt_plugin::Engine;
struct FakeWorld;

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

float read_position_x(const void* body) {
    return bb::load_f32(body, bb::object::kWorldTransform + 0x30);
}

float read_position_y(const void* body) {
    return bb::load_f32(body, bb::object::kWorldTransform + 0x34);
}

float read_total_force_x(const void* body) {
    return bb::load_f32(body, bb::rigidbody::kTotalForce);
}

void set_total_force(void* body, float x, float y, float z) {
    const float force[3] = {x, y, z};
    bb::write_vec3(body, bb::rigidbody::kTotalForce, force);
}

void set_linear_velocity(void* body, float x, float y, float z) {
    const float velocity[3] = {x, y, z};
    bb::write_vec3(body, bb::rigidbody::kLinearVelocity, velocity);
}

// ---- fake original game entry points (hooked by the provider) --------------
std::atomic<int> g_original_steps{0};
std::atomic<int> g_original_dtor_complete{0};
std::atomic<int> g_original_dtor_deleting{0};
std::atomic<int> g_original_rays{0};
std::atomic<int> g_original_bp_rays{0};
std::atomic<int> g_original_aabbs{0};
std::atomic<int> g_original_sync{0};
std::atomic<bool> g_dtor_delete_world{false};
std::atomic<int> g_dtor_vtable_restored{0};
void** g_dtor_expected_world_vtable = nullptr;
std::atomic<bool> g_dtor_gate_enabled{false};
std::mutex g_dtor_gate_mutex;
std::condition_variable g_dtor_gate_cv;
bool g_dtor_gate_entered = false;
bool g_dtor_gate_release = false;
std::atomic<bool> g_destroy_gate_enabled{false};
std::mutex g_destroy_gate_mutex;
std::condition_variable g_destroy_gate_cv;
bool g_destroy_gate_entered = false;
bool g_destroy_gate_release = false;
std::atomic<int> g_gated_destroy_calls{0};
const DJApi* g_destroy_gate_real_api = nullptr;

#if defined(_MSC_VER)
__declspec(noinline) int fake_step_simulation(void*, float, int max_substeps, float) {
    // Fast replacement writes a full redirect over the prologue; keep enough
    // relocatable entry bytes, as the real stepSimulation anchor has.
    __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop();
    __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop();
    g_original_steps.fetch_add(1);
    return max_substeps;
}
#else
__attribute__((noinline)) int fake_step_simulation(void*, float, int max_substeps, float) {
    asm volatile(".rept 16\n nop\n .endr\n" ::: "memory");
    g_original_steps.fetch_add(1);
    return max_substeps;
}
#endif

void gate_fake_dtor() {
    if (!g_dtor_gate_enabled.load()) return;
    std::unique_lock lock(g_dtor_gate_mutex);
    g_dtor_gate_entered = true;
    g_dtor_gate_cv.notify_all();
    g_dtor_gate_cv.wait(lock, [] { return g_dtor_gate_release; });
}

void note_dtor_vtable(void* self) {
    if (g_dtor_expected_world_vtable &&
        load_at<void*>(self, 0) == static_cast<void*>(g_dtor_expected_world_vtable))
        g_dtor_vtable_restored.fetch_add(1);
}

#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
void* fake_world_dtor_scalar(void* self, unsigned int flags) {
    gate_fake_dtor();
    note_dtor_vtable(self);
    if (flags & 1u) {
        g_original_dtor_deleting.fetch_add(1);
        if (g_dtor_delete_world.load()) delete[] static_cast<std::uint8_t*>(self);
    } else {
        g_original_dtor_complete.fetch_add(1);
    }
    return self;
}
#else
void fake_world_dtor_complete(void* self) {
    gate_fake_dtor();
    note_dtor_vtable(self);
    g_original_dtor_complete.fetch_add(1);
    if (g_dtor_delete_world.load()) delete[] static_cast<std::uint8_t*>(self);
}
void fake_world_dtor_deleting(void* self) {
    gate_fake_dtor();
    note_dtor_vtable(self);
    g_original_dtor_deleting.fetch_add(1);
    if (g_dtor_delete_world.load()) delete[] static_cast<std::uint8_t*>(self);
}
#endif

void gated_backend_destroy(void* world) {
    if (g_destroy_gate_enabled.load()) {
        std::unique_lock lock(g_destroy_gate_mutex);
        g_destroy_gate_entered = true;
        g_destroy_gate_cv.notify_all();
        g_destroy_gate_cv.wait(lock, [] { return g_destroy_gate_release; });
    }
    g_gated_destroy_calls.fetch_add(1);
    if (g_destroy_gate_real_api && g_destroy_gate_real_api->destroy)
        g_destroy_gate_real_api->destroy(world);
}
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

using StepFn = int (*)(void*, float, int, float);
using RayFn = void (*)(void*, const void*, const void*, void*);
using AabbFn = void (*)(void*, const void*, const void*, void*);
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
using DtorFn = void* (*)(void*, unsigned int);
void* call_world_dtor(void** table, void* world, bool deleting) {
    auto dtor = reinterpret_cast<DtorFn>(table[bb::world_vtable::kDtor]);
    return dtor ? dtor(world, deleting ? 1u : 0u) : nullptr;
}
#else
using DtorFn = void (*)(void*);
void* call_world_dtor(void** table, void* world, bool deleting) {
    auto dtor = reinterpret_cast<DtorFn>(
            table[deleting ? bb::world_vtable::kDtorDeleting : bb::world_vtable::kDtorComplete]);
    if (dtor) dtor(world);
    return nullptr;
}
#endif

// ---- fake gContactProcessedCallback slot + refreshContactPoints bytes ------
void* g_contact_callback_slot = nullptr;
alignas(16) unsigned char g_refresh_code[0x300]{};
std::atomic<int> g_contacts_dispatched{0};
void* g_last_contact_body0 = nullptr;
void* g_last_contact_body1 = nullptr;
float g_last_contact_point[3] = {0, 0, 0};
float g_last_contact_normal[3] = {0, 0, 0};
int g_last_contact_lifetime = 0;

enum class ContactMode {
    None,
    DestroyWorld,
    DestroyThenQuery,
    ReenterSteps,
    ShutdownEngine,
    UninstallBridge
};
ContactMode g_contact_mode = ContactMode::None;
void* g_contact_world = nullptr;
void* g_contact_other_world = nullptr;
Engine* g_contact_engine = nullptr;
Bridge* g_contact_bridge = nullptr;
std::atomic<int> g_reentrant_calls{0};
std::atomic<int> g_reentrant_return{0};
std::atomic<int> g_reentrant_other_return{0};
std::atomic<int> g_pending_queries_completed{0};
std::atomic<void*> g_contact_dtor_result{nullptr};
std::atomic<bool> g_shutdown_reported_complete{true};

void run_destroy_then_query();

int step_world(FakeWorld& w, float dt, int max_steps, float fixed);
using physics_jolt::Anchors;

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
    const ContactMode mode = g_contact_mode;
    if (mode == ContactMode::DestroyWorld && g_contact_world) {
        g_contact_mode = ContactMode::None;
        auto** table = *reinterpret_cast<void***>(g_contact_world);
        g_contact_dtor_result.store(call_world_dtor(table, g_contact_world, true));
    } else if (mode == ContactMode::DestroyThenQuery) {
        g_contact_mode = ContactMode::None;
        run_destroy_then_query();
    } else if (mode == ContactMode::ReenterSteps && g_contact_world) {
        g_contact_mode = ContactMode::None;
        auto** table = *reinterpret_cast<void***>(g_contact_world);
        auto step = reinterpret_cast<StepFn>(table[bb::world_vtable::kStepSimulation]);
        g_reentrant_return = step(g_contact_world, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        g_reentrant_calls.fetch_add(1);
        if (g_contact_other_world) {
            auto** other = *reinterpret_cast<void***>(g_contact_other_world);
            auto other_step = reinterpret_cast<StepFn>(other[bb::world_vtable::kStepSimulation]);
            g_reentrant_other_return =
                    other_step(g_contact_other_world, 1.0f / 60.0f, 1, 1.0f / 60.0f);
            g_reentrant_calls.fetch_add(1);
        }
    } else if (mode == ContactMode::ShutdownEngine) {
        g_contact_mode = ContactMode::None;
        g_shutdown_reported_complete.store(
                g_contact_engine ? g_contact_engine->Shutdown() : false);
    } else if (mode == ContactMode::UninstallBridge) {
        g_contact_mode = ContactMode::None;
        if (g_contact_bridge) g_contact_bridge->Uninstall();
    }
    return false;
}

void build_refresh_code() {
    std::memset(g_refresh_code, 0, sizeof(g_refresh_code));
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
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
    p[11] = 0x14;
    const std::uint8_t suffix[14] = {
        0x4C, 0x8B, 0x87, 0x18, 0x03, 0x00, 0x00,
        0x48, 0x8B, 0x97, 0x10, 0x03, 0x00, 0x00};
    std::memcpy(p + 12, suffix, sizeof(suffix));
#else
    p[11] = 0x10;
    const std::uint8_t suffix[8] = {0x49, 0x8B, 0x94, 0x24, 0x10, 0x03, 0x00, 0x00};
    std::memcpy(p + 12, suffix, sizeof(suffix));
#endif
}

// ---- fake Bullet world/objects using BulletLayout offsets ------------------
struct RttiProbe {
    virtual ~RttiProbe() = default;
};
struct RttiOther {
    virtual ~RttiOther() = default;
};
const std::type_info* g_fake_typeinfo = &typeid(RttiProbe);
const std::type_info* g_fake_bp_typeinfo = &typeid(RttiProbe);

#if defined(_WIN32)
// MSVC fixture guard: place each fake vtable at the start of a readable page
// whose preceding page is PAGE_NOACCESS. Reading original_vtable[-2] (the
// Itanium offset-to-top slot) faults immediately; Bridge must never do that.
void** alloc_guarded_vtable(std::size_t slots, void*& raw_out) {
    constexpr std::size_t kPage = 4096;
    void* raw = VirtualAlloc(nullptr, kPage * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!raw) return nullptr;
    DWORD old_protect = 0;
    if (!VirtualProtect(raw, kPage, PAGE_NOACCESS, &old_protect)) {
        VirtualFree(raw, 0, MEM_RELEASE);
        return nullptr;
    }
    auto** table = reinterpret_cast<void**>(static_cast<std::uint8_t*>(raw) + kPage);
    std::memset(table, 0, slots * sizeof(void*));
    raw_out = raw;
    return table;
}

// Trailing guard: table ends exactly at the readable page boundary so the
// page immediately after the last slot is PAGE_NOACCESS. Any forward overread
// (for example copying 48 world pointers instead of the verified 44) faults.
// A page cannot simultaneously place guard pages immediately before and after
// a 352-byte table, so the preceding guard fixture above and this trailing
// fixture cover both boundaries.
void** alloc_trailing_guarded_vtable(std::size_t slots, void*& raw_out) {
    constexpr std::size_t kPage = 4096;
    void* raw = VirtualAlloc(nullptr, kPage * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!raw) return nullptr;
    DWORD old_protect = 0;
    if (!VirtualProtect(static_cast<std::uint8_t*>(raw) + kPage, kPage, PAGE_NOACCESS,
                        &old_protect)) {
        VirtualFree(raw, 0, MEM_RELEASE);
        return nullptr;
    }
    auto** table = reinterpret_cast<void**>(
            static_cast<std::uint8_t*>(raw) + kPage - slots * sizeof(void*));
    std::memset(table, 0, slots * sizeof(void*));
    raw_out = raw;
    return table;
}
#endif

struct FakeWorld {
    std::vector<std::uint8_t*> blocks;
#if defined(_WIN32)
    std::vector<void*> guarded_vtables;
#endif
    std::uint8_t* world = nullptr;
    bool owns_world = true;
    std::uint8_t* broadphase = nullptr;
    void** vtable = nullptr;
    void** bp_vtable = nullptr;
    std::vector<void*> objects;
    std::vector<void*> bodies;
    std::vector<void*> shapes;
    std::vector<void*> proxies;
    std::vector<void*> constraints;

    FakeWorld() = default;
    FakeWorld(const FakeWorld&) = delete;
    FakeWorld& operator=(const FakeWorld&) = delete;
    ~FakeWorld() {
        for (std::uint8_t* block : blocks) delete[] block;
#if defined(_WIN32)
        for (void* raw : guarded_vtables) VirtualFree(raw, 0, MEM_RELEASE);
#endif
    }

    std::uint8_t* alloc(std::size_t size) {
        auto* ptr = new std::uint8_t[size]();
        blocks.push_back(ptr);
        return ptr;
    }

    void release_world_ownership() {
        if (!world) return;
        auto it = std::find(blocks.begin(), blocks.end(), world);
        if (it != blocks.end()) blocks.erase(it);
        world = nullptr;
    }

    void init(void* existing_world = nullptr, bool trailing_guard = false) {
        if (existing_world) {
            world = static_cast<std::uint8_t*>(existing_world);
            owns_world = false;
        } else {
            world = alloc(0x200);
        }
        broadphase = alloc(0x100);
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        void* world_vt_raw = nullptr;
        void* bp_vt_raw = nullptr;
        if (trailing_guard) {
            vtable = alloc_trailing_guarded_vtable(
                    bb::world_vtable::kWorldVtableSlots, world_vt_raw);
            bp_vtable = alloc_trailing_guarded_vtable(
                    bb::broadphase_vtable::kBroadphaseVtableSlots, bp_vt_raw);
        } else {
            vtable = alloc_guarded_vtable(bb::world_vtable::kWorldVtableSlots, world_vt_raw);
            bp_vtable = alloc_guarded_vtable(
                    bb::broadphase_vtable::kBroadphaseVtableSlots, bp_vt_raw);
        }
        guarded_vtables.push_back(world_vt_raw);
        guarded_vtables.push_back(bp_vt_raw);
        if (!vtable || !bp_vtable) std::abort();
        vtable[bb::world_vtable::kDtor] = reinterpret_cast<void*>(&fake_world_dtor_scalar);
#else
        void** vt_base = reinterpret_cast<void**>(
                alloc((bb::world_vtable::kWorldVtableSlots + 2) * sizeof(void*)));
        vtable = vt_base + 2;
        vtable[-2] = nullptr;
        vtable[-1] = const_cast<std::type_info*>(g_fake_typeinfo);
        void** bp_base = reinterpret_cast<void**>(
                alloc((bb::broadphase_vtable::kBroadphaseVtableSlots + 2) * sizeof(void*)));
        bp_vtable = bp_base + 2;
        bp_vtable[-2] = nullptr;
        bp_vtable[-1] = const_cast<std::type_info*>(g_fake_bp_typeinfo);
        for (std::size_t i = 0; i < bb::world_vtable::kWorldVtableSlots; ++i)
            vtable[i] = nullptr;
        for (std::size_t i = 0; i < bb::broadphase_vtable::kBroadphaseVtableSlots; ++i)
            bp_vtable[i] = nullptr;
        vtable[bb::world_vtable::kDtorComplete] =
                reinterpret_cast<void*>(&fake_world_dtor_complete);
        vtable[bb::world_vtable::kDtorDeleting] =
                reinterpret_cast<void*>(&fake_world_dtor_deleting);
#endif
        vtable[bb::world_vtable::kRayTest] = reinterpret_cast<void*>(&fake_ray_original);
        vtable[bb::world_vtable::kStepSimulation] =
                reinterpret_cast<void*>(&fake_step_simulation);
        vtable[bb::world_vtable::kSynchronizeMotionStates] =
                reinterpret_cast<void*>(&fake_world_sync);
        bp_vtable[bb::broadphase_vtable::kRayTest] =
                reinterpret_cast<void*>(&fake_bp_ray_original);
        bp_vtable[bb::broadphase_vtable::kAabbTest] =
                reinterpret_cast<void*>(&fake_aabb_original);
        objects.reserve(64);
        store_at<void*>(world, 0, vtable);
        store_at<void*>(world, bb::world::kCollisionObjectsData, objects.data());
        store_at<std::int32_t>(world, bb::world::kCollisionObjectsSize, 0);
        store_at<std::int32_t>(world, bb::world::kConstraintsSize, 0);
        store_at<void*>(world, bb::world::kConstraints + 0x10, constraints.data());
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

    void configure_capsule_shape(std::uint8_t* shape, float radius, float half_height) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_CAPSULE);
        const float scale[3] = {1.0f, 1.0f, 1.0f};
        bb::write_vec3(shape, bb::shape::kLocalScaling, scale);
        float dims[3] = {radius, half_height, radius};
        bb::write_vec3(shape, bb::shape::kImplicitDimensions, dims);
        store_at<std::int32_t>(shape, bb::shape::kUpAxis, 1);
        store_at<float>(shape, bb::shape::kCollisionMargin, radius);
    }

    void configure_cylinder_shape(std::uint8_t* shape, float radius, float half_height) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_CYLINDER);
        const float scale[3] = {1.0f, 1.0f, 1.0f};
        bb::write_vec3(shape, bb::shape::kLocalScaling, scale);
        const float margin = 0.04f;
        float dims[3] = {radius - margin, half_height - margin, radius - margin};
        bb::write_vec3(shape, bb::shape::kImplicitDimensions, dims);
        store_at<std::int32_t>(shape, bb::shape::kUpAxis, 1);
        store_at<float>(shape, bb::shape::kCollisionMargin, margin);
    }

    void configure_compound_shape(std::uint8_t* shape, int children) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_COMPOUND);
        store_at<std::int32_t>(shape, bb::shape::kCompoundChildrenSize, children);
    }

    void configure_single_child_compound(std::uint8_t* parent, std::uint8_t* child_shape,
                                         float ox, float oy, float oz, bool rotated = false) {
        std::uint8_t* child = alloc(bb::shape::kCompoundChildSize);
        store_at<void*>(child, bb::shape::kCompoundChildShape, child_shape);
        const float origin[3] = {ox, oy, oz};
        bb::write_identity_transform(child, bb::shape::kCompoundChildTransform, origin);
        if (rotated) {
            // 90 degrees around Z: [0 -1 0; 1 0 0; 0 0 1].
            store_at<float>(child, 0, 0.0f);
            store_at<float>(child, 4, -1.0f);
            store_at<float>(child, 8, 0.0f);
            store_at<float>(child, 16, 1.0f);
            store_at<float>(child, 20, 0.0f);
            store_at<float>(child, 24, 0.0f);
        }
        configure_compound_shape(parent, 1);
        store_at<void*>(parent, bb::shape::kCompoundChildrenData, child);
    }

    void configure_triangle_mesh_shape(std::uint8_t* shape, int parts = 1,
                                       bool invalid_last_part = false,
                                       bool out_of_range_index = false,
                                       const float* scaling_override = nullptr,
                                       const float (*part_vertices)[9] = nullptr) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_TRIANGLE_MESH);
        const float lo[3] = {-1.0f, 0.0f, -1.0f};
        const float hi[3] = {1.0f, 0.1f, 1.0f};
        bb::write_vec3(shape, bb::shape::kTriangleMeshLocalAabbMin, lo);
        bb::write_vec3(shape, bb::shape::kTriangleMeshLocalAabbMax, hi);
        std::uint8_t* mesh = alloc(0x40);
        const float default_scaling[3] = {1.0f, 1.0f, 1.0f};
        bb::write_vec3(mesh, bb::shape::kMeshScaling,
                       scaling_override ? scaling_override : default_scaling);
        store_at<std::int32_t>(mesh, bb::shape::kMeshPartCount, parts);
        std::uint8_t* array = alloc(static_cast<std::size_t>(parts) * 0x30);
        store_at<void*>(mesh, bb::shape::kMeshPartsData, array);
        for (int p = 0; p < parts; ++p) {
            std::uint8_t* im = array + static_cast<std::size_t>(p) * 0x30;
            const float default_verts[9] = {0.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f, 0.0f, 0.0f, 2.0f};
            std::uint8_t* v = alloc(sizeof(default_verts));
            std::memcpy(v, part_vertices ? part_vertices[p] : default_verts,
                        sizeof(default_verts));
            std::uint32_t idx[3] = {0, 1, out_of_range_index ? 99u : 2u};
            std::uint8_t* ix = alloc(sizeof(idx));
            std::memcpy(ix, idx, sizeof(idx));
            store_at<std::int32_t>(im, 0, 1);
            store_at<void*>(im, 8, ix);
            store_at<std::int32_t>(im, 0x10, 12);
            store_at<std::int32_t>(im, 0x14, 3);
            store_at<void*>(im, 0x18, v);
            store_at<std::int32_t>(im, 0x20, 12);
            const bool bad = invalid_last_part && p == parts - 1;
            store_at<std::int32_t>(im, 0x24, bad ? 99 : 2);
            store_at<std::int32_t>(im, 0x28, 0);
        }
        store_at<void*>(shape, bb::shape::kTriangleMeshInterface, mesh);
    }

    void configure_boat_rim_shape(std::uint8_t* shape, float canonical_radius) {
        store_at<std::int32_t>(shape, bb::shape::kShapeType, bb::SHAPE_TRIANGLE_MESH);
        const float half = 1.5f;
        const float hx = canonical_radius * 0.98768834f + (half - 1.5f);
        const float lo[3] = {-hx, 0.0f, -hx};
        const float hi[3] = {hx, 3.0f, hx};
        bb::write_vec3(shape, bb::shape::kTriangleMeshLocalAabbMin, lo);
        bb::write_vec3(shape, bb::shape::kTriangleMeshLocalAabbMax, hi);
    }

    void* add_body(std::uint8_t* shape, float x, float y, float z, float mass,
                   unsigned short group, unsigned short mask, bool lock_rotation = true,
                   int extra_flags = 0) {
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
        int flags = mass > 0.0f ? 0 : bb::CF_STATIC_OBJECT;
        if (extra_flags & bb::CF_KINEMATIC_OBJECT) flags &= ~bb::CF_STATIC_OBJECT;
        flags |= extra_flags;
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

    void* add_constraint(void* body_a, void* body_b, unsigned int type, bool enabled) {
        std::uint8_t* constraint = alloc(0x48);
        store_at<std::uint32_t>(constraint, bb::constraint::kObjectType, type);
        store_at<std::uint8_t>(constraint, bb::constraint::kIsEnabled, enabled ? 1 : 0);
        store_at<void*>(constraint, bb::constraint::kBodyA, body_a);
        store_at<void*>(constraint, bb::constraint::kBodyB, body_b);
        constraints.push_back(constraint);
        store_at<std::int32_t>(world, bb::world::kConstraintsSize,
                               static_cast<std::int32_t>(constraints.size()));
        store_at<void*>(world, bb::world::kConstraints + 0x10, constraints.data());
        return constraint;
    }

    std::uint8_t* new_shape() { return alloc(0x80); }
};

void** world_clone_vtable(const FakeWorld& w) {
    return reinterpret_cast<void**>(load_at<void*>(w.world, 0));
}

int step_world(FakeWorld& w, float dt, int max_steps, float fixed) {
    auto** vtable = world_clone_vtable(w);
    auto step = reinterpret_cast<StepFn>(vtable[bb::world_vtable::kStepSimulation]);
    return step(w.world, dt, max_steps, fixed);
}

// ---- fake RayResultCallback / btBroadphaseAabbCallback ABI -----------------
struct FakeRayCallback {
    void** vtable;
    float closest_hit_fraction;
    const void* collision_object;
    short collision_filter_group;
    short collision_filter_mask;
    unsigned int flags;
    bool all_hits;
    const void* reject_body;
    int needs_calls;
    int add_calls;
    void* hit_body;
    float hit_fraction;
    float hit_normal[3];
    float returned_fraction = -1.0f;
    std::vector<void*> hits;
    std::vector<float> fractions;

    explicit FakeRayCallback() : FakeRayCallback(static_cast<short>(1), static_cast<short>(0xffff)) {}
    FakeRayCallback(short group, short mask)
            : vtable(nullptr),
              closest_hit_fraction(1.0f),
              collision_object(nullptr),
              collision_filter_group(group),
              collision_filter_mask(mask),
              flags(0),
              all_hits(false),
              reject_body(nullptr),
              needs_calls(0),
              add_calls(0),
              hit_body(nullptr),
              hit_fraction(0.0f),
              hit_normal{0, 0, 0} {}
};

bool fake_ray_needs_collision(const void* self, void* proxy) {
    auto* cb = const_cast<FakeRayCallback*>(static_cast<const FakeRayCallback*>(self));
    ++cb->needs_calls;
    if (!proxy) return false;
    void* client = nullptr;
    std::memcpy(&client, proxy, sizeof(client));
    if (cb->reject_body && client == cb->reject_body) return false;
    return true;
}

float fake_ray_add_result(void* self, void* local, bool) {
    auto* cb = static_cast<FakeRayCallback*>(self);
    ++cb->add_calls;
    const auto* bytes = static_cast<const unsigned char*>(local);
    std::memcpy(&cb->hit_body, bytes, sizeof(void*));
    std::memcpy(cb->hit_normal, bytes + 0x10, 3 * sizeof(float));
    std::memcpy(&cb->hit_fraction, bytes + 0x20, sizeof(float));
    if (cb->returned_fraction >= 0.0f) {
        cb->hits.push_back(cb->hit_body);
        cb->fractions.push_back(cb->hit_fraction);
        return cb->returned_fraction;
    }
    if (cb->all_hits) {
        cb->hits.push_back(cb->hit_body);
        cb->fractions.push_back(cb->hit_fraction);
        return cb->closest_hit_fraction;
    }
    cb->closest_hit_fraction = cb->hit_fraction;
    return cb->hit_fraction;
}

void fake_ray_dtor0(void*) {}
void fake_ray_dtor1(void*) {}
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
void* g_ray_callback_vtable[4] = {
        reinterpret_cast<void*>(&fake_ray_dtor0),
        reinterpret_cast<void*>(&fake_ray_needs_collision),
        reinterpret_cast<void*>(&fake_ray_add_result),
        nullptr,
};
#else
void* g_ray_callback_vtable[4] = {
        reinterpret_cast<void*>(&fake_ray_dtor0),
        reinterpret_cast<void*>(&fake_ray_dtor1),
        reinterpret_cast<void*>(&fake_ray_needs_collision),
        reinterpret_cast<void*>(&fake_ray_add_result),
};
#endif

struct FakeAabbCallback {
    void** vtable;
    std::vector<void*> proxies;
    int stop_after = 0;
    explicit FakeAabbCallback() : vtable(g_aabb_vtable) {}
    static void* g_aabb_vtable[3];
};

bool fake_aabb_process(const void* self, void* proxy) {
    auto* cb = const_cast<FakeAabbCallback*>(static_cast<const FakeAabbCallback*>(self));
    void* client = nullptr;
    std::memcpy(&client, proxy, sizeof(client));
    cb->proxies.push_back(client != nullptr ? client : proxy);
    if (cb->stop_after > 0 && static_cast<int>(cb->proxies.size()) >= cb->stop_after)
        return false;
    return true;
}

void fake_aabb_dtor0(void*) {}
void fake_aabb_dtor1(void*) {}
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
void* FakeAabbCallback::g_aabb_vtable[3] = {
        reinterpret_cast<void*>(&fake_aabb_dtor0),
        reinterpret_cast<void*>(&fake_aabb_process),
        nullptr,
};
#else
void* FakeAabbCallback::g_aabb_vtable[3] = {
        reinterpret_cast<void*>(&fake_aabb_dtor0),
        reinterpret_cast<void*>(&fake_aabb_dtor1),
        reinterpret_cast<void*>(&fake_aabb_process),
};
#endif

void run_destroy_then_query() {
    if (!g_contact_world) return;
    void* world = g_contact_world;
    auto** world_table = *reinterpret_cast<void***>(world);
    auto ray_fn = reinterpret_cast<RayFn>(world_table[bb::world_vtable::kRayTest]);
    void* broadphase = load_at<void*>(world, bb::world::kBroadphase);
    void** bp_table = broadphase ? *reinterpret_cast<void***>(broadphase) : nullptr;
    using BroadRayFnLocal = void (*)(void*, const void*, const void*, void*,
                                     const void*, const void*);
    auto bp_ray_fn = bp_table
            ? reinterpret_cast<BroadRayFnLocal>(bp_table[bb::broadphase_vtable::kRayTest])
            : nullptr;
    auto bp_aabb_fn = bp_table
            ? reinterpret_cast<AabbFn>(bp_table[bb::broadphase_vtable::kAabbTest])
            : nullptr;
    call_world_dtor(world_table, world, true);
    const float from[4] = {0.0f, 2.0f, 0.0f, 0.0f};
    const float to[4] = {0.0f, -2.0f, 0.0f, 0.0f};
    if (ray_fn) {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        ray_fn(world, from, to, &cb);
        g_pending_queries_completed.fetch_add(1);
    }
    if (bp_ray_fn) {
        FakeAabbCallback cb;
        bp_ray_fn(broadphase, from, to, &cb, nullptr, nullptr);
        g_pending_queries_completed.fetch_add(1);
    }
    if (bp_aabb_fn) {
        FakeAabbCallback cb;
        const float lo[4] = {-1.0f, -1.0f, -1.0f, 0.0f};
        const float hi[4] = {1.0f, 1.0f, 1.0f, 0.0f};
        bp_aabb_fn(broadphase, lo, hi, &cb);
        g_pending_queries_completed.fetch_add(1);
    }
}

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

void reset_globals() {
    g_original_steps = 0;
    g_original_dtor_complete = 0;
    g_original_dtor_deleting = 0;
    g_original_rays = 0;
    g_original_bp_rays = 0;
    g_original_aabbs = 0;
    g_original_sync = 0;
    g_contacts_dispatched = 0;
    g_contact_mode = ContactMode::None;
    g_contact_world = nullptr;
    g_contact_other_world = nullptr;
    g_contact_engine = nullptr;
    g_contact_bridge = nullptr;
    g_reentrant_calls = 0;
    g_reentrant_return = 0;
    g_reentrant_other_return = 0;
    g_pending_queries_completed = 0;
    g_contact_dtor_result = nullptr;
    g_shutdown_reported_complete = true;
    g_dtor_gate_enabled = false;
    {
        std::lock_guard lock(g_dtor_gate_mutex);
        g_dtor_gate_entered = false;
        g_dtor_gate_release = false;
    }
    g_destroy_gate_enabled = false;
    {
        std::lock_guard lock(g_destroy_gate_mutex);
        g_destroy_gate_entered = false;
        g_destroy_gate_release = false;
    }
    g_gated_destroy_calls = 0;
    g_destroy_gate_real_api = nullptr;
    g_dtor_delete_world = false;
    g_dtor_vtable_restored = 0;
    g_dtor_expected_world_vtable = nullptr;
    g_logs.clear();
}

physics_jolt::Anchors fake_anchors() {
    build_refresh_code();
    return physics_jolt::Anchors{reinterpret_cast<void*>(&fake_step_simulation), g_refresh_code};
}

void add_plane_and_sphere(FakeWorld& w, void** sphere_out = nullptr, float y = 0.8f) {
    std::uint8_t* plane_shape = w.new_shape();
    w.configure_plane_shape(plane_shape);
    w.add_body(plane_shape, 0.0f, 0.0f, 0.0f, 0.0f, 2, 0xffff);
    std::uint8_t* sphere_shape = w.new_shape();
    w.configure_sphere_shape(sphere_shape, 0.5f);
    void* sphere = w.add_body(sphere_shape, 0.0f, y, 0.0f, 1.0f, 1, 0xffff);
    if (sphere_out) *sphere_out = sphere;
}

// ---- adapter-level test ----------------------------------------------------
void test_adapter() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);
    if (!api) return;
    CHECK(api->version == DJ_ABI_VERSION);
    CHECK(api->size >= sizeof(DJApi));
    CHECK(api->ray_test != nullptr && api->aabb_test != nullptr);
    CHECK(api->ray_test_stream != nullptr && api->aabb_test_stream != nullptr &&
          api->broadphase_ray_test_stream != nullptr);
    CHECK(dj_get_api(0) == nullptr);
    CHECK(dj_get_api(1) == nullptr);
    CHECK(dj_get_api(2) == api);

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

    struct StreamFilter {
        int calls = 0;
        int rejected_slot = 1;
    } filter_ctx;
    int stream_hits = 0;
    rc = api->ray_test_stream(
            world, {0.0f, 5.0f, 0.0f}, {0.0f, -1.0f, 0.0f}, 1.0f, 0, 0, 0,
            [](void* user, DJHandle h) -> int {
                auto* ctx = static_cast<StreamFilter*>(user);
                ++ctx->calls;
                return h.slot == static_cast<uint32_t>(ctx->rejected_slot) ? 0 : 1;
            },
            &filter_ctx,
            [](void* user, const DJRayHit*) -> int {
                ++*static_cast<int*>(user);
                return 1;
            },
            &stream_hits);
    CHECK(rc == DJ_OK && stream_hits == 1);
    CHECK(filter_ctx.calls >= 1);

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

// ---- basic bridge + engine integration + lifecycle + metadata ---------------
void test_bridge_basic() {
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors = fake_anchors();
    Bridge bridge(anchors);
    CHECK(reinterpret_cast<const void*>(&g_contact_callback_slot) ==
          bridge.contact_callback_slot());
    CHECK(bridge.HasContactCallback());
    CHECK(!bridge.IsPhysicsWorld(nullptr));

    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);
    Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    engine.options.log_every = 1000;
    CHECK(!engine.Initialize(&bridge, nullptr));
    CHECK(!bridge.Installed());
    CHECK(engine.Initialize(&bridge, api));
    CHECK(bridge.Installed());
    CHECK(engine.Started());
    CHECK(any_log_contains("[physics_jolt] installed backend=v2"));

    FakeWorld w1;
    w1.init();
    void** original_vtable = w1.vtable;
    void** original_bp_vtable = w1.bp_vtable;
    void* sphere_body = nullptr;
    add_plane_and_sphere(w1, &sphere_body, 3.0f);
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

    for (int i = 0; i < 120; ++i)
        CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == 0);
    CHECK(engine.stats().worlds_registered == 1);
    CHECK(engine.stats().steps == 120);
    CHECK(engine.stats().substeps == 120);
    CHECK(engine.stats().bodies_created == 2);
    CHECK(engine.stats().body_writes > 0);
    CHECK(g_original_sync.load() >= 120);
    CHECK(read_position_y(sphere_body) < 1.0f);
    CHECK(engine.stats().contacts > 0);
    CHECK(g_contacts_dispatched.load() > 0);
    CHECK(g_last_contact_body0 != nullptr && g_last_contact_body1 != nullptr);
    CHECK(std::isfinite(g_last_contact_point[1]));
    CHECK(std::isfinite(g_last_contact_normal[1]));
    CHECK(g_last_contact_lifetime == 1);
    CHECK(read_total_force_x(sphere_body) == 0.0f);

    auto** clone_vtable = world_clone_vtable(w1);
    auto** clone_bp_vtable = reinterpret_cast<void**>(load_at<void*>(w1.broadphase, 0));
    CHECK(clone_vtable != original_vtable);
    CHECK(clone_bp_vtable != original_bp_vtable);
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
    // MSVC has one scalar deleting dtor slot and no Itanium -2/-1 metadata.
    // The guarded fixture vtable places [-2] in a PAGE_NOACCESS page, so
    // reaching this point proves Bridge never dereferenced original_vtable[-2].
    CHECK(clone_vtable[bb::world_vtable::kDtor] != original_vtable[bb::world_vtable::kDtor]);
#else
    // Itanium metadata slots (-2/-1) are copied alongside positive slots.
    CHECK(clone_vtable[-2] == original_vtable[-2]);
    CHECK(clone_vtable[-1] == original_vtable[-1]);
    CHECK(clone_bp_vtable[-2] == original_bp_vtable[-2]);
    CHECK(clone_bp_vtable[-1] == original_bp_vtable[-1]);
    // Real C++ RTTI sees the copied address-point metadata through the clone.
    auto* rtti_probe = reinterpret_cast<RttiProbe*>(w1.world);
    CHECK(typeid(*rtti_probe) == typeid(RttiProbe));
    CHECK(dynamic_cast<RttiOther*>(rtti_probe) == nullptr);
#endif

    // Second world: independent state and clean destroy notification.
    FakeWorld w2;
    w2.init();
    std::uint8_t* box_shape = w2.new_shape();
    w2.configure_box_shape(box_shape, 1.0f, 1.0f, 1.0f);
    void* box_body = w2.add_body(box_shape, 4.0f, 4.0f, 0.0f, 2.0f, 1, 0xffff, false);
    for (int i = 0; i < 10; ++i)
        CHECK(step_world(w2, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(engine.stats().worlds_registered == 2);
    CHECK(read_position_y(box_body) < 4.0f);
    auto** w2_vtable = world_clone_vtable(w2);
    const auto before_dtor = g_original_dtor_deleting.load();
    call_world_dtor(w2_vtable, w2.world, true);
    CHECK(g_original_dtor_deleting.load() == before_dtor + 1);
    CHECK(engine.stats().worlds_destroyed == 1);
    CHECK(any_log_contains("world destroyed"));
    CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);

    CHECK(engine.Shutdown());
    CHECK(!bridge.Installed());
    CHECK(!engine.Started());
    CHECK(load_at<void*>(w1.world, 0) == static_cast<void*>(w1.vtable));
    CHECK(load_at<void*>(w1.broadphase, 0) == static_cast<void*>(w1.bp_vtable));
    const auto before_after_shutdown = g_original_steps.load();
    CHECK(fake_step_simulation(w1.world, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before_after_shutdown + 1);
    CHECK(any_log_contains("[physics_jolt] shutdown"));
}

// ---- MSVC ABI specifics: scalar dtor flags, decoder refusal, guard page -----
void test_msvc_abi_specifics() {
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
    CHECK(sizeof(bb::LocalRayResult) == 0x30);
    CHECK(alignof(bb::LocalRayResult) >= 16);

    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);
    for (unsigned int flags : {0u, 1u}) {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        auto** clone = world_clone_vtable(w);
        CHECK(clone != w.vtable);
        g_dtor_expected_world_vtable = w.vtable;
        g_dtor_vtable_restored = 0;
        g_dtor_delete_world = flags == 1u;
        const auto before_complete = g_original_dtor_complete.load();
        const auto before_deleting = g_original_dtor_deleting.load();
        void* result = call_world_dtor(clone, w.world, flags == 1u);
        CHECK(result == w.world);
        if (flags == 1u) {
            CHECK(g_original_dtor_deleting.load() == before_deleting + 1);
            CHECK(g_original_dtor_complete.load() == before_complete);
            w.release_world_ownership(); // original scalar deleting dtor freed it
        } else {
            CHECK(g_original_dtor_complete.load() == before_complete + 1);
            CHECK(g_original_dtor_deleting.load() == before_deleting);
            g_dtor_delete_world = false;
        }
        // Bridge must restore original_vtable BEFORE invoking the original dtor.
        CHECK(g_dtor_vtable_restored.load() == 1);
        g_dtor_expected_world_vtable = nullptr;
        CHECK(engine.Shutdown());
    }

    // R1: trailing guard page immediately after both verified MSVC table
    // extents. A 48-slot world copy or 16-slot broadphase copy faults here;
    // the verified 44/13 extents must succeed without reading the guard page.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init(nullptr, true);
        add_plane_and_sphere(w, nullptr, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        auto** clone = world_clone_vtable(w);
        CHECK(clone != w.vtable);
        CHECK(load_at<void*>(w.broadphase, 0) != w.bp_vtable);
        CHECK(engine.Shutdown());
    }

    // Corrupted/negative MSVC gContactProcessedCallback decoder patterns must
    // be refused (je displacement, first suffix, second suffix).
    for (int variant = 0; variant < 3; ++variant) {
        reset_globals();
        build_refresh_code();
        constexpr std::size_t base = 0x40;
        if (variant == 0) g_refresh_code[base + 11] = 0x15;
        else if (variant == 1) g_refresh_code[base + 12] = 0x4D;
        else g_refresh_code[base + 19] = 0x49;
        Bridge bad(physics_jolt::Anchors{reinterpret_cast<void*>(&fake_step_simulation),
                                         g_refresh_code});
        CHECK(bad.contact_callback_slot() == nullptr);
    }
#endif
}

// ---- B5/R2 query semantics and streaming -----------------------------------
void test_queries() {
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors = fake_anchors();
    Bridge bridge(anchors);
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    engine.options.log_every = 1000;
    CHECK(engine.Initialize(&bridge, api));

    FakeWorld w;
    w.init();
    std::uint8_t* s1 = w.new_shape();
    w.configure_sphere_shape(s1, 0.5f);
    void* near_body = w.add_body(s1, 0.0f, 0.0f, 0.0f, 0.0f, 1, 0xffff);
    std::uint8_t* s2 = w.new_shape();
    w.configure_sphere_shape(s2, 0.5f);
    void* far_body = w.add_body(s2, 0.0f, 0.0f, 5.0f, 0.0f, 1, 0xffff);
    std::uint8_t* s3 = w.new_shape();
    w.configure_sphere_shape(s3, 0.5f);
    void* diagonal_body = w.add_body(s3, 0.0f, 0.0f, 28.0f, 0.0f, 1, 0xffff);
    CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);

    auto** vt = world_clone_vtable(w);
    auto ray_fn = reinterpret_cast<RayFn>(vt[bb::world_vtable::kRayTest]);
    const float ray_from[4] = {0.0f, 0.0f, -5.0f, 0.0f};
    const float ray_to[4] = {0.0f, 0.0f, 10.0f, 0.0f};

    // NeedsCollision rejects the nearer hit; the farther hit must still arrive.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.reject_body = near_body;
        const auto before = g_original_rays.load();
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(g_original_rays.load() == before);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hit_body == far_body);
        CHECK(cb.hit_fraction > 0.6f && cb.hit_fraction < 0.7f);
        CHECK(cb.needs_calls >= 2);
    }
    // AllHits receives both sorted hits.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.all_hits = true;
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(cb.add_calls == 2);
        CHECK(cb.hits.size() == 2);
        if (cb.hits.size() == 2) {
            CHECK(cb.hits[0] == near_body);
            CHECK(cb.hits[1] == far_body);
            CHECK(cb.fractions[0] < cb.fractions[1]);
        }
    }
    // Pre-clipped closest-hit fraction.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.closest_hit_fraction = 0.5f;
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hit_body == near_body);
    }
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.closest_hit_fraction = 0.2f;
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(cb.add_calls == 0);
    }
    // R6: return-only clipping callback (does not mutate closestHitFraction).
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.returned_fraction = 0.4f;
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hit_body == near_body);
    }
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.returned_fraction = 0.0f;
        ray_fn(w.world, ray_from, ray_to, &cb);
        CHECK(cb.add_calls == 1);
    }

    // Broadphase rayTest is candidate/AABB semantics, separate from narrowphase.
    auto** bp_vt = reinterpret_cast<void**>(load_at<void*>(w.broadphase, 0));
    auto bp_ray_fn = reinterpret_cast<void (*)(void*, const void*, const void*, void*,
                                               const void*, const void*)>(
            bp_vt[bb::broadphase_vtable::kRayTest]);
    {
        FakeAabbCallback cb;
        const auto before = g_original_bp_rays.load();
        bp_ray_fn(w.broadphase, ray_from, ray_to, &cb, nullptr, nullptr);
        CHECK(g_original_bp_rays.load() == before);
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), near_body) != cb.proxies.end());
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), far_body) != cb.proxies.end());
    }
    {
        FakeAabbCallback cb;
        cb.stop_after = 1;
        bp_ray_fn(w.broadphase, ray_from, ray_to, &cb, nullptr, nullptr);
        CHECK(cb.proxies.size() == 1);
    }
    // Nonzero swept margins are handled by Jolt against current bounds.
    {
        const float margin[4] = {0.1f, 0.0f, 0.0f, 0.0f};
        FakeAabbCallback cb;
        const auto before = g_original_bp_rays.load();
        bp_ray_fn(w.broadphase, ray_from, ray_to, &cb, margin, nullptr);
        CHECK(g_original_bp_rays.load() == before);
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), near_body) != cb.proxies.end());
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), far_body) != cb.proxies.end());
    }
    // R7: a body moved in Jolt is queried at its current position, not the
    // stale pre-takeover position, for nonzero-margin broadphase ray tests.
    write_position(near_body, 0.0f, 0.0f, 20.0f);
    CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    {
        const float new_from[4] = {0.0f, 0.0f, 18.0f, 0.0f};
        const float new_to[4] = {0.0f, 0.0f, 22.0f, 0.0f};
        const float margin_min[4] = {-0.2f, -0.2f, -0.2f, 0.0f};
        const float margin_max[4] = {0.2f, 0.2f, 0.2f, 0.0f};
        FakeAabbCallback cb;
        const auto before = g_original_bp_rays.load();
        bp_ray_fn(w.broadphase, new_from, new_to, &cb, margin_min, margin_max);
        CHECK(g_original_bp_rays.load() == before);
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), near_body) != cb.proxies.end());
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), far_body) == cb.proxies.end());
    }
    {
        const float old_from[4] = {0.0f, 0.0f, -1.0f, 0.0f};
        const float old_to[4] = {0.0f, 0.0f, 1.0f, 0.0f};
        const float margin_min[4] = {-0.2f, -0.2f, -0.2f, 0.0f};
        const float margin_max[4] = {0.2f, 0.2f, 0.2f, 0.0f};
        FakeAabbCallback cb;
        const auto before = g_original_bp_rays.load();
        bp_ray_fn(w.broadphase, old_from, old_to, &cb, margin_min, margin_max);
        CHECK(g_original_bp_rays.load() == before);
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), near_body) == cb.proxies.end());
    }
    // R7: diagonal sweep must exclude off-path bodies inside the segment's
    // enclosing AABB while including a body along the swept path.
    {
        const float diag_from[4] = {-10.0f, 0.0f, 18.0f, 0.0f};
        const float diag_to[4] = {10.0f, 0.0f, 38.0f, 0.0f};
        const float margin_min[4] = {-0.2f, -0.2f, -0.2f, 0.0f};
        const float margin_max[4] = {0.2f, 0.2f, 0.2f, 0.0f};
        FakeAabbCallback cb;
        const auto before = g_original_bp_rays.load();
        bp_ray_fn(w.broadphase, diag_from, diag_to, &cb, margin_min, margin_max);
        CHECK(g_original_bp_rays.load() == before);
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), near_body) == cb.proxies.end());
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), far_body) == cb.proxies.end());
        CHECK(std::find(cb.proxies.begin(), cb.proxies.end(), diagonal_body) !=
              cb.proxies.end());
    }

    engine.Shutdown();

    // >512 broadphase AABB results and early stop.
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors2 = fake_anchors();
    Bridge bridge2(anchors2);
    Engine engine2;
    engine2.SetLogger(&capture_log, nullptr);
    engine2.options.log_every = 1000;
    CHECK(engine2.Initialize(&bridge2, api));
    FakeWorld many;
    many.init();
    std::vector<void*> many_bodies;
    for (int i = 0; i < 520; ++i) {
        std::uint8_t* shape = many.new_shape();
        many.configure_sphere_shape(shape, 0.5f);
        many_bodies.push_back(many.add_body(shape, static_cast<float>(i), 0.0f, 0.0f,
                                            0.0f, 1, 0xffff));
    }
    CHECK(step_world(many, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    auto** many_bp_vt = reinterpret_cast<void**>(load_at<void*>(many.broadphase, 0));
    auto aabb_fn = reinterpret_cast<AabbFn>(many_bp_vt[bb::broadphase_vtable::kAabbTest]);
    const float lo[4] = {-10.0f, -10.0f, -10.0f, 0.0f};
    const float hi[4] = {1000.0f, 10.0f, 10.0f, 0.0f};
    {
        FakeAabbCallback cb;
        aabb_fn(many.broadphase, lo, hi, &cb);
        CHECK(cb.proxies.size() == many_bodies.size());
        std::unordered_set<void*> unique(cb.proxies.begin(), cb.proxies.end());
        CHECK(unique.size() == many_bodies.size());
    }
    {
        FakeAabbCallback cb;
        cb.stop_after = 3;
        aabb_fn(many.broadphase, lo, hi, &cb);
        CHECK(cb.proxies.size() == 3);
    }
    engine2.Shutdown();
}

// ---- R6 ray flags, normal orientation and terrain face dedup --------------
void test_ray_flags_and_terrain() {
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors = fake_anchors();
    Bridge bridge(anchors);
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    engine.options.log_every = 1000;
    CHECK(engine.Initialize(&bridge, api));

    FakeWorld w;
    w.init();
    std::uint8_t* terrain = w.new_shape();
    w.configure_triangle_mesh_shape(terrain, 1);
    void* terrain_body = w.add_body(terrain, 0.0f, 0.0f, 0.0f, 0.0f, 128, 0xffff);
    CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    auto** vt = world_clone_vtable(w);
    auto ray_fn = reinterpret_cast<RayFn>(vt[bb::world_vtable::kRayTest]);
    const float from_above[4] = {0.5f, 2.0f, 0.5f, 0.0f};
    const float to_below[4] = {0.5f, -2.0f, 0.5f, 0.0f};
    const float from_below[4] = {0.5f, -2.0f, 0.5f, 0.0f};
    const float to_above[4] = {0.5f, 2.0f, 0.5f, 0.0f};
    const auto before_rays = g_original_rays.load();

    // One terrain face must deliver exactly one hit (no reverse-winding copy).
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.all_hits = true;
        ray_fn(w.world, from_above, to_below, &cb);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hits.size() == 1);
        if (!cb.hits.empty()) CHECK(cb.hits[0] == terrain_body);
        // Default flips a back-face hit normal to oppose the ray.
        CHECK(cb.hit_normal[1] > 0.5f);
    }
    // kF_FilterBackfaces drops a back-face hit of the original triangle.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.flags = 1u;
        ray_fn(w.world, from_above, to_below, &cb);
        CHECK(cb.add_calls == 0);
    }
    // kF_KeepUnflippedNormal preserves the original triangle winding normal.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.flags = 2u;
        ray_fn(w.world, from_above, to_below, &cb);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hit_normal[1] < -0.5f);
    }
    // Front-face hit from below: normal opposes the ray; backface filter keeps it.
    {
        FakeRayCallback cb;
        cb.vtable = g_ray_callback_vtable;
        cb.flags = 1u;
        ray_fn(w.world, from_below, to_above, &cb);
        CHECK(cb.add_calls == 1);
        CHECK(cb.hit_normal[1] < -0.5f);
    }
    CHECK(g_original_rays.load() == before_rays);
    engine.Shutdown();
}

// ---- B1/B2 lifecycle: destroy during contact, shutdown, re-entrant step -----
void test_lifecycle() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);

    // (a) Contact callback invokes the world deleting destructor; ASan catches
    // any post-free state/world access. Deletion is deferred to the safe unwind.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 0.8f);
        g_contact_mode = ContactMode::DestroyWorld;
        g_contact_world = w.world;
        g_dtor_delete_world = true;
        for (int i = 0; i < 200 && g_original_dtor_deleting.load() == 0; ++i)
            step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_original_dtor_deleting.load() == 1);
        CHECK(g_contacts_dispatched.load() == 1);
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        // B2: the MSVC scalar deleting destructor returns self even when the
        // contact callback's destruction is deferred until step unwinds.
        CHECK(g_contact_dtor_result.load() == w.world);
#endif
        CHECK(engine.active_worlds() == 0);
        g_dtor_delete_world = false;
        w.release_world_ownership();
        CHECK(engine.Shutdown());
        CHECK(!bridge.Installed());
    }

    // (a2) C1: queries issued between deferred destructor request and finalization
    // must stop at the pending-destruction boundary: no recursion, no native calls.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 0.8f);
        g_contact_mode = ContactMode::DestroyThenQuery;
        g_contact_world = w.world;
        g_dtor_delete_world = true;
        for (int i = 0; i < 200 && g_original_dtor_deleting.load() == 0; ++i)
            step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_original_dtor_deleting.load() == 1);
        CHECK(g_contacts_dispatched.load() == 1);
        CHECK(g_pending_queries_completed.load() == 3);
        CHECK(g_original_rays.load() == 0);
        CHECK(g_original_bp_rays.load() == 0);
        CHECK(g_original_aabbs.load() == 0);
        CHECK(engine.stats().ray_queries == 0);
        CHECK(engine.stats().aabb_queries == 0);
        g_dtor_delete_world = false;
        w.release_world_ownership();
        engine.Shutdown();
        CHECK(!bridge.Installed());
    }

    // (b) Shutdown requested from a contact callback is deferred and the vtable
    // is restored without freeing the active world.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 0.8f);
        g_contact_mode = ContactMode::ShutdownEngine;
        g_contact_world = w.world;
        g_contact_engine = &engine;
        for (int i = 0; i < 200 && g_contacts_dispatched.load() == 0 && engine.Started(); ++i)
            step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_contacts_dispatched.load() == 1);
        // R4: reentrant Shutdown must report deferral so the plugin keeps the
        // backend loaded while backend code is still on the call stack.
        CHECK(!g_shutdown_reported_complete.load());
        CHECK(!engine.Started());
        CHECK(!bridge.Installed());
        CHECK(load_at<void*>(w.world, 0) == static_cast<void*>(w.vtable));
        CHECK(load_at<void*>(w.broadphase, 0) == static_cast<void*>(w.bp_vtable));
        CHECK(g_original_steps.load() == 0);
        CHECK(engine.Shutdown());
    }

    // (b2) Direct Bridge::Uninstall requested from a contact callback is
    // deferred until the outer step unwinds; the vtable is restored safely.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 0.8f);
        g_contact_mode = ContactMode::UninstallBridge;
        g_contact_world = w.world;
        g_contact_bridge = &bridge;
        for (int i = 0; i < 200 && g_contacts_dispatched.load() == 0 && bridge.Installed(); ++i)
            step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_contacts_dispatched.load() == 1);
        CHECK(!bridge.Installed());
        CHECK(load_at<void*>(w.world, 0) == static_cast<void*>(w.vtable));
        CHECK(load_at<void*>(w.broadphase, 0) == static_cast<void*>(w.bp_vtable));
        engine.Shutdown();
        CHECK(!engine.Started());
    }

    // (c) Re-entrant stepSimulation from a contact callback (same world and a
    // second active world) is a bounded no-op and never runs native Bullet.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w1, w2;
        w1.init();
        w2.init();
        add_plane_and_sphere(w1, nullptr, 0.8f);
        add_plane_and_sphere(w2, nullptr, 0.8f);
        CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(step_world(w2, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        g_contact_mode = ContactMode::ReenterSteps;
        g_contact_world = w1.world;
        g_contact_other_world = w2.world;
        for (int i = 0; i < 200 && g_reentrant_calls.load() == 0; ++i)
            step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_reentrant_calls.load() == 2);
        CHECK(g_reentrant_return.load() == 0);
        CHECK(g_reentrant_other_return.load() == 0);
        CHECK(g_original_steps.load() == 0);
        engine.Shutdown();
    }

    // (c2) C2: the first takeover call emits contact, and the callback steps an
    // untouched second world through its original native anchor. The fast detour
    // must route it through t_step_depth instead of native Bullet.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w1, w2;
        w1.init();
        w2.init();
        add_plane_and_sphere(w1, nullptr, 0.4f);
        add_plane_and_sphere(w2, nullptr, 0.8f);
        g_contact_mode = ContactMode::ReenterSteps;
        g_contact_world = w1.world;
        g_contact_other_world = w2.world;
        CHECK(step_world(w1, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_contacts_dispatched.load() == 1);
        CHECK(g_reentrant_calls.load() == 2);
        CHECK(g_reentrant_return.load() == 0);
        CHECK(g_reentrant_other_return.load() == 0);
        CHECK(g_original_steps.load() == 0);
        CHECK(load_at<void*>(w2.world, 0) == static_cast<void*>(w2.vtable));
        CHECK(engine.stats().steps == 1);
        engine.Shutdown();
    }
}

// ---- C3 destructor teardown participates in cross-thread drain ------------
void test_destructor_drain_threads() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    for (int mode = 0; mode < 2; ++mode) {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        {
            std::lock_guard lock(g_dtor_gate_mutex);
            g_dtor_gate_enabled = true;
            g_dtor_gate_entered = false;
            g_dtor_gate_release = false;
        }

        std::atomic<bool> a_done{false};
        std::thread a([&] {
            auto** vt = world_clone_vtable(w);
            call_world_dtor(vt, w.world, true);
            a_done.store(true);
        });
        {
            std::unique_lock lock(g_dtor_gate_mutex);
            g_dtor_gate_cv.wait(lock, [] { return g_dtor_gate_entered; });
        }

        std::atomic<bool> b_started{false};
        std::atomic<bool> b_done{false};
        std::thread b([&] {
            b_started.store(true);
            if (mode == 0)
                bridge.Uninstall();
            else
                engine.Shutdown();
            b_done.store(true);
        });
        while (!b_started.load()) std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        CHECK(!b_done.load());
        CHECK(!a_done.load());

        {
            std::lock_guard lock(g_dtor_gate_mutex);
            g_dtor_gate_release = true;
        }
        g_dtor_gate_cv.notify_all();
        a.join();
        b.join();
        CHECK(a_done.load());
        CHECK(b_done.load());
        CHECK(g_original_dtor_deleting.load() == 1);
        CHECK(!bridge.Installed());
        if (mode == 0) engine.Shutdown();
        CHECK(!engine.Started());
    }

    // C3 pending-before-release: Thread B requests shutdown while Thread A is
    // inside backend destruction with active_calls == 1. After that ownership
    // drops, A's finalization defers provider uninstall until A returns from
    // the original destructor; B must stay blocked until then.
    for (int mode = 0; mode < 2; ++mode) {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        DJApi backend_api = *api;
        g_destroy_gate_real_api = api;
        backend_api.destroy = gated_backend_destroy;
        CHECK(engine.Initialize(&bridge, &backend_api));
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        {
            std::lock_guard lock(g_destroy_gate_mutex);
            g_destroy_gate_enabled = true;
            g_destroy_gate_entered = false;
            g_destroy_gate_release = false;
        }
        {
            std::lock_guard lock(g_dtor_gate_mutex);
            g_dtor_gate_enabled = true;
            g_dtor_gate_entered = false;
            g_dtor_gate_release = false;
        }

        std::atomic<bool> a_done{false};
        std::thread a([&] {
            auto** vt = world_clone_vtable(w);
            call_world_dtor(vt, w.world, true);
            a_done.store(true);
        });
        {
            std::unique_lock lock(g_destroy_gate_mutex);
            g_destroy_gate_cv.wait(lock, [] { return g_destroy_gate_entered; });
        }

        std::atomic<bool> b_started{false};
        std::atomic<bool> b_done{false};
        std::thread b([&] {
            b_started.store(true);
            if (mode == 0)
                bridge.Uninstall();
            else
                engine.Shutdown();
            b_done.store(true);
        });
        while (!b_started.load()) std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

        {
            std::lock_guard lock(g_destroy_gate_mutex);
            g_destroy_gate_release = true;
        }
        g_destroy_gate_cv.notify_all();
        {
            std::unique_lock lock(g_dtor_gate_mutex);
            g_dtor_gate_cv.wait(lock, [] { return g_dtor_gate_entered; });
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        CHECK(!b_done.load());
        CHECK(!a_done.load());

        {
            std::lock_guard lock(g_dtor_gate_mutex);
            g_dtor_gate_release = true;
        }
        g_dtor_gate_cv.notify_all();
        a.join();
        b.join();
        CHECK(a_done.load());
        CHECK(b_done.load());
        CHECK(g_gated_destroy_calls.load() == 1);
        CHECK(g_original_dtor_deleting.load() == 1);
        CHECK(!bridge.Installed());
        if (mode == 0) engine.Shutdown();
        CHECK(!engine.Started());
    }
}

// ---- B4 compound transforms ------------------------------------------------
void test_compound() {
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors = fake_anchors();
    Bridge bridge(anchors);

    FakeWorld w;
    w.init();
    std::uint8_t* child_box = w.new_shape();
    w.configure_box_shape(child_box, 1.0f, 1.0f, 1.0f);

    std::uint8_t* identity_shape = w.new_shape();
    w.configure_single_child_compound(identity_shape, child_box, 0.0f, 0.0f, 0.0f);
    void* identity_body = w.add_body(identity_shape, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
    PhysicsJoltSdk::BodyInfo info{};
    CHECK(bridge.BodyInfoAt(identity_body, &info));
    CHECK(info.shape.kind == PhysicsJoltSdk::ShapeKind::Box);
    CHECK(std::fabs(info.shape.offset[0]) < 1e-6f);
    CHECK(std::fabs(info.shape.offset[1]) < 1e-6f);
    CHECK(std::fabs(info.shape.offset[2]) < 1e-6f);

    std::uint8_t* translated_shape = w.new_shape();
    w.configure_single_child_compound(translated_shape, child_box, 7.0f, 8.0f, 9.0f);
    void* translated_body =
            w.add_body(translated_shape, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
    CHECK(bridge.BodyInfoAt(translated_body, &info));
    CHECK(info.shape.kind == PhysicsJoltSdk::ShapeKind::Box);
    CHECK(std::fabs(info.shape.offset[0] - 7.0f) < 1e-4f);
    CHECK(std::fabs(info.shape.offset[1] - 8.0f) < 1e-4f);
    CHECK(std::fabs(info.shape.offset[2] - 9.0f) < 1e-4f);

    std::uint8_t* rotated_shape = w.new_shape();
    w.configure_single_child_compound(rotated_shape, child_box, 0.0f, 0.0f, 0.0f, true);
    void* rotated_body = w.add_body(rotated_shape, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
    CHECK(bridge.BodyInfoAt(rotated_body, &info));
    CHECK(info.shape.kind == PhysicsJoltSdk::ShapeKind::Compound);

    std::uint8_t* inner_shape = w.new_shape();
    w.configure_single_child_compound(inner_shape, child_box, 4.0f, 5.0f, 6.0f);
    std::uint8_t* outer_shape = w.new_shape();
    w.configure_single_child_compound(outer_shape, inner_shape, 1.0f, 2.0f, 3.0f);
    void* nested_body = w.add_body(outer_shape, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
    CHECK(bridge.BodyInfoAt(nested_body, &info));
    CHECK(info.shape.kind == PhysicsJoltSdk::ShapeKind::Box);
    CHECK(std::fabs(info.shape.offset[0] - 5.0f) < 1e-4f);
    CHECK(std::fabs(info.shape.offset[1] - 7.0f) < 1e-4f);
    CHECK(std::fabs(info.shape.offset[2] - 9.0f) < 1e-4f);

    // Engine refuses a rotated single-child compound before takeover.
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    CHECK(engine.Initialize(&bridge, api));
    FakeWorld refused;
    refused.init();
    std::uint8_t* child = refused.new_shape();
    refused.configure_box_shape(child, 1.0f, 1.0f, 1.0f);
    std::uint8_t* parent = refused.new_shape();
    refused.configure_single_child_compound(parent, child, 0.0f, 0.0f, 0.0f, true);
    refused.add_body(parent, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
    const auto before = g_original_steps.load();
    CHECK(step_world(refused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
    CHECK(g_original_steps.load() == before + 1);
    CHECK(load_at<void*>(refused.world, 0) == static_cast<void*>(refused.vtable));
    CHECK(any_log_contains("world refused"));
    engine.Shutdown();
}

// ---- B3 transactional forces / fault injection -----------------------------
const DJApi* g_fault_real_api = nullptr;
int g_fault_mode = 0; // 0 pass, 1 fail first, 2 fail second after real, 3 busy
int g_fault_step_calls = 0;
int g_fault_release_calls = 0;

int fault_step(void* world, const DJCommand* commands, uint32_t count, float dt,
               uint32_t steps, DJOutput* out) {
    ++g_fault_step_calls;
    if (g_fault_mode == 1) return DJ_FAILED;
    if (g_fault_mode == 2 && g_fault_step_calls == 2) return DJ_FAILED;
    if (g_fault_mode == 3) return DJ_BUSY;
    return g_fault_real_api->step(world, commands, count, dt, steps, out);
}
void fault_release(void* world) {
    ++g_fault_release_calls;
    g_fault_real_api->release(world);
}

DJApi make_fault_api(const DJApi* real) {
    DJApi api = *real;
    api.step = fault_step;
    api.release = fault_release;
    return api;
}

void test_forces_and_faults() {
    const DJApi* real = dj_get_api(DJ_ABI_VERSION);
    g_fault_real_api = real;

    for (int mode = 1; mode <= 3; ++mode) {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        g_fault_mode = mode;
        g_fault_step_calls = 0;
        g_fault_release_calls = 0;
        DJApi fake = make_fault_api(real);
        CHECK(engine.Initialize(&bridge, &fake));
        FakeWorld w;
        w.init();
        void* sphere = nullptr;
        add_plane_and_sphere(w, &sphere, 2.0f);
        set_total_force(sphere, 42.0f, 0.0f, 0.0f);
        const auto before_steps = g_original_steps.load();
        const int result = mode == 2
                                   ? step_world(w, 1.0f / 30.0f, 2, 1.0f / 60.0f)
                                   : step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(result == (mode == 2 ? 2 : 1));
        CHECK(g_original_steps.load() == before_steps + 1);
        CHECK(read_total_force_x(sphere) == 42.0f);
        CHECK(any_log_contains("dj_backend step failed") || any_log_contains("dj_backend step rc="));
        if (mode == 1 || mode == 3) CHECK(g_fault_step_calls == 1);
        if (mode == 2) CHECK(g_fault_step_calls == 2);
        if (mode == 3) CHECK(g_fault_release_calls == 0);
        (void)result;
        engine.Shutdown();
    }

    // Late command-build failure: a terrain index conversion fails after the
    // dynamic body's force command was staged; native force is still preserved.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, real));
        FakeWorld w;
        w.init();
        void* sphere = nullptr;
        add_plane_and_sphere(w, &sphere, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        set_total_force(sphere, 42.0f, 0.0f, 0.0f);
        std::uint8_t* terrain = w.new_shape();
        w.configure_triangle_mesh_shape(terrain, 1, false, true);
        w.add_body(terrain, 0.0f, -1.0f, 0.0f, 0.0f, 128, 0xffff);
        const auto before_steps = g_original_steps.load();
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before_steps + 1);
        CHECK(read_total_force_x(sphere) == 42.0f);
        CHECK(any_log_contains("terrain mesh conversion failed"));
        engine.Shutdown();
    }
}

// ---- B6/R1 boat rim, terrain, constraints, sensor/kinematic -----------------
void test_boats_terrain_and_semantics() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);

    // Multi-subpart static terrain + DST boat rim/hull + fixed constraint.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        std::uint8_t* terrain = w.new_shape();
        const float terrain_scaling[3] = {2.0f, 1.0f, 2.0f};
        const float terrain_vertices[2][9] = {
                {0.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f, 0.0f, 0.0f, 2.0f},
                {10.0f, 0.0f, 0.0f, 11.0f, 0.0f, 0.0f, 10.0f, 0.0f, 1.0f},
        };
        w.configure_triangle_mesh_shape(terrain, 2, false, false, terrain_scaling,
                                        terrain_vertices);
        void* terrain_body = w.add_body(terrain, 0.0f, -2.0f, 0.0f, 0.0f, 128, 0xffff);
        CHECK(bridge.BodyMeshPartCount(terrain_body) == 2);
        PhysicsJoltSdk::MeshInfo mesh{};
        CHECK(bridge.BodyMeshPart(terrain_body, 0, &mesh));
        CHECK(mesh.triangle_count == 1 && mesh.index_size == 4);
        CHECK(std::fabs(mesh.scaling[0] - 2.0f) < 1e-6f);
        CHECK(std::fabs(mesh.scaling[2] - 2.0f) < 1e-6f);
        CHECK(bridge.BodyMeshPart(terrain_body, 1, &mesh));
        CHECK(mesh.triangle_count == 1);

        std::uint8_t* rim_shape = w.new_shape();
        w.configure_boat_rim_shape(rim_shape, 4.2f);
        void* rim_body = w.add_body(rim_shape, 0.0f, 0.0f, 0.0f, 1000.0f, 64, 2528, true);
        PhysicsJoltSdk::BodyInfo rim_info{};
        CHECK(bridge.BodyInfoAt(rim_body, &rim_info));
        CHECK(rim_info.shape.kind == PhysicsJoltSdk::ShapeKind::BoatRim);
        CHECK(std::fabs(rim_info.shape.radius - 4.2f) < 0.01f);

        std::uint8_t* hull_shape = w.new_shape();
        w.configure_cylinder_shape(hull_shape, 4.0f, 1.5f);
        std::uint8_t* hull_compound = w.new_shape();
        w.configure_single_child_compound(hull_compound, hull_shape, 0.0f, 1.5f, 0.0f);
        void* hull_body = w.add_body(hull_compound, 0.0f, 0.0f, 0.0f, 500.0f, 512, 736, false);
        PhysicsJoltSdk::BodyInfo hull_info{};
        CHECK(bridge.BodyInfoAt(hull_body, &hull_info));
        CHECK(hull_info.shape.kind == PhysicsJoltSdk::ShapeKind::Cylinder);
        CHECK(std::fabs(hull_info.shape.offset[1] - 1.5f) < 1e-4f);
        w.add_constraint(rim_body, hull_body, 11, true);

        // Scaled second subpart spans world x [20,22], z [0,2] at y=-2.
        std::uint8_t* probe_shape = w.new_shape();
        w.configure_sphere_shape(probe_shape, 0.5f);
        void* probe_body = w.add_body(probe_shape, 21.0f, -1.0f, 0.5f, 1.0f, 1, 0xffff);

        for (int i = 0; i < 60; ++i)
            CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == 0);
        CHECK(engine.stats().steps == 60);
        CHECK(engine.stats().worlds_refused == 0);
        CHECK(engine.stats().failures == 0);
        CHECK(!any_log_contains("skipping"));
        // The body collided with the scaled second subpart instead of falling through.
        CHECK(read_position_y(probe_body) < -1.2f);
        CHECK(read_position_y(probe_body) > -1.7f);

        auto** vt = world_clone_vtable(w);
        auto ray_fn = reinterpret_cast<RayFn>(vt[bb::world_vtable::kRayTest]);
        {
            FakeRayCallback cb;
            cb.vtable = g_ray_callback_vtable;
            const float from[4] = {20.5f, 1.0f, 1.5f, 0.0f};
            const float to[4] = {20.5f, -4.0f, 1.5f, 0.0f};
            ray_fn(w.world, from, to, &cb);
            CHECK(cb.add_calls == 1);
            CHECK(cb.hit_body == terrain_body);
            CHECK(cb.hit_fraction > 0.55f && cb.hit_fraction < 0.65f);
        }
        engine.Shutdown();
    }

    // Genuinely unsupported dynamic triangle mesh (outside boat rim profile)
    // refuses the whole world and leaves native Bullet active.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        std::uint8_t* mesh_shape = w.new_shape();
        w.configure_triangle_mesh_shape(mesh_shape, 1);
        w.add_body(mesh_shape, 0.0f, 2.0f, 0.0f, 1.0f, 1, 0xffff);
        const auto before = g_original_steps.load();
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);
        CHECK(load_at<void*>(w.world, 0) == static_cast<void*>(w.vtable));
        CHECK(engine.stats().worlds_refused >= 1);
        CHECK(any_log_contains("dynamic triangle mesh"));
        engine.Shutdown();
    }

    // Invalid multi-subpart mesh refuses cleanly.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        std::uint8_t* terrain = w.new_shape();
        w.configure_triangle_mesh_shape(terrain, 2, true, false);
        w.add_body(terrain, 0.0f, 0.0f, 0.0f, 0.0f, 128, 0xffff);
        const auto before = g_original_steps.load();
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);
        CHECK(any_log_contains("invalid triangle mesh"));
        engine.Shutdown();
    }

    // Post-takeover unsupported constraint refuses before native mutation.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        void* sphere = nullptr;
        add_plane_and_sphere(w, &sphere, 2.0f);
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        std::uint8_t* sphere2_shape = w.new_shape();
        w.configure_sphere_shape(sphere2_shape, 0.5f);
        void* sphere2 = w.add_body(sphere2_shape, 1.0f, 2.0f, 0.0f, 1.0f, 1, 0xffff);
        w.add_constraint(sphere, sphere2, 4, true); // hinge
        set_total_force(sphere, 42.0f, 0.0f, 0.0f);
        const auto before = g_original_steps.load();
        CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);
        CHECK(read_total_force_x(sphere) == 42.0f);
        CHECK(any_log_contains("unsupported constraint"));
        engine.Shutdown();
    }

    // Sensor (CF_NO_CONTACT_RESPONSE) does not get collision response.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        std::uint8_t* plane_shape = w.new_shape();
        w.configure_plane_shape(plane_shape);
        w.add_body(plane_shape, 0.0f, 0.0f, 0.0f, 0.0f, 2, 0xffff);
        std::uint8_t* sphere_shape = w.new_shape();
        w.configure_sphere_shape(sphere_shape, 0.5f);
        void* sensor = w.add_body(sphere_shape, 0.0f, 1.0f, 0.0f, 1.0f, 1, 0xffff, true,
                                  bb::CF_NO_CONTACT_RESPONSE);
        PhysicsJoltSdk::BodyInfo info{};
        CHECK(bridge.BodyInfoAt(sensor, &info));
        CHECK((info.collision_flags & bb::CF_NO_CONTACT_RESPONSE) != 0);
        for (int i = 0; i < 120; ++i)
            CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(engine.stats().steps == 120);
        CHECK(read_position_y(sensor) < -1.0f); // sensor passed through plane
        engine.Shutdown();
    }

    // Kinematic body is simulated as Jolt kinematic (moves by velocity).
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        engine.options.log_every = 1000;
        CHECK(engine.Initialize(&bridge, api));
        FakeWorld w;
        w.init();
        std::uint8_t* sphere_shape = w.new_shape();
        w.configure_sphere_shape(sphere_shape, 0.5f);
        void* kinematic = w.add_body(sphere_shape, 0.0f, 2.0f, 0.0f, 0.0f, 1, 0xffff, true,
                                     bb::CF_KINEMATIC_OBJECT | bb::CF_STATIC_OBJECT);
        set_linear_velocity(kinematic, 2.0f, 0.0f, 0.0f);
        PhysicsJoltSdk::BodyInfo info{};
        CHECK(bridge.BodyInfoAt(kinematic, &info));
        CHECK(info.kinematic == 1 && info.dynamic == 0);
        for (int i = 0; i < 30; ++i)
            CHECK(step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(engine.stats().steps == 30);
        CHECK(read_position_x(kinematic) > 0.2f);
        CHECK(g_original_steps.load() == 0);
        engine.Shutdown();
    }
}

// ---- B7 refusal cleanup, address reuse and max_worlds ----------------------
void test_fallback_cleanup_and_reuse() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    reset_globals();
    g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
    auto anchors = fake_anchors();
    Bridge bridge(anchors);
    Engine engine;
    engine.SetLogger(&capture_log, nullptr);
    engine.options.log_every = 1000;
    engine.options.max_worlds = 2;
    CHECK(engine.Initialize(&bridge, api));

    // Historical refused worlds must not exhaust max_worlds.
    std::vector<std::unique_ptr<FakeWorld>> refused;
    for (int i = 0; i < 5; ++i) {
        auto w = std::make_unique<FakeWorld>();
        w->init();
        std::uint8_t* compound = w->new_shape();
        w->configure_compound_shape(compound, 2);
        w->add_body(compound, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
        const auto before = g_original_steps.load();
        CHECK(step_world(*w, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);
        refused.push_back(std::move(w));
    }
    CHECK(engine.stats().worlds_refused >= 5);

    // Fallback, native destroy and address reuse with a valid world.
    {
        FakeWorld bad;
        bad.init();
        std::uint8_t* compound = bad.new_shape();
        bad.configure_compound_shape(compound, 2);
        bad.add_body(compound, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
        const auto before = g_original_steps.load();
        CHECK(step_world(bad, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before + 1);

        FakeWorld reused;
        reused.init(bad.world); // exact same address, new valid object
        add_plane_and_sphere(reused, nullptr, 2.0f);
        const auto before_valid = g_original_steps.load();
        CHECK(step_world(reused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before_valid);
        CHECK(engine.stats().steps >= 1);
        for (int i = 0; i < 5; ++i)
            CHECK(step_world(reused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        auto** reused_vt = world_clone_vtable(reused);
        call_world_dtor(reused_vt, reused.world, true);
    }

    // N4: active taken-over world -> runtime backend failure/fallback ->
    // restored native destructor -> exact-address reuse with a new valid world.
    {
        FakeWorld active;
        active.init();
        add_plane_and_sphere(active, nullptr, 2.0f);
        const auto before_takeover = g_original_steps.load();
        CHECK(step_world(active, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before_takeover);

        std::uint8_t* compound = active.new_shape();
        active.configure_compound_shape(compound, 2);
        active.add_body(compound, 0.0f, 0.0f, 0.0f, 1.0f, 1, 0xffff);
        const auto before_fallback = g_original_steps.load();
        CHECK(step_world(active, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before_fallback + 1);
        CHECK(load_at<void*>(active.world, 0) == static_cast<void*>(active.vtable));

        const auto before_native_dtor = g_original_dtor_deleting.load();
        call_world_dtor(active.vtable, active.world, true);
        CHECK(g_original_dtor_deleting.load() == before_native_dtor + 1);

        void* address = active.world;
        FakeWorld reused;
        reused.init(address); // exact same address, new valid object
        add_plane_and_sphere(reused, nullptr, 2.0f);
        const auto before_reuse = g_original_steps.load();
        CHECK(step_world(reused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == before_reuse);
        for (int i = 0; i < 5; ++i)
            CHECK(step_world(reused, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        auto** reused_vt = world_clone_vtable(reused);
        call_world_dtor(reused_vt, reused.world, true);
    }
    engine.Shutdown();
}

// ---- failure boundaries, decode refusal, loader, bad ABI -------------------
void test_failure_boundaries() {
    const DJApi* api = dj_get_api(DJ_ABI_VERSION);
    CHECK(api != nullptr);

    // Plugin absent: no provider installed, native step runs.
    {
        reset_globals();
        FakeWorld w;
        w.init();
        auto** vtable = reinterpret_cast<void**>(load_at<void*>(w.world, 0));
        auto step = reinterpret_cast<StepFn>(vtable[bb::world_vtable::kStepSimulation]);
        CHECK(step(w.world, 1.0f / 60.0f, 1, 1.0f / 60.0f) == 1);
        CHECK(g_original_steps.load() == 1);
    }
    // Missing provider (null contract) and missing backend (null API).
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(!engine.Initialize(nullptr, api));
        CHECK(!engine.Initialize(&bridge, nullptr));
        CHECK(!bridge.Installed());
        CHECK(any_log_contains("provider PhysicsJoltSdk unavailable"));
        CHECK(any_log_contains("backend dj_backend unavailable"));
    }
    // Wrong ABI/size refused.
    {
        reset_globals();
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        DJApi bad_version = *api;
        bad_version.version = 99;
        CHECK(!engine.Initialize(&bridge, &bad_version));
        DJApi bad_size = *api;
        bad_size.size = 4;
        CHECK(!engine.Initialize(&bridge, &bad_size));
        CHECK(!bridge.Installed());
        CHECK(any_log_contains("backend ABI refused"));
    }
    // R3: undecodable contact callback slot refuses installation.
    {
        reset_globals();
        std::memset(g_refresh_code, 0, sizeof(g_refresh_code));
        Bridge bad(physics_jolt::Anchors{reinterpret_cast<void*>(&fake_step_simulation),
                                         g_refresh_code});
        CHECK(bad.contact_callback_slot() == nullptr);
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(!engine.Initialize(&bad, api));
        CHECK(!bad.Installed());
        CHECK(any_log_contains("detour install refused"));
    }
    // R3: valid decoded slot whose current value is null is accepted and
    // reread dynamically at dispatch.
    {
        reset_globals();
        g_contact_callback_slot = nullptr;
        auto anchors = fake_anchors();
        Bridge bridge(anchors);
        CHECK(bridge.contact_callback_slot() != nullptr);
        CHECK(!bridge.HasContactCallback());
        Engine engine;
        engine.SetLogger(&capture_log, nullptr);
        CHECK(engine.Initialize(&bridge, api));
        CHECK(bridge.Installed());
        g_contact_callback_slot = reinterpret_cast<void*>(&fake_contact_callback);
        CHECK(bridge.HasContactCallback());
        FakeWorld w;
        w.init();
        add_plane_and_sphere(w, nullptr, 0.8f);
        const auto before = g_original_steps.load();
        for (int i = 0; i < 100 && g_contacts_dispatched.load() == 0; ++i)
            step_world(w, 1.0f / 60.0f, 1, 1.0f / 60.0f);
        CHECK(g_contacts_dispatched.load() > 0);
        CHECK(g_original_steps.load() == before);
        engine.Shutdown();
    }
    // N3: loader closes provisional dlopen handle on missing symbol/wrong ABI.
    {
        const char* no_symbol = DS_TEST_BAD_BACKEND_NO_SYMBOL;
        const char* bad_abi = DS_TEST_BAD_BACKEND_BAD_ABI;
        const DJApi* loaded = nullptr;
        void* handle = reinterpret_cast<void*>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendFile(no_symbol, &loaded, &handle, error));
        CHECK(loaded == nullptr && handle == nullptr);
        CHECK(error.find("dj_get_api") != std::string::npos);
#if defined(_WIN32)
        CHECK(GetModuleHandleW(ds::util::path_from_utf8(no_symbol).filename().wstring().c_str()) ==
              nullptr);
#else
        CHECK(dlopen(no_symbol, RTLD_NOW | RTLD_NOLOAD) == nullptr);
#endif
        error.clear();
        handle = reinterpret_cast<void*>(0x1);
        CHECK(!physics_jolt_plugin::LoadBackendFile(bad_abi, &loaded, &handle, error));
        CHECK(loaded == nullptr && handle == nullptr);
        CHECK(error.find("ABI") != std::string::npos);
#if defined(_WIN32)
        CHECK(GetModuleHandleW(ds::util::path_from_utf8(bad_abi).filename().wstring().c_str()) ==
              nullptr);
#else
        CHECK(dlopen(bad_abi, RTLD_NOW | RTLD_NOLOAD) == nullptr);
#endif
        error.clear();
        handle = reinterpret_cast<void*>(0x1);
#if defined(_WIN32)
        CHECK(!physics_jolt_plugin::LoadBackendFile("nonexistent_dj_backend_xyz.dll",
                                                    &loaded, &handle, error));
#else
        CHECK(!physics_jolt_plugin::LoadBackendFile("/nonexistent/libdj_backend.so",
                                                    &loaded, &handle, error));
#endif
        CHECK(loaded == nullptr && handle == nullptr && !error.empty());
    }
}

void close_backend_handle(void *handle) {
    physics_jolt_plugin::UnloadBackendHandle(handle);
}

bool make_test_link(const std::filesystem::path &link, const std::filesystem::path &target) {
#if defined(_WIN32)
    std::error_code ec;
    std::filesystem::create_symlink(target, link, ec);
    if (!ec) return true;
    // No symlink privilege: a junction is still a reparse point (no admin needed).
    std::wstring command = L"cmd.exe /c mklink /J \"" + link.wstring() + L"\" \"" +
                           target.wstring() + L"\"";
    STARTUPINFOW info{};
    info.cb = sizeof(info);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &info, &process))
        return false;
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code == 0 && GetFileAttributesW(link.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
    std::error_code ec;
    std::filesystem::create_symlink(target, link, ec);
    return !ec;
#endif
}

void remove_test_link(const std::filesystem::path &link) {
    std::error_code ec;
    std::filesystem::remove(link, ec);
}

bool copy_test_file(const std::filesystem::path &from, const std::filesystem::path &to) {
    std::error_code ec;
    std::filesystem::create_directories(to.parent_path(), ec);
    std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        std::fprintf(stderr, "copy %s -> %s failed: %s\n", from.string().c_str(),
                     to.string().c_str(), ec.message().c_str());
        return false;
    }
    return true;
}

// plugin_physics_jolt resolves dj_backend only from its own plugin directory
// (never deps/ or PATH), fails cleanly when missing, and materializes the
// Windows ".pkg" twin pair (dj_backend.dll + Jolt.dll) safely.
void test_plugin_directory_backend_resolution() {
    namespace fs = std::filesystem;
    const fs::path base = fs::temp_directory_path() / "ds_physics_jolt_resolution";
    std::error_code ec;
    fs::remove_all(base, ec);
#if defined(_WIN32)
    constexpr const char *module_name = "plugin_physics_jolt.dll";
#else
    constexpr const char *module_name = "plugin_physics_jolt.so";
#endif
    const auto pkg_twin = [](const fs::path &pkg, const fs::path &name) {
        fs::path twin = pkg / name;
        twin += ".pkg";
        return twin;
    };
    const fs::path backend_src{DS_TEST_REAL_DJ_BACKEND};
#if defined(DS_TEST_REAL_JOLT)
    const fs::path jolt_src{DS_TEST_REAL_JOLT};
#endif

    // Co-located backend loads from the plugin directory.
#if defined(_WIN32)
    const fs::path pkg_a = base / "colocated" / "plugins" / "plugin_physics_jolt";
    CHECK(copy_test_file(backend_src, pkg_a / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
    CHECK(copy_test_file(jolt_src, pkg_a / jolt_src.filename()));
#endif
    const fs::path colocated_module = pkg_a / module_name;
#else
    // A temp copy of libJolt.so has a different inode than the one linked into
    // this process, so loading and dlclosing it corrupts the linked copy at
    // exit. Load the staged sibling; test_physics_jolt_cold covers temp copies.
    const fs::path colocated_module = backend_src.parent_path() / module_name;
#endif
    {
        const DJApi *api = nullptr;
        void *handle = nullptr;
        std::string error;
        CHECK(physics_jolt_plugin::LoadBackendBesidePluginModule(colocated_module, &api,
                                                                 &handle, error));
        if (!api || !handle) {
            std::fprintf(stderr, "co-located backend failed: %s\n", error.c_str());
        }
        CHECK(api != nullptr);
        CHECK(handle != nullptr);
        close_backend_handle(handle);
    }
#if !defined(_WIN32)
    // A conflicting (different-inode) libJolt.so already loaded in this
    // process is refused before any second mapping.
    {
        const fs::path pkg_conflict = base / "conflict" / "plugins" / "plugin_physics_jolt";
        CHECK(copy_test_file(backend_src, pkg_conflict / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(jolt_src, pkg_conflict / jolt_src.filename()));
#else
        // No real Jolt path known: copy the sibling the test process linked.
        CHECK(copy_test_file(backend_src.parent_path() / "libJolt.so",
                             pkg_conflict / "libJolt.so"));
#endif
        const DJApi *api = reinterpret_cast<const DJApi *>(0x1);
        void *handle = reinterpret_cast<void *>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(
            pkg_conflict / module_name, &api, &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(error.find("conflicting") != std::string::npos);
    }
#endif

    // Missing backend fails cleanly with null outputs and a diagnostic.
    {
        const fs::path pkg_missing = base / "missing" / "plugins" / "plugin_physics_jolt";
        const DJApi *api = reinterpret_cast<const DJApi *>(0x1);
        void *handle = reinterpret_cast<void *>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(
            pkg_missing / module_name, &api, &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(!error.empty());
    }

    // A symlinked/junctioned plugin directory is rejected before any load or
    // materialization through it.
    {
        const fs::path real_pkg = base / "linked-real" / "plugin_physics_jolt";
        fs::create_directories(real_pkg, ec);
        CHECK(copy_test_file(backend_src, pkg_twin(real_pkg, backend_src.filename())));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(jolt_src, pkg_twin(real_pkg, jolt_src.filename())));
#endif
        const fs::path linked_pkg = base / "linked-real" / "plugin_link";
        CHECK(make_test_link(linked_pkg, real_pkg));
        const DJApi *api = reinterpret_cast<const DJApi *>(0x1);
        void *handle = reinterpret_cast<void *>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(
            linked_pkg / module_name, &api, &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(error.find("symbolic link or reparse point") != std::string::npos);
        // Never materialized through the linked directory.
        CHECK(!fs::exists(real_pkg / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(!fs::exists(real_pkg / jolt_src.filename()));
#endif
        remove_test_link(linked_pkg);
    }

    // A symlinked/junctioned backend file is rejected.
    {
        const fs::path pkg = base / "linked-backend" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        const fs::path outside_dir = base / "linked-backend" / "outside";
        fs::create_directories(outside_dir, ec);
        CHECK(copy_test_file(backend_src, outside_dir / backend_src.filename()));
        CHECK(make_test_link(pkg / backend_src.filename(), outside_dir));
        const DJApi *api = reinterpret_cast<const DJApi *>(0x1);
        void *handle = reinterpret_cast<void *>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(pkg / module_name, &api,
                                                                  &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(error.find("symbolic link or reparse point backend") != std::string::npos);
        remove_test_link(pkg / backend_src.filename());
    }

#if defined(DS_TEST_REAL_JOLT)
    // A symlinked/junctioned co-located Jolt is rejected even when the backend
    // itself is a regular file.
    {
        const fs::path pkg = base / "linked-jolt" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
        const fs::path outside_dir = base / "linked-jolt" / "outside";
        fs::create_directories(outside_dir, ec);
        CHECK(copy_test_file(jolt_src, outside_dir / jolt_src.filename()));
        CHECK(make_test_link(pkg / jolt_src.filename(), outside_dir));
        const DJApi *api = reinterpret_cast<const DJApi *>(0x1);
        void *handle = reinterpret_cast<void *>(0x1);
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(pkg / module_name, &api,
                                                                  &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(error.find("symbolic link or reparse point") != std::string::npos);
        remove_test_link(pkg / jolt_src.filename());
    }
#endif

    // A legacy deps/ backend is never found when the plugin directory is empty.
    {
        const fs::path root = base / "deps-fallback";
        const fs::path pkg = root / "plugins" / "plugin_physics_jolt";
        const fs::path deps = root / "deps";
        fs::create_directories(pkg, ec);
        fs::create_directories(deps, ec);
        CHECK(copy_test_file(backend_src, deps / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(jolt_src, deps / jolt_src.filename()));
#endif
        const DJApi *api = nullptr;
        void *handle = nullptr;
        std::string error;
        CHECK(!physics_jolt_plugin::LoadBackendBesidePluginModule(pkg / module_name, &api,
                                                                  &handle, error));
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(!error.empty());
    }

#if defined(_WIN32)
    // Windows packaged layout: canonical files are materialized from ".pkg"
    // twins before LoadLibrary, then loaded from the plugin directory.
    {
        const fs::path pkg = base / "packaged" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / (backend_src.filename().string() + ".pkg")));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(jolt_src, pkg / (jolt_src.filename().string() + ".pkg")));
#endif
        CHECK(!fs::exists(pkg / backend_src.filename()));
        const DJApi *api = nullptr;
        void *handle = nullptr;
        std::string error;
        CHECK(physics_jolt_plugin::LoadBackendBesidePluginModule(pkg / module_name, &api,
                                                                 &handle, error));
        CHECK(api != nullptr);
        CHECK(handle != nullptr);
        CHECK(fs::exists(pkg / backend_src.filename()));
        close_backend_handle(handle);
    }
#endif

    fs::remove_all(base, ec);
}

} // namespace

int main() {
    gum_init_embedded();
    build_refresh_code();
    test_adapter();
    test_bridge_basic();
    test_msvc_abi_specifics();
    test_queries();
    test_ray_flags_and_terrain();
    test_lifecycle();
    test_destructor_drain_threads();
    test_compound();
    test_forces_and_faults();
    test_boats_terrain_and_semantics();
    test_fallback_cleanup_and_reuse();
    test_failure_boundaries();
    test_plugin_directory_backend_resolution();
    if (g_failures == 0) {
        std::printf("physics_jolt bridge + engine tests passed\n");
        return 0;
    }
    for (const auto& line : g_logs) std::fprintf(stderr, "log: %s\n", line.c_str());
    std::fprintf(stderr, "%d physics_jolt check(s) failed\n", g_failures);
    return 1;
}
