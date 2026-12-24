#include "Bridge.hpp"

#include "BulletLayout.hpp"

#include <frida-gum.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace physics_jolt {

namespace {

namespace bullet = physics_jolt::bullet;

// ---- Bullet 2.82 query callback ABI (Itanium x86_64) ----------------------
struct RayResultCallbackAbi {
    void** vtable;                    // 0x00
    float closest_hit_fraction;       // 0x08
    const void* collision_object;     // 0x10
    short collision_filter_group;     // 0x18
    short collision_filter_mask;      // 0x1a
    unsigned int flags;               // 0x1c
};
static_assert(offsetof(RayResultCallbackAbi, closest_hit_fraction) == 0x8);
static_assert(offsetof(RayResultCallbackAbi, collision_object) == 0x10);
static_assert(offsetof(RayResultCallbackAbi, collision_filter_group) == 0x18);
static_assert(offsetof(RayResultCallbackAbi, collision_filter_mask) == 0x1a);
static_assert(offsetof(RayResultCallbackAbi, flags) == 0x1c);

#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
// MSVC btCollisionWorld::LocalRayResult is 16-byte aligned and 0x30 bytes.
struct alignas(16) LocalRayResultAbi {
    const void* collision_object;     // 0x00
    void* local_shape_info;           // 0x08
    float hit_normal_local[4];        // 0x10
    float hit_fraction;               // 0x20
};
static_assert(sizeof(LocalRayResultAbi) == 0x30);
#else
struct LocalRayResultAbi {
    const void* collision_object;     // 0x00
    void* local_shape_info;           // 0x08
    float hit_normal_local[4];        // 0x10
    float hit_fraction;               // 0x20
};
static_assert(sizeof(LocalRayResultAbi) == 0x28);
#endif
static_assert(offsetof(LocalRayResultAbi, hit_normal_local) == 0x10);
static_assert(offsetof(LocalRayResultAbi, hit_fraction) == 0x20);

struct BroadphaseProxyAbi {
    void* client_object;              // 0x00
    short collision_filter_group;     // 0x08
    short collision_filter_mask;      // 0x0a
};
static_assert(offsetof(BroadphaseProxyAbi, collision_filter_group) == 8);

struct alignas(16) ManifoldPointAbi {
    unsigned char bytes[0xc0];
};
static_assert(sizeof(ManifoldPointAbi) == 0xc0);

using StepFn = int (*)(void*, float, int, float);
using VoidMemberFn = void (*)(void*);
using RayTestFn = void (*)(void*, const void*, const void*, void*);
using AabbTestFn = void (*)(void*, const void*, const void*, void*);
using BroadRayFn = void (*)(void*, const void*, const void*, void*, const void*, const void*);
using ContactProcessedFn = bool (*)(void*, void*, void*);
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
using ScalarDeletingDtorFn = void* (*)(void*, unsigned int);
#endif

// ---- quaternion <-> Bullet btMatrix3x3 (3 rows, 16-byte stride) ------------
struct Quat {
    float x = 0, y = 0, z = 0, w = 1;
};

Quat matrix_to_quat(float m[3][3]) {
    const float trace = m[0][0] + m[1][1] + m[2][2];
    Quat q;
    if (trace > 0.0f) {
        const float s = std::sqrt(trace + 1.0f) * 2.0f;
        q.w = 0.25f * s;
        q.x = (m[2][1] - m[1][2]) / s;
        q.y = (m[0][2] - m[2][0]) / s;
        q.z = (m[1][0] - m[0][1]) / s;
    } else if (m[0][0] > m[1][1] && m[0][0] > m[2][2]) {
        const float s = std::sqrt(1.0f + m[0][0] - m[1][1] - m[2][2]) * 2.0f;
        q.w = (m[2][1] - m[1][2]) / s;
        q.x = 0.25f * s;
        q.y = (m[0][1] + m[1][0]) / s;
        q.z = (m[0][2] + m[2][0]) / s;
    } else if (m[1][1] > m[2][2]) {
        const float s = std::sqrt(1.0f + m[1][1] - m[0][0] - m[2][2]) * 2.0f;
        q.w = (m[0][2] - m[2][0]) / s;
        q.x = (m[0][1] + m[1][0]) / s;
        q.y = 0.25f * s;
        q.z = (m[1][2] + m[2][1]) / s;
    } else {
        const float s = std::sqrt(1.0f + m[2][2] - m[0][0] - m[1][1]) * 2.0f;
        q.w = (m[1][0] - m[0][1]) / s;
        q.x = (m[0][2] + m[2][0]) / s;
        q.y = (m[1][2] + m[2][1]) / s;
        q.z = 0.25f * s;
    }
    const float len = std::sqrt(q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w);
    if (!(len > 0.0f) || !std::isfinite(len)) return Quat{};
    q.x /= len;
    q.y /= len;
    q.z /= len;
    q.w /= len;
    return q;
}

void quat_to_matrix(const float r[4], float m[3][3]) {
    const float x = r[0], y = r[1], z = r[2], w = r[3];
    const float xx = x * x, yy = y * y, zz = z * z;
    const float xy = x * y, xz = x * z, yz = y * z;
    const float wx = w * x, wy = w * y, wz = w * z;
    m[0][0] = 1.0f - 2.0f * (yy + zz);
    m[0][1] = 2.0f * (xy - wz);
    m[0][2] = 2.0f * (xz + wy);
    m[1][0] = 2.0f * (xy + wz);
    m[1][1] = 1.0f - 2.0f * (xx + zz);
    m[1][2] = 2.0f * (yz - wx);
    m[2][0] = 2.0f * (xz - wy);
    m[2][1] = 2.0f * (yz + wx);
    m[2][2] = 1.0f - 2.0f * (xx + yy);
}

void read_transform(const void* body, std::size_t offset, float pos[3], float quat[4]) {
    float m[3][3];
    for (int r = 0; r < 3; ++r)
        for (int c = 0; c < 3; ++c)
            m[r][c] = bullet::load_f32(body, offset + static_cast<std::size_t>(r) * 16 +
                                                 static_cast<std::size_t>(c) * 4);
    bullet::read_vec3(body, offset + 0x30, pos);
    const Quat q = matrix_to_quat(m);
    quat[0] = q.x;
    quat[1] = q.y;
    quat[2] = q.z;
    quat[3] = q.w;
}

void write_transform(void* body, std::size_t offset, const float pos[3], const float rot[4]) {
    float m[3][3];
    quat_to_matrix(rot, m);
    for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c)
            bullet::store_f32(body, offset + static_cast<std::size_t>(r) * 16 +
                                          static_cast<std::size_t>(c) * 4, m[r][c]);
        bullet::store_f32(body, offset + static_cast<std::size_t>(r) * 16 + 12, 0.0f);
    }
    bullet::write_vec3(body, offset + 0x30, pos);
    bullet::store_f32(body, offset + 0x3c, 0.0f);
}

PhysicsJoltSdk::ShapeInfo read_shape(const void* shape, int depth = 0) {
    PhysicsJoltSdk::ShapeInfo info{};
    if (!shape) {
        info.kind = PhysicsJoltSdk::ShapeKind::Unknown;
        return info;
    }
    const int type = bullet::load<std::int32_t>(shape, bullet::shape::kShapeType);
    const float margin = bullet::load_f32(shape, bullet::shape::kCollisionMargin);
    const float sx = bullet::load_f32(shape, bullet::shape::kLocalScaling + 0);
    const float sy = bullet::load_f32(shape, bullet::shape::kLocalScaling + 4);
    const float sz = bullet::load_f32(shape, bullet::shape::kLocalScaling + 8);
    float implicit[3];
    bullet::read_vec3(shape, bullet::shape::kImplicitDimensions, implicit);
    switch (type) {
        case bullet::SHAPE_BOX: {
            info.kind = PhysicsJoltSdk::ShapeKind::Box;
            for (int i = 0; i < 3; ++i) info.half_extent[i] = implicit[i] + margin;
            break;
        }
        case bullet::SHAPE_SPHERE: {
            info.kind = PhysicsJoltSdk::ShapeKind::Sphere;
            info.radius = implicit[0] * sx;
            break;
        }
        case bullet::SHAPE_CAPSULE: {
            const int up = bullet::load<std::int32_t>(shape, bullet::shape::kUpAxis);
            info.kind = PhysicsJoltSdk::ShapeKind::Capsule;
            info.up_axis = static_cast<unsigned int>(up);
            if (up >= 0 && up < 3) {
                const int radius_axis = (up + 2) % 3;
                const float scale = radius_axis == 0 ? sx : radius_axis == 1 ? sy : sz;
                info.radius = implicit[radius_axis] * scale;
                info.half_height = implicit[up] * (up == 0 ? sx : up == 1 ? sy : sz);
            }
            break;
        }
        case bullet::SHAPE_CYLINDER: {
            const int up = bullet::load<std::int32_t>(shape, bullet::shape::kUpAxis);
            info.kind = PhysicsJoltSdk::ShapeKind::Cylinder;
            info.up_axis = static_cast<unsigned int>(up);
            for (int i = 0; i < 3; ++i) info.half_extent[i] = implicit[i] + margin;
            if (up >= 0 && up < 3) {
                const int radius_axis = (up + 2) % 3;
                info.radius = info.half_extent[radius_axis];
                info.half_height = info.half_extent[up];
            }
            break;
        }
        case bullet::SHAPE_STATIC_PLANE: {
            info.kind = PhysicsJoltSdk::ShapeKind::Plane;
            bullet::read_vec3(shape, bullet::shape::kPlaneNormal, info.plane_normal);
            info.plane_constant = bullet::load_f32(shape, bullet::shape::kPlaneConstant);
            break;
        }
        case bullet::SHAPE_COMPOUND: {
            const int children = bullet::load<std::int32_t>(shape, bullet::shape::kCompoundChildrenSize);
            info.child_count = children > 0 ? static_cast<unsigned int>(children) : 0u;
            if (depth >= 8 || children != 1) {
                info.kind = PhysicsJoltSdk::ShapeKind::Compound;
                break;
            }
            const void* child = bullet::load<const void*>(shape, bullet::shape::kCompoundChildrenData);
            const void* child_shape = child
                    ? bullet::load<const void*>(child, bullet::shape::kCompoundChildShape) : nullptr;
            if (!child || !child_shape ||
                !bullet::read_basis_identity(child, bullet::shape::kCompoundChildTransform)) {
                info.kind = PhysicsJoltSdk::ShapeKind::Compound;
                break;
            }
            PhysicsJoltSdk::ShapeInfo nested = read_shape(child_shape, depth + 1);
            if (nested.kind == PhysicsJoltSdk::ShapeKind::Compound ||
                nested.kind == PhysicsJoltSdk::ShapeKind::Unknown) {
                info = nested;
                info.child_count = 1;
                break;
            }
            float origin[3] = {0.0f, 0.0f, 0.0f};
            bullet::read_vec3(child, bullet::shape::kCompoundChildTransformOrigin, origin);
            for (int i = 0; i < 3; ++i) nested.offset[i] += origin[i];
            nested.child_count = 1;
            return nested;
        }
        case bullet::SHAPE_CONVEX_HULL:
            info.kind = PhysicsJoltSdk::ShapeKind::ConvexHull;
            break;
        case bullet::SHAPE_TRIANGLE_MESH:
        case 22: // SCALED_TRIANGLE_MESH_SHAPE_PROXYTYPE
        case 24: // TERRAIN_SHAPE_PROXYTYPE
            info.kind = PhysicsJoltSdk::ShapeKind::TriangleMesh;
            break;
        default:
            info.kind = PhysicsJoltSdk::ShapeKind::Unknown;
            break;
    }
    return info;
}

const void* unwrap_mesh_shape(const void* shape, int depth = 0) {
    if (!shape || depth > 8) return nullptr;
    const int type = bullet::load<std::int32_t>(shape, bullet::shape::kShapeType);
    if (type == bullet::SHAPE_TRIANGLE_MESH) return shape;
    if (type != bullet::SHAPE_COMPOUND) return nullptr;
    if (bullet::load<std::int32_t>(shape, bullet::shape::kCompoundChildrenSize) != 1)
        return nullptr;
    const void* child = bullet::load<const void*>(shape, bullet::shape::kCompoundChildrenData);
    if (!child || !bullet::read_basis_identity(child, bullet::shape::kCompoundChildTransform))
        return nullptr;
    const void* child_shape = bullet::load<const void*>(child, bullet::shape::kCompoundChildShape);
    return unwrap_mesh_shape(child_shape, depth + 1);
}

std::uint64_t read_vtable_slot(const void* world, std::size_t slot) {
    if (!world) return 0;
    const std::uintptr_t vtable = bullet::load<std::uintptr_t>(world, 0);
    if (!vtable) return 0;
    return bullet::load<std::uintptr_t>(reinterpret_cast<const void*>(vtable),
                                        slot * sizeof(void*));
}

// Decode gContactProcessedCallback from the RIP-relative load in
// btPersistentManifold::refreshContactPoints.
//   Linux/Itanium 768999: mov rax,[rip+disp] ; test ; je ; mov rdx,[r12+0x310]
//     48 8B 05 disp32 48 85 C0 74 ?? 49 8B 94 24 10 03 00 00
//   Windows/MSVC 27588026: mov rax,[rip+disp] ; test ; je +0x14 ;
//     mov r8,[rdi+0x318] ; mov rdx,[rdi+0x310]
//     48 8B 05 disp32 48 85 C0 74 14 4C 8B 87 18 03 00 00 48 8B 97 10 03 00 00
void** decode_contact_callback_slot(void* refresh) {
    if (!refresh) return nullptr;
    const auto* code = static_cast<const std::uint8_t*>(refresh);
    const auto decode = [&](std::size_t i) -> void** {
        std::int32_t disp = 0;
        std::memcpy(&disp, code + i + 3, sizeof(disp));
        const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(refresh) + i + 7;
        const std::uintptr_t target = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(next) + static_cast<std::intptr_t>(disp));
        return reinterpret_cast<void**>(target);
    };
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
    constexpr std::size_t kPatternSize = 26;
    constexpr std::uint8_t kPrefix[3] = {0x48, 0x8B, 0x05};
    constexpr std::uint8_t kTest[3] = {0x48, 0x85, 0xC0};
    constexpr std::uint8_t kSuffix0[7] = {0x4C, 0x8B, 0x87, 0x18, 0x03, 0x00, 0x00};
    constexpr std::uint8_t kSuffix1[7] = {0x48, 0x8B, 0x97, 0x10, 0x03, 0x00, 0x00};
    for (std::size_t i = 0; i + kPatternSize <= 0x300; ++i) {
        if (std::memcmp(code + i, kPrefix, sizeof(kPrefix)) != 0) continue;
        if (std::memcmp(code + i + 7, kTest, sizeof(kTest)) != 0) continue;
        if (code[i + 10] != 0x74 || code[i + 11] != 0x14) continue;
        if (std::memcmp(code + i + 12, kSuffix0, sizeof(kSuffix0)) != 0) continue;
        if (std::memcmp(code + i + 19, kSuffix1, sizeof(kSuffix1)) != 0) continue;
        return decode(i);
    }
#else
    constexpr std::size_t kPatternSize = 20;
    constexpr std::uint8_t kPrefix[11] = {0x48, 0x8B, 0x05, 0,    0,    0,    0,
                                          0x48, 0x85, 0xC0, 0x74};
    constexpr std::uint8_t kSuffix[8] = {0x49, 0x8B, 0x94, 0x24, 0x10, 0x03, 0x00, 0x00};
    for (std::size_t i = 0; i + kPatternSize <= 0x300; ++i) {
        if (std::memcmp(code + i, kPrefix, 3) != 0) continue;
        if (std::memcmp(code + i + 7, kPrefix + 7, 3) != 0) continue;
        if (code[i + 10] != 0x74) continue;
        if (std::memcmp(code + i + 12, kSuffix, sizeof(kSuffix)) != 0) continue;
        return decode(i);
    }
#endif
    return nullptr;
}

void* broadphase_proxy_for(const void* body, BroadphaseProxyAbi& fallback) {
    if (!body) return nullptr;
    const auto* proxy = bullet::load<const void*>(body, bullet::object::kBroadphaseHandle);
    if (proxy) return const_cast<void*>(proxy);
    std::memset(&fallback, 0, sizeof(fallback));
    fallback.client_object = const_cast<void*>(body);
    fallback.collision_filter_group =
            static_cast<short>(bullet::filter::kDefault);
    fallback.collision_filter_mask = static_cast<short>(bullet::filter::kAll);
    return &fallback;
}

bool callback_needs_collision(const RayResultCallbackAbi* callback, void* proxy) {
    if (!callback || !callback->vtable) return true;
    auto *fn = reinterpret_cast<bool (*)(const void*, void*)>(
            callback->vtable[bullet::callback_vtable::kNeedsCollision]);
    return fn ? fn(callback, proxy) : true;
}

float callback_add_ray_result(RayResultCallbackAbi* callback, const PhysicsJoltSdk::RayHit& hit) {
    if (!callback || !callback->vtable) return 0.0f;
    LocalRayResultAbi local{};
    local.collision_object = hit.body;
    local.local_shape_info = nullptr;
    local.hit_normal_local[0] = hit.normal[0];
    local.hit_normal_local[1] = hit.normal[1];
    local.hit_normal_local[2] = hit.normal[2];
    local.hit_normal_local[3] = 0.0f;
    local.hit_fraction = hit.fraction;
    auto *fn = reinterpret_cast<float (*)(void*, LocalRayResultAbi*, bool)>(
            callback->vtable[bullet::callback_vtable::kAddSingleResult]);
    return fn ? fn(callback, &local, true) : 0.0f;
}

struct QueryContext {
    void* world = nullptr;
    RayResultCallbackAbi* ray_cb = nullptr;
    void* broadphase_cb = nullptr;
};

} // namespace

struct Bridge::Impl {
    struct WorldEntry {
        void* world = nullptr;
        void** original_vtable = nullptr;
        void** clone_storage = nullptr;
        void** clone_vtable = nullptr;
        void* broadphase = nullptr;
        void** original_broadphase_vtable = nullptr;
        void** clone_broadphase_storage = nullptr;
        void** clone_broadphase_vtable = nullptr;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        ScalarDeletingDtorFn original_scalar_dtor = nullptr;
#else
        VoidMemberFn original_dtor[2] = {nullptr, nullptr};
#endif
        unsigned int dtor_flags = 0;
        RayTestFn original_ray_test = nullptr;
        BroadRayFn original_bp_ray_test = nullptr;
        AabbTestFn original_bp_aabb_test = nullptr;
        bool taken_over = false;
        unsigned int in_flight = 0;
        bool destroy_requested = false;
        int dtor_which = 0;
        bool finalized = false;
    };

    Anchors anchors;
    std::mutex mutex;
    std::condition_variable cv;
    PhysicsJoltSdk::IPhysicsJoltCallbacks* callbacks = nullptr;
    GumInterceptor* interceptor = nullptr;
    StepFn original_step = nullptr;
    void** contact_slot = nullptr;
    std::atomic<unsigned long long> contact_dispatches{0};
    bool installed = false;
    bool uninstall_requested = false;
    bool finalizing = false;
    unsigned int active_calls = 0;
    std::unordered_map<void*, std::shared_ptr<WorldEntry>> worlds;

    static std::atomic<Impl*>& active() {
        static std::atomic<Impl*> instance{nullptr};
        return instance;
    }

    static thread_local unsigned int t_step_depth;
    static thread_local std::vector<const Impl*> t_call_impls;

    static bool on_current_thread(const Impl* impl) {
        for (const Impl* item : t_call_impls)
            if (item == impl) return true;
        return false;
    }

    static bool IsOriginalPhysicsWorld(const void* world, const Anchors& anchors) {
        if (!world || !anchors.step_simulation) return false;
        const std::uintptr_t slot =
                read_vtable_slot(world, bullet::world_vtable::kStepSimulation);
        return slot == reinterpret_cast<std::uintptr_t>(anchors.step_simulation);
    }

    bool IsOwnStepThunk(const void* world) const {
        if (!world) return false;
        const std::uintptr_t slot =
                read_vtable_slot(world, bullet::world_vtable::kStepSimulation);
        return slot == reinterpret_cast<std::uintptr_t>(&Impl::step_thunk);
    }

    struct CallScope {
        Impl* impl = nullptr;
        std::shared_ptr<WorldEntry> entry;
        CallScope() = default;
        CallScope(const CallScope&) = delete;
        CallScope& operator=(const CallScope&) = delete;
        CallScope(CallScope&& other) noexcept
                : impl(other.impl), entry(std::move(other.entry)) {
            other.impl = nullptr;
        }
        CallScope& operator=(CallScope&&) = delete;
        ~CallScope() { Release(); }
        void Release() {
            if (impl) {
                Impl* owner = impl;
                impl = nullptr;
                auto held = std::move(entry);
                owner->ReleaseCall(owner, held);
            }
        }
        static CallScope Adopt(Impl* owner, std::shared_ptr<WorldEntry> e) {
            CallScope scope;
            scope.impl = owner;
            scope.entry = std::move(e);
            return scope;
        }
    };

    enum class AcquireResult { Acquired, PendingDestroy, NotFound };

    static void ReleaseLifecycle(Impl* impl) {
        bool do_uninstall = false;
        {
            std::lock_guard lock(impl->mutex);
            if (impl->active_calls) --impl->active_calls;
            if (impl->active_calls == 0 && impl->uninstall_requested && !impl->finalizing)
                do_uninstall = true;
        }
        impl->cv.notify_all();
        if (do_uninstall) CompleteUninstall(impl);
    }

    void ReleaseCall(Impl* impl, const std::shared_ptr<WorldEntry>& entry) {
        std::shared_ptr<WorldEntry> to_finalize;
        {
            std::lock_guard lock(impl->mutex);
            if (entry) {
                if (entry->in_flight) --entry->in_flight;
                if (entry->in_flight == 0 && entry->destroy_requested && !entry->finalized) {
                    entry->finalized = true;
                    auto it = impl->worlds.find(entry->world);
                    if (it != impl->worlds.end() && it->second == entry) impl->worlds.erase(it);
                    to_finalize = entry;
                }
            }
        }
        // Keep this entered-call count until finalization has returned.
        if (to_finalize) FinalizeDestroyed(impl, to_finalize);
        ReleaseLifecycle(impl);
    }

    static void* FinalizeDestroyed(Impl* impl, const std::shared_ptr<WorldEntry>& entry) {
        if (!entry) return nullptr;
        void* world = entry->world;
        if (entry->original_vtable) {
            void* original = entry->original_vtable;
            std::memcpy(world, &original, sizeof(original));
        }
        if (entry->broadphase && entry->original_broadphase_vtable) {
            void* original = entry->original_broadphase_vtable;
            std::memcpy(entry->broadphase, &original, sizeof(original));
        }
        delete[] entry->clone_storage;
        delete[] entry->clone_broadphase_storage;
        entry->clone_storage = nullptr;
        entry->clone_vtable = nullptr;
        entry->clone_broadphase_storage = nullptr;
        entry->clone_broadphase_vtable = nullptr;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        const ScalarDeletingDtorFn original_dtor = entry->original_scalar_dtor;
        const unsigned int flags = entry->dtor_flags;
        entry->original_scalar_dtor = nullptr;
#else
        const int which = entry->dtor_which;
        const VoidMemberFn original_dtor =
                (which == 1 && entry->original_dtor[1]) ? entry->original_dtor[1]
                                                        : entry->original_dtor[0];
        entry->original_dtor[0] = nullptr;
        entry->original_dtor[1] = nullptr;
#endif
        entry->original_vtable = nullptr;
        entry->original_broadphase_vtable = nullptr;
        const bool pushed = impl && !on_current_thread(impl);
        if (pushed) t_call_impls.push_back(impl);
        void* result = nullptr;
        if (original_dtor) {
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
            result = original_dtor(world, flags);
#else
            original_dtor(world);
#endif
        }
        if (pushed) t_call_impls.pop_back();
        return result;
    }

    void ActivateLocked(WorldEntry& entry) {
        if (entry.clone_vtable) return;
        void* world = entry.world;
        void** original_vtable = nullptr;
        std::memcpy(&original_vtable, world, sizeof(original_vtable));
        if (!original_vtable) return;
        if (bullet::load<std::uintptr_t>(
                    original_vtable,
                    bullet::world_vtable::kStepSimulation * sizeof(void*)) !=
            reinterpret_cast<std::uintptr_t>(anchors.step_simulation))
            return;
        entry.original_vtable = original_vtable;
        constexpr std::size_t kWorldSlots = bullet::world_vtable::kWorldVtableSlots;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        // MSVC DST has one scalar deleting dtor at slot 0. Never read
        // original_vtable[-2]/[-1]: in the real game [-2] points into .text!
        // Copy only the verified 44-slot target extent; no trailing read.
        entry.clone_storage = new void*[kWorldSlots];
        entry.clone_vtable = entry.clone_storage;
        std::memcpy(entry.clone_vtable, original_vtable, kWorldSlots * sizeof(void*));
        entry.original_scalar_dtor = reinterpret_cast<ScalarDeletingDtorFn>(
                bullet::load<void*>(original_vtable, bullet::world_vtable::kDtor * sizeof(void*)));
        entry.original_ray_test = reinterpret_cast<RayTestFn>(
                bullet::load<void*>(original_vtable, bullet::world_vtable::kRayTest * sizeof(void*)));
        if (entry.original_scalar_dtor)
            entry.clone_vtable[bullet::world_vtable::kDtor] =
                    reinterpret_cast<void*>(&world_scalar_deleting_dtor_thunk);
#else
        entry.clone_storage = new void*[kWorldSlots + 2];
        entry.clone_storage[0] = original_vtable[-2];
        entry.clone_storage[1] = original_vtable[-1];
        entry.clone_vtable = entry.clone_storage + 2;
        std::memcpy(entry.clone_vtable, original_vtable, kWorldSlots * sizeof(void*));
        entry.original_dtor[0] = reinterpret_cast<VoidMemberFn>(
                bullet::load<void*>(original_vtable, 0));
        entry.original_dtor[1] = reinterpret_cast<VoidMemberFn>(
                bullet::load<void*>(original_vtable, sizeof(void*)));
        entry.original_ray_test = reinterpret_cast<RayTestFn>(
                bullet::load<void*>(original_vtable, bullet::world_vtable::kRayTest * sizeof(void*)));
        if (entry.original_dtor[0])
            entry.clone_vtable[0] = reinterpret_cast<void*>(&world_complete_dtor_thunk);
        if (entry.original_dtor[1])
            entry.clone_vtable[1] = reinterpret_cast<void*>(&world_deleting_dtor_thunk);
#endif
        if (entry.original_ray_test)
            entry.clone_vtable[bullet::world_vtable::kRayTest] =
                    reinterpret_cast<void*>(&world_ray_test_thunk);
        // Intercept recursive vtable calls directly instead of relying on Gum's
        // same-thread trampoline bypass (which would run native Bullet).
        entry.clone_vtable[bullet::world_vtable::kStepSimulation] =
                reinterpret_cast<void*>(&step_thunk);

        void* broadphase = bullet::load<void*>(world, bullet::world::kBroadphase);
        if (broadphase) {
            entry.broadphase = broadphase;
            std::memcpy(&entry.original_broadphase_vtable, broadphase,
                        sizeof(entry.original_broadphase_vtable));
            if (entry.original_broadphase_vtable) {
                constexpr std::size_t kBroadphaseSlots =
                        bullet::broadphase_vtable::kBroadphaseVtableSlots;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
                entry.clone_broadphase_storage = new void*[kBroadphaseSlots];
                entry.clone_broadphase_vtable = entry.clone_broadphase_storage;
#else
                entry.clone_broadphase_storage = new void*[kBroadphaseSlots + 2];
                entry.clone_broadphase_storage[0] = entry.original_broadphase_vtable[-2];
                entry.clone_broadphase_storage[1] = entry.original_broadphase_vtable[-1];
                entry.clone_broadphase_vtable = entry.clone_broadphase_storage + 2;
#endif
                std::memcpy(entry.clone_broadphase_vtable, entry.original_broadphase_vtable,
                            kBroadphaseSlots * sizeof(void*));
                entry.original_bp_ray_test = reinterpret_cast<BroadRayFn>(bullet::load<void*>(
                        entry.original_broadphase_vtable,
                        bullet::broadphase_vtable::kRayTest * sizeof(void*)));
                entry.original_bp_aabb_test = reinterpret_cast<AabbTestFn>(bullet::load<void*>(
                        entry.original_broadphase_vtable,
                        bullet::broadphase_vtable::kAabbTest * sizeof(void*)));
                if (entry.original_bp_ray_test)
                    entry.clone_broadphase_vtable[bullet::broadphase_vtable::kRayTest] =
                            reinterpret_cast<void*>(&broadphase_ray_thunk);
                if (entry.original_bp_aabb_test)
                    entry.clone_broadphase_vtable[bullet::broadphase_vtable::kAabbTest] =
                            reinterpret_cast<void*>(&broadphase_aabb_thunk);
                void* clone = entry.clone_broadphase_vtable;
                std::memcpy(broadphase, &clone, sizeof(clone));
            }
        }
        void* clone = entry.clone_vtable;
        std::memcpy(world, &clone, sizeof(clone));
    }

    void DeactivateLocked(WorldEntry& entry) {
        if (entry.original_vtable) {
            void* original = entry.original_vtable;
            std::memcpy(entry.world, &original, sizeof(original));
        }
        if (entry.broadphase && entry.original_broadphase_vtable) {
            void* original = entry.original_broadphase_vtable;
            std::memcpy(entry.broadphase, &original, sizeof(original));
        }
        delete[] entry.clone_storage;
        delete[] entry.clone_broadphase_storage;
        entry.clone_storage = nullptr;
        entry.clone_vtable = nullptr;
        entry.clone_broadphase_storage = nullptr;
        entry.clone_broadphase_vtable = nullptr;
        entry.original_vtable = nullptr;
        entry.original_broadphase_vtable = nullptr;
        entry.broadphase = nullptr;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        entry.original_scalar_dtor = nullptr;
#else
        entry.original_dtor[0] = nullptr;
        entry.original_dtor[1] = nullptr;
#endif
        entry.original_ray_test = nullptr;
        entry.original_bp_ray_test = nullptr;
        entry.original_bp_aabb_test = nullptr;
        entry.taken_over = false;
    }

    bool AcquireStepCall(void* world, std::shared_ptr<WorldEntry>& out) {
        if (!world || !anchors.step_simulation) return false;
        std::lock_guard lock(mutex);
        if (!installed || uninstall_requested || finalizing) return false;
        auto it = worlds.find(world);
        if (it != worlds.end()) {
            if (it->second->destroy_requested) return false;
            out = it->second;
        } else {
            if (!IsOriginalPhysicsWorld(world, anchors)) return false;
            auto entry = std::make_shared<WorldEntry>();
            entry->world = world;
            out = entry;
            worlds.emplace(world, entry);
        }
        if (!out->clone_vtable) ActivateLocked(*out);
        if (!out->clone_vtable) {
            auto current = worlds.find(world);
            if (current != worlds.end() && current->second == out) worlds.erase(current);
            out.reset();
            return false;
        }
        ++out->in_flight;
        ++active_calls;
        return true;
    }

    AcquireResult AcquireExistingCall(void* world, std::shared_ptr<WorldEntry>& out) {
        if (!world) return AcquireResult::NotFound;
        std::lock_guard lock(mutex);
        auto it = worlds.find(world);
        if (it == worlds.end()) return AcquireResult::NotFound;
        if (it->second->destroy_requested) return AcquireResult::PendingDestroy;
        out = it->second;
        ++out->in_flight;
        ++active_calls;
        return AcquireResult::Acquired;
    }

    AcquireResult AcquireBroadphaseCall(void* broadphase, std::shared_ptr<WorldEntry>& out,
                                        void*& world) {
        if (!broadphase) return AcquireResult::NotFound;
        std::lock_guard lock(mutex);
        for (auto &item : worlds) {
            if (item.second->broadphase != broadphase) continue;
            if (item.second->destroy_requested) return AcquireResult::PendingDestroy;
            out = item.second;
            world = out->world;
            ++out->in_flight;
            ++active_calls;
            return AcquireResult::Acquired;
        }
        return AcquireResult::NotFound;
    }

    static int step_thunk(void* self, float time_step, int max_substeps,
                          float fixed_time_step) {
        Impl* impl = active().load(std::memory_order_acquire);
        if (!impl) return 0;
        // Any stepSimulation re-entry while another Jolt step owns this thread
        // is a bounded no-op; never delegate to native Bullet.
        if (t_step_depth > 0) return 0;
        struct DepthGuard {
            DepthGuard() { ++t_step_depth; }
            ~DepthGuard() { --t_step_depth; }
        } depth_guard;

        StepFn original = nullptr;
        {
            std::lock_guard lock(impl->mutex);
            original = impl->original_step;
            if (!impl->installed || impl->uninstall_requested || impl->finalizing)
                return original ? original(self, time_step, max_substeps, fixed_time_step) : 0;
        }

        std::shared_ptr<WorldEntry> entry;
        if (!impl->AcquireStepCall(self, entry)) {
            return original ? original(self, time_step, max_substeps, fixed_time_step) : 0;
        }
        t_call_impls.push_back(impl);
        CallScope scope = CallScope::Adopt(impl, entry);

        PhysicsJoltSdk::IPhysicsJoltCallbacks* callback = nullptr;
        {
            std::lock_guard lock(impl->mutex);
            callback = impl->callbacks;
        }
        int steps = 0;
        int handled = 0;
        if (callback) handled = callback->StepWorld(self, time_step, max_substeps,
                                                    fixed_time_step, &steps);

        bool destroy_requested = false;
        bool uninstall_requested = false;
        {
            std::lock_guard lock(impl->mutex);
            destroy_requested = entry->destroy_requested;
            uninstall_requested = impl->uninstall_requested || impl->finalizing;
            if (!destroy_requested && handled) {
                entry->taken_over = true;
            } else if (!destroy_requested) {
                impl->DeactivateLocked(*entry);
                auto it = impl->worlds.find(self);
                if (it != impl->worlds.end() && it->second == entry) impl->worlds.erase(it);
            }
        }
        if (destroy_requested) {
            t_call_impls.pop_back();
            scope.Release();
            return steps;
        }
        if (!handled) {
            t_call_impls.pop_back();
            scope.Release();
            if (uninstall_requested) return steps;
            return original ? original(self, time_step, max_substeps, fixed_time_step) : 0;
        }
        t_call_impls.pop_back();
        scope.Release();
        return steps;
    }

#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
    static void* world_scalar_deleting_dtor_thunk(void* self, unsigned int flags) {
        return DestroyWorld(self, static_cast<int>(flags & 1u), flags);
    }
#else
    static void world_complete_dtor_thunk(void* self) { (void)DestroyWorld(self, 0, 0); }
    static void world_deleting_dtor_thunk(void* self) { (void)DestroyWorld(self, 1, 0); }
#endif

    static void* DestroyWorld(void* self, int which, unsigned int flags) {
        Impl* impl = active().load(std::memory_order_acquire);
        if (!impl) return nullptr;
        std::shared_ptr<WorldEntry> entry;
        PhysicsJoltSdk::IPhysicsJoltCallbacks* callback = nullptr;
        bool finalize_now = false;
        {
            std::lock_guard lock(impl->mutex);
            auto it = impl->worlds.find(self);
            if (it == impl->worlds.end()) return nullptr;
            entry = it->second;
            if (entry->destroy_requested) return nullptr;
            entry->destroy_requested = true;
            entry->dtor_which = which;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
            entry->dtor_flags = flags;
#endif
            entry->taken_over = false;
            callback = impl->callbacks;
            if (entry->in_flight == 0) {
                entry->finalized = true;
                impl->worlds.erase(it);
                finalize_now = true;
            }
            ++impl->active_calls;
        }
        // Destroy callback and original destructor finalization both own an
        // entered call until they have returned.
        t_call_impls.push_back(impl);
        if (callback) callback->DestroyWorld(self);
        // MSVC's scalar deleting destructor returns `this` even when
        // destruction is deferred to the outer call boundary. The deferred
        // path is intended for reentrant destruction initiated from an
        // in-flight callback; external flags==0 callers must not reclaim or
        // reuse storage while another thread is still inside a step.
        // FinalizeDestroyed later invokes the original destructor when the
        // last in-flight call unwinds.
        void* result = nullptr;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
        if (!finalize_now) result = self;
#endif
        if (finalize_now) result = FinalizeDestroyed(impl, entry);
        t_call_impls.pop_back();
        ReleaseLifecycle(impl);
        return result;
    }

    static void world_ray_test_thunk(void* self, const void* from, const void* to, void* cb) {
        Impl* impl = active().load(std::memory_order_acquire);
        if (!impl) return;
        std::shared_ptr<WorldEntry> entry;
        const AcquireResult acquired = impl->AcquireExistingCall(self, entry);
        if (acquired == AcquireResult::PendingDestroy) return;
        if (acquired == AcquireResult::NotFound) {
            // No bridge entry: get original from the live vtable and forward,
            // but never call a slot that still points at this thunk.
            auto** table = reinterpret_cast<void***>(self);
            if (table && *table) {
                auto fn = reinterpret_cast<RayTestFn>((*table)[bullet::world_vtable::kRayTest]);
                if (fn && reinterpret_cast<void*>(fn) !=
                                  reinterpret_cast<void*>(&world_ray_test_thunk))
                    fn(self, from, to, cb);
            }
            return;
        }
        t_call_impls.push_back(impl);
        CallScope scope = CallScope::Adopt(impl, entry);
        RayTestFn original = nullptr;
        PhysicsJoltSdk::IPhysicsJoltCallbacks* callback = nullptr;
        bool active_world = false;
        {
            std::lock_guard lock(impl->mutex);
            original = entry->original_ray_test;
            callback = impl->callbacks;
            active_world = entry->taken_over && !entry->destroy_requested;
        }
        auto* ray_cb = static_cast<RayResultCallbackAbi*>(cb);
        if (active_world && callback && from && to && ray_cb && ray_cb->vtable) {
            const auto* f = static_cast<const float*>(from);
            const auto* t = static_cast<const float*>(to);
            float from_v[3] = {f[0], f[1], f[2]};
            float to_v[3] = {t[0], t[1], t[2]};
            float max_fraction = ray_cb->closest_hit_fraction;
            if (!std::isfinite(max_fraction)) max_fraction = 0.0f;
            max_fraction = std::clamp(max_fraction, 0.0f, 1.0f);
            unsigned int ray_flags = 0;
            if (ray_cb->flags & 1u) ray_flags |= PhysicsJoltSdk::RAY_FILTER_BACKFACES;
            if (ray_cb->flags & 2u) ray_flags |= PhysicsJoltSdk::RAY_KEEP_UNFLIPPED_NORMAL;
            QueryContext qctx{self, ray_cb, nullptr};
            const int delivered = callback->RayQuery(self, from_v, to_v, max_fraction,
                                                    ray_flags, &qctx);
            bool destroyed = false;
            {
                std::lock_guard lock(impl->mutex);
                destroyed = entry->destroy_requested;
            }
            if (delivered >= 0) {
                t_call_impls.pop_back();
                scope.Release();
                return;
            }
            if (!destroyed && original) original(self, from, to, cb);
        } else if (original) {
            original(self, from, to, cb);
        }
        t_call_impls.pop_back();
        scope.Release();
    }

    static void broadphase_aabb_thunk(void* self, const void* min, const void* max, void* cb) {
        Impl* impl = active().load(std::memory_order_acquire);
        if (!impl) return;
        std::shared_ptr<WorldEntry> entry;
        void* world = nullptr;
        if (impl->AcquireBroadphaseCall(self, entry, world) != AcquireResult::Acquired) return;
        t_call_impls.push_back(impl);
        CallScope scope = CallScope::Adopt(impl, entry);
        AabbTestFn original = nullptr;
        PhysicsJoltSdk::IPhysicsJoltCallbacks* callback = nullptr;
        bool active_world = false;
        {
            std::lock_guard lock(impl->mutex);
            original = entry->original_bp_aabb_test;
            callback = impl->callbacks;
            active_world = entry->taken_over && !entry->destroy_requested;
        }
        auto* cb_vtable = cb ? *reinterpret_cast<void***>(cb) : nullptr;
        if (active_world && callback && world && min && max && cb && cb_vtable && cb_vtable[bullet::callback_vtable::kProcess]) {
            const auto* lo = static_cast<const float*>(min);
            const auto* hi = static_cast<const float*>(max);
            float lo_v[3] = {lo[0], lo[1], lo[2]};
            float hi_v[3] = {hi[0], hi[1], hi[2]};
            QueryContext qctx{world, nullptr, cb};
            const int handled = callback->AabbQuery(world, lo_v, hi_v, &qctx);
            bool destroyed = false;
            {
                std::lock_guard lock(impl->mutex);
                destroyed = entry->destroy_requested;
            }
            if (handled >= 0) {
                t_call_impls.pop_back();
                scope.Release();
                return;
            }
            if (!destroyed && original) original(self, min, max, cb);
        } else if (original) {
            original(self, min, max, cb);
        }
        t_call_impls.pop_back();
        scope.Release();
    }

    static void broadphase_ray_thunk(void* self, const void* from, const void* to,
                                     void* cb, const void* aabb_min, const void* aabb_max) {
        Impl* impl = active().load(std::memory_order_acquire);
        if (!impl) return;
        std::shared_ptr<WorldEntry> entry;
        void* world = nullptr;
        if (impl->AcquireBroadphaseCall(self, entry, world) != AcquireResult::Acquired) return;
        t_call_impls.push_back(impl);
        CallScope scope = CallScope::Adopt(impl, entry);
        BroadRayFn original = nullptr;
        PhysicsJoltSdk::IPhysicsJoltCallbacks* callback = nullptr;
        bool active_world = false;
        {
            std::lock_guard lock(impl->mutex);
            original = entry->original_bp_ray_test;
            callback = impl->callbacks;
            active_world = entry->taken_over && !entry->destroy_requested;
        }
        const float zero[3] = {0.0f, 0.0f, 0.0f};
        const auto* lo = aabb_min ? static_cast<const float*>(aabb_min) : zero;
        const auto* hi = aabb_max ? static_cast<const float*>(aabb_max) : zero;
        float sweep_min[3] = {lo[0], lo[1], lo[2]};
        float sweep_max[3] = {hi[0], hi[1], hi[2]};
        auto* cb_vtable = cb ? *reinterpret_cast<void***>(cb) : nullptr;
        if (active_world && callback && world && from && to && cb &&
            cb_vtable && cb_vtable[bullet::callback_vtable::kProcess]) {
            const auto* f = static_cast<const float*>(from);
            const auto* t = static_cast<const float*>(to);
            float from_v[3] = {f[0], f[1], f[2]};
            float to_v[3] = {t[0], t[1], t[2]};
            QueryContext qctx{world, nullptr, cb};
            const int handled = callback->BroadphaseRayQuery(world, from_v, to_v,
                                                            sweep_min, sweep_max, &qctx);
            bool destroyed = false;
            {
                std::lock_guard lock(impl->mutex);
                destroyed = entry->destroy_requested;
            }
            if (handled >= 0) {
                t_call_impls.pop_back();
                scope.Release();
                return;
            }
            if (!destroyed && original) original(self, from, to, cb, aabb_min, aabb_max);
        } else if (original) {
            original(self, from, to, cb, aabb_min, aabb_max);
        }
        t_call_impls.pop_back();
        scope.Release();
    }

    static void CompleteUninstall(Impl* impl) {
        if (!impl) return;
        std::vector<std::shared_ptr<WorldEntry>> entries;
        GumInterceptor* interceptor = nullptr;
        void* anchor = nullptr;
        {
            std::unique_lock lock(impl->mutex);
            if (impl->finalizing) {
                impl->cv.wait(lock, [&] { return !impl->finalizing; });
                return;
            }
            if (!impl->uninstall_requested && impl->installed) return;
            if (impl->active_calls != 0) return;
            impl->finalizing = true;
            impl->uninstall_requested = false;
            impl->installed = false;
            impl->callbacks = nullptr;
            entries.reserve(impl->worlds.size());
            for (auto &item : impl->worlds) entries.push_back(item.second);
            impl->worlds.clear();
            interceptor = impl->interceptor;
            anchor = impl->anchors.step_simulation;
        }
        for (auto &entry : entries) {
            if (entry->original_vtable) {
                void* original = entry->original_vtable;
                std::memcpy(entry->world, &original, sizeof(original));
            }
            if (entry->broadphase && entry->original_broadphase_vtable) {
                void* original = entry->original_broadphase_vtable;
                std::memcpy(entry->broadphase, &original, sizeof(original));
            }
            delete[] entry->clone_storage;
            delete[] entry->clone_broadphase_storage;
            entry->clone_storage = nullptr;
            entry->clone_vtable = nullptr;
            entry->clone_broadphase_storage = nullptr;
            entry->clone_broadphase_vtable = nullptr;
            entry->original_vtable = nullptr;
            entry->original_broadphase_vtable = nullptr;
#if DS_PHYSICS_JOLT_MSVC_GAME_ABI
            entry->original_scalar_dtor = nullptr;
#else
            entry->original_dtor[0] = nullptr;
            entry->original_dtor[1] = nullptr;
#endif
        }
        if (interceptor && anchor) gum_interceptor_revert(interceptor, anchor);
        {
            std::lock_guard lock(impl->mutex);
            impl->original_step = nullptr;
            impl->finalizing = false;
            Impl* expected = impl;
            if (active().load(std::memory_order_relaxed) == impl)
                active().compare_exchange_strong(expected, nullptr);
            impl->cv.notify_all();
        }
    }
};

thread_local unsigned int Bridge::Impl::t_step_depth = 0;
thread_local std::vector<const Bridge::Impl*> Bridge::Impl::t_call_impls;

Bridge::Bridge(Anchors anchors) : impl_(std::make_unique<Impl>()) {
    impl_->anchors = anchors;
    impl_->contact_slot = decode_contact_callback_slot(anchors.refresh_contact_points);
}

Bridge::~Bridge() {
    if (impl_ && (impl_->installed || impl_->uninstall_requested)) Uninstall();
}

bool Bridge::Install(PhysicsJoltSdk::IPhysicsJoltCallbacks* callbacks) {
    if (!impl_ || !callbacks || !impl_->anchors.step_simulation || !impl_->contact_slot)
        return false;
    std::lock_guard lock(impl_->mutex);
    if (impl_->installed) {
        impl_->callbacks = callbacks;
        return true;
    }
    if (!impl_->interceptor) impl_->interceptor = gum_interceptor_obtain();
    if (!impl_->interceptor) return false;
    Impl::active().store(impl_.get(), std::memory_order_release);
    impl_->callbacks = callbacks;
    gpointer original = nullptr;
    // Fast replacement has no per-thread recursion bypass: a same-thread
    // recursive call into the native anchor re-enters step_thunk.
    const GumReplaceReturn replaced = gum_interceptor_replace_fast(
            impl_->interceptor, impl_->anchors.step_simulation,
            reinterpret_cast<gpointer>(&Impl::step_thunk), &original, nullptr);
    if (replaced != GUM_REPLACE_OK) {
        Impl::active().store(nullptr, std::memory_order_release);
        impl_->callbacks = nullptr;
        return false;
    }
    impl_->original_step = reinterpret_cast<StepFn>(original);
    impl_->installed = true;
    return true;
}

void Bridge::Uninstall() {
    if (!impl_) return;
    Impl* impl = impl_.get();
    std::unique_lock lock(impl->mutex);
    const bool pending = impl->uninstall_requested || impl->finalizing;
    if (!impl->installed && !pending && impl->active_calls == 0) return;
    if (impl->installed) {
        impl->callbacks = nullptr;
        impl->uninstall_requested = true;
    }
    // An entered call always owns active_calls, so only resolve thread-local
    // state when a drain is actually in progress. This also avoids touching a
    // custom-loaded module's synthetic TLS during late process shutdown.
    if (impl->active_calls > 0 && Impl::on_current_thread(impl)) return;
    // An external caller joins the drain even when an entered thread already
    // completed Engine finalization and deferred provider uninstall.
    if (impl->active_calls > 0 || impl->finalizing) {
        impl->cv.wait(lock, [&] {
            return impl->active_calls == 0 && !impl->finalizing && !impl->installed;
        });
        return;
    }
    lock.unlock();
    Impl::CompleteUninstall(impl);
}

bool Bridge::Installed() const {
    if (!impl_) return false;
    std::lock_guard lock(impl_->mutex);
    return impl_->installed && !impl_->uninstall_requested;
}

bool Bridge::IsPhysicsWorld(const void* world) const {
    if (!impl_ || !world || !impl_->anchors.step_simulation) return false;
    const std::uintptr_t slot =
            read_vtable_slot(world, bullet::world_vtable::kStepSimulation);
    return slot == reinterpret_cast<std::uintptr_t>(impl_->anchors.step_simulation) ||
           slot == reinterpret_cast<std::uintptr_t>(&Impl::step_thunk);
}

unsigned int Bridge::WorldBodyCount(const void* world) const {
    if (!world) return 0;
    const std::int32_t count = bullet::load<std::int32_t>(world, bullet::world::kCollisionObjectsSize);
    if (count <= 0 || count > 65536) return 0;
    return static_cast<unsigned int>(count);
}

bool Bridge::WorldBody(const void* world, unsigned int index,
                       PhysicsJoltSdk::BodyInfo* out) const {
    if (!world || !out) return false;
    const unsigned int count = WorldBodyCount(world);
    if (index >= count) return false;
    const auto* data = bullet::load<const void*>(world, bullet::world::kCollisionObjectsData);
    if (!data) return false;
    const void* body = bullet::load<const void*>(data, static_cast<std::size_t>(index) * sizeof(void*));
    return BodyInfoAt(body, out);
}

bool Bridge::WorldGravity(const void* world, float gravity[3]) const {
    if (!world || !gravity) return false;
    return bullet::read_vec3(world, bullet::world::kGravity, gravity);
}

unsigned int Bridge::WorldConstraintCount(const void* world) const {
    if (!world) return 0;
    const std::int32_t count = bullet::load<std::int32_t>(world, bullet::world::kConstraintsSize);
    return count > 0 ? static_cast<unsigned int>(count) : 0u;
}

bool Bridge::WorldConstraint(const void* world, unsigned int index,
                             PhysicsJoltSdk::ConstraintInfo* out) const {
    if (!world || !out) return false;
    const unsigned int count = WorldConstraintCount(world);
    if (index >= count) return false;
    const auto* data = bullet::load<const void*>(world, bullet::world::kConstraints + 0x10);
    if (!data) return false;
    const void* constraint = bullet::load<const void*>(data, static_cast<std::size_t>(index) * sizeof(void*));
    if (!constraint) return false;
    std::memset(out, 0, sizeof(*out));
    out->type = bullet::load<std::uint32_t>(constraint, bullet::constraint::kObjectType);
    out->enabled = bullet::load<std::uint8_t>(constraint, bullet::constraint::kIsEnabled) ? 1u : 0u;
    out->body_a = const_cast<void*>(bullet::load<const void*>(constraint, bullet::constraint::kBodyA));
    out->body_b = const_cast<void*>(bullet::load<const void*>(constraint, bullet::constraint::kBodyB));
    return out->body_a && out->body_b;
}

bool Bridge::BodyInfoAt(const void* body, PhysicsJoltSdk::BodyInfo* out) const {
    if (!body || !out) return false;
    std::memset(out, 0, sizeof(*out));
    out->body = const_cast<void*>(body);
    out->internal_type = bullet::load<std::uint32_t>(body, bullet::object::kInternalType);
    const bool rigid = out->internal_type == static_cast<std::uint32_t>(bullet::CO_RIGID_BODY);
    read_transform(body, bullet::object::kWorldTransform, out->position, out->rotation);
    const int flags = bullet::load<std::int32_t>(body, bullet::object::kCollisionFlags);
    out->collision_flags = static_cast<unsigned int>(flags);
    out->active = bullet::load<std::uint32_t>(body, bullet::object::kActivationState);
    out->friction = bullet::load_f32(body, bullet::object::kFriction);
    out->restitution = bullet::load_f32(body, bullet::object::kRestitution);
    const void* shape = bullet::load<const void*>(body, bullet::object::kCollisionShape);
    out->shape = read_shape(shape);
    const void* proxy = bullet::load<const void*>(body, bullet::object::kBroadphaseHandle);
    if (proxy) {
        out->group = bullet::load<std::uint16_t>(proxy, bullet::proxy::kCollisionFilterGroup);
        out->mask = bullet::load<std::uint16_t>(proxy, bullet::proxy::kCollisionFilterMask);
    } else {
        out->group = bullet::filter::kDefault;
        out->mask = bullet::filter::kAll;
    }
    if (rigid) {
        out->inverse_mass = bullet::load_f32(body, bullet::rigidbody::kInverseMass);
        out->linear_damping = bullet::load_f32(body, bullet::rigidbody::kLinearDamping);
        out->angular_damping = bullet::load_f32(body, bullet::rigidbody::kAngularDamping);
        bullet::read_vec3(body, bullet::rigidbody::kLinearVelocity, out->linear_velocity);
        bullet::read_vec3(body, bullet::rigidbody::kAngularVelocity, out->angular_velocity);
        bullet::read_vec3(body, bullet::rigidbody::kTotalForce, out->total_force);
        bullet::read_vec3(body, bullet::rigidbody::kGravity, out->gravity);
        bullet::read_vec3(body, bullet::rigidbody::kAngularFactor, out->angular_factor);
        out->kinematic = (flags & bullet::CF_KINEMATIC_OBJECT) ? 1u : 0u;
        const bool is_static = (flags & bullet::CF_STATIC_OBJECT) != 0;
        out->dynamic = (out->inverse_mass > 0.0f && !is_static && !out->kinematic) ? 1u : 0u;
    } else {
        out->angular_factor[0] = out->angular_factor[1] = out->angular_factor[2] = 1.0f;
    }
    // DST boat item collision template: a dynamic triangle mesh matching the
    // exact origin/bullet DJ_BOAT_RIM profile. Keep all other dynamic triangle
    // meshes as TriangleMesh so the business layer refuses the whole world.
    const void* mesh_shape = unwrap_mesh_shape(shape);
    if (mesh_shape && rigid && (out->dynamic || out->kinematic) &&
        bullet::load<std::int32_t>(mesh_shape, bullet::shape::kShapeType) ==
                bullet::SHAPE_TRIANGLE_MESH) {
        float lo[3] = {0, 0, 0}, hi[3] = {0, 0, 0};
        if (bullet::read_vec3(mesh_shape, bullet::shape::kTriangleMeshLocalAabbMin, lo) &&
            bullet::read_vec3(mesh_shape, bullet::shape::kTriangleMeshLocalAabbMax, hi)) {
            const float half = (hi[1] - lo[1]) * 0.5f;
            const float radius = (hi[0] - (half - 1.5f)) / 0.98768834f;
            const float canonical = radius < 4.075f ? 3.95f : 4.2f;
            const bool angular_zero = out->angular_factor[0] == 0.0f &&
                                      out->angular_factor[1] == 0.0f &&
                                      out->angular_factor[2] == 0.0f;
            const bool profile =
                    out->group == 64 && out->mask == 2528 && angular_zero &&
                    std::fabs(out->inverse_mass - 0.001f) < 1.0e-7f &&
                    std::fabs(half - 1.5f) < 0.1f &&
                    std::fabs(hi[1] + lo[1] - 3.0f) < 0.01f &&
                    std::fabs(hi[2] - hi[0]) < 0.01f &&
                    std::fabs(lo[2] + hi[2]) < 0.01f &&
                    std::fabs(lo[0] + hi[0]) < 0.01f &&
                    std::fabs(radius - canonical) < 0.01f &&
                    std::fabs(out->shape.offset[0]) < 1.0e-4f &&
                    std::fabs(out->shape.offset[1]) < 1.0e-4f &&
                    std::fabs(out->shape.offset[2]) < 1.0e-4f;
            if (profile) {
                out->shape.kind = PhysicsJoltSdk::ShapeKind::BoatRim;
                out->shape.radius = canonical;
                out->shape.half_height = 1.5f;
            }
        }
    }
    return true;
}

unsigned int Bridge::BodyMeshPartCount(const void* body) const {
    if (!body) return 0;
    const void* shape = unwrap_mesh_shape(
            bullet::load<const void*>(body, bullet::object::kCollisionShape));
    if (!shape) return 0;
    const void* mesh = bullet::load<const void*>(shape, bullet::shape::kTriangleMeshInterface);
    if (!mesh) return 0;
    const int subparts = bullet::load<std::int32_t>(mesh, bullet::shape::kMeshPartCount);
    return (subparts > 0 && subparts <= 1024) ? static_cast<unsigned int>(subparts) : 0u;
}

bool Bridge::BodyMeshPart(const void* body, unsigned int part,
                          PhysicsJoltSdk::MeshInfo* out) const {
    if (!body || !out) return false;
    const void* shape = unwrap_mesh_shape(
            bullet::load<const void*>(body, bullet::object::kCollisionShape));
    if (!shape) return false;
    const void* mesh = bullet::load<const void*>(shape, bullet::shape::kTriangleMeshInterface);
    if (!mesh) return false;
    const int subparts = bullet::load<std::int32_t>(mesh, bullet::shape::kMeshPartCount);
    const void* meshes = bullet::load<const void*>(mesh, bullet::shape::kMeshPartsData);
    if (subparts <= 0 || subparts > 1024 || !meshes || part >= static_cast<unsigned int>(subparts))
        return false;
    const void* im = static_cast<const std::uint8_t*>(meshes) +
                     static_cast<std::size_t>(part) * bullet::shape::kIndexedMeshSize;
    const int triangles = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshTriangleCount);
    const void* index_base = bullet::load<const void*>(im, bullet::shape::kIndexedMeshIndexBase);
    const int index_stride = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshIndexStride);
    const int vertices = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshVertexCount);
    const void* vertex_base = bullet::load<const void*>(im, bullet::shape::kIndexedMeshVertexBase);
    const int vertex_stride = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshVertexStride);
    const int index_type = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshIndexType);
    const int vertex_type = bullet::load<std::int32_t>(im, bullet::shape::kIndexedMeshVertexType);
    if (triangles <= 0 || vertices <= 0 || !index_base || !vertex_base) return false;
    if (vertex_type != 0) return false; // PHY_FLOAT
    unsigned int index_size = 0;
    if (index_type == 2) index_size = 4;      // PHY_INTEGER
    else if (index_type == 3) index_size = 2; // PHY_SHORT
    else return false;
    if (vertex_stride < 12 || vertex_stride > 256 || index_stride < static_cast<int>(index_size * 3) ||
        index_stride > 256)
        return false;
    float scaling[3] = {1.0f, 1.0f, 1.0f};
    if (!bullet::read_vec3(mesh, bullet::shape::kMeshScaling, scaling)) return false;
    std::memset(out, 0, sizeof(*out));
    out->vertices = const_cast<void*>(vertex_base);
    out->indices = const_cast<void*>(index_base);
    out->vertex_count = static_cast<unsigned int>(vertices);
    out->vertex_stride = static_cast<unsigned int>(vertex_stride);
    out->vertex_components = vertex_stride >= 16 ? 4u : 3u;
    out->triangle_count = static_cast<unsigned int>(triangles);
    out->index_stride = static_cast<unsigned int>(index_stride);
    out->index_size = index_size;
    for (int i = 0; i < 3; ++i) out->scaling[i] = scaling[i];
    return true;
}

void Bridge::WriteBodyMotion(void* body, const float position[3], const float rotation[4],
                             const float linear_velocity[3], const float angular_velocity[3],
                             unsigned int active) {
    if (!body || !position || !rotation || !linear_velocity || !angular_velocity) return;
    write_transform(body, bullet::object::kWorldTransform, position, rotation);
    write_transform(body, bullet::object::kInterpolationWorldTransform, position, rotation);
    bullet::write_vec3(body, bullet::object::kInterpolationLinearVelocity, linear_velocity);
    bullet::write_vec3(body, bullet::object::kInterpolationAngularVelocity, angular_velocity);
    if (bullet::load<std::uint32_t>(body, bullet::object::kInternalType) ==
        static_cast<std::uint32_t>(bullet::CO_RIGID_BODY)) {
        bullet::write_vec3(body, bullet::rigidbody::kLinearVelocity, linear_velocity);
        bullet::write_vec3(body, bullet::rigidbody::kAngularVelocity, angular_velocity);
    }
    const std::uint32_t state = bullet::load<std::uint32_t>(body, bullet::object::kActivationState);
    if (active) {
        if (state == bullet::ISLAND_SLEEPING || state == bullet::WANTS_DEACTIVATION) {
            bullet::store<std::uint32_t>(body, bullet::object::kActivationState,
                                         bullet::ACTIVE_TAG);
            bullet::store_f32(body, bullet::object::kDeactivationTime, 0.0f);
        }
    } else {
        if (state == bullet::ACTIVE_TAG || state == bullet::WANTS_DEACTIVATION) {
            bullet::store<std::uint32_t>(body, bullet::object::kActivationState,
                                         bullet::ISLAND_SLEEPING);
        }
    }
}

void Bridge::SynchronizeMotionStates(void* world) {
    if (!world || !impl_) return;
    std::shared_ptr<Impl::WorldEntry> entry;
    if (impl_->AcquireExistingCall(world, entry) != Impl::AcquireResult::Acquired) return;
    Impl::t_call_impls.push_back(impl_.get());
    Impl::CallScope scope = Impl::CallScope::Adopt(impl_.get(), entry);
    using SyncFn = void (*)(void*);
    SyncFn fn = nullptr;
    bool destroyed = false;
    {
        std::lock_guard lock(impl_->mutex);
        destroyed = entry->destroy_requested;
        if (!destroyed && entry->clone_vtable)
            fn = reinterpret_cast<SyncFn>(bullet::load<void*>(
                    entry->clone_vtable,
                    bullet::world_vtable::kSynchronizeMotionStates * sizeof(void*)));
        if (!fn && entry->original_vtable)
            fn = reinterpret_cast<SyncFn>(bullet::load<void*>(
                    entry->original_vtable,
                    bullet::world_vtable::kSynchronizeMotionStates * sizeof(void*)));
    }
    if (fn && !destroyed) fn(world);
    Impl::t_call_impls.pop_back();
    scope.Release();
}

void Bridge::ClearBodyForces(void* body) {
    if (!body) return;
    if (bullet::load<std::uint32_t>(body, bullet::object::kInternalType) !=
        static_cast<std::uint32_t>(bullet::CO_RIGID_BODY))
        return;
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    bullet::write_vec3(body, bullet::rigidbody::kTotalForce, zero);
    bullet::write_vec3(body, bullet::rigidbody::kTotalTorque, zero);
}

void Bridge::DispatchContact(void* world, void* body0, void* body1,
                             const float point[3], const float normal[3], float distance) {
    if (!impl_ || !world || !body0 || !body1 || !point || !normal) return;
    std::shared_ptr<Impl::WorldEntry> entry;
    if (impl_->AcquireExistingCall(world, entry) != Impl::AcquireResult::Acquired) return;
    Impl::t_call_impls.push_back(impl_.get());
    Impl::CallScope scope = Impl::CallScope::Adopt(impl_.get(), entry);
    void** slot = impl_->contact_slot;
    bool stopped = false;
    {
        std::lock_guard lock(impl_->mutex);
        stopped = entry->destroy_requested || impl_->uninstall_requested ||
                  impl_->finalizing || !impl_->installed || !impl_->callbacks;
    }
    const auto callback = slot ? *reinterpret_cast<ContactProcessedFn*>(slot) : nullptr;
    if (callback && !stopped) {
        ManifoldPointAbi manifold{};
        auto* bytes = reinterpret_cast<unsigned char*>(manifold.bytes);
        const float pos_b[3] = {point[0], point[1], point[2]};
        float pos_a[3] = {point[0] + normal[0] * distance,
                          point[1] + normal[1] * distance,
                          point[2] + normal[2] * distance};
        std::memcpy(bytes + 0x20, pos_b, sizeof(pos_b));
        std::memcpy(bytes + 0x30, pos_a, sizeof(pos_a));
        std::memcpy(bytes + 0x40, normal, 3 * sizeof(float));
        std::memcpy(bytes + 0x50, &distance, sizeof(distance));
        const int life_time = 1;
        std::memcpy(bytes + 0x98, &life_time, sizeof(life_time));
        callback(&manifold, body0, body1);
        impl_->contact_dispatches.fetch_add(1, std::memory_order_relaxed);
    }
    Impl::t_call_impls.pop_back();
    scope.Release();
}

bool Bridge::HasContactCallback() const {
    if (!impl_ || !impl_->contact_slot) return false;
    return *reinterpret_cast<ContactProcessedFn*>(impl_->contact_slot) != nullptr;
}

bool Bridge::QueryNeedsCollision(void* query_context, void* body) const {
    auto* ctx = static_cast<QueryContext*>(query_context);
    if (!ctx || !ctx->ray_cb || !body) return false;
    BroadphaseProxyAbi fallback{};
    void* proxy = broadphase_proxy_for(body, fallback);
    return callback_needs_collision(ctx->ray_cb, proxy);
}

bool Bridge::QueryDeliverRayHit(void* query_context, void* body,
                                const float point[3], const float normal[3],
                                float fraction, float* io_clip_fraction) {
    auto* ctx = static_cast<QueryContext*>(query_context);
    if (!ctx || !ctx->ray_cb || !body || !point || !normal) return false;
    RayResultCallbackAbi* ray_cb = ctx->ray_cb;
    if (!(fraction >= 0.0f && fraction < ray_cb->closest_hit_fraction)) return false;
    PhysicsJoltSdk::RayHit hit{};
    hit.body = body;
    hit.point[0] = point[0];
    hit.point[1] = point[1];
    hit.point[2] = point[2];
    hit.normal[0] = normal[0];
    hit.normal[1] = normal[1];
    hit.normal[2] = normal[2];
    hit.fraction = fraction;
    const float returned = callback_add_ray_result(ray_cb, hit);
    float clipping = std::min(ray_cb->closest_hit_fraction, returned);
    if (!std::isfinite(clipping) || clipping < 0.0f) clipping = 0.0f;
    if (io_clip_fraction) *io_clip_fraction = std::min(*io_clip_fraction, clipping);
    return clipping > fraction;
}

bool Bridge::QueryBroadphaseCandidate(void* query_context, void* body) {
    auto* ctx = static_cast<QueryContext*>(query_context);
    if (!ctx || !ctx->broadphase_cb || !body) return false;
    auto*** cb_vtable = reinterpret_cast<void***>(ctx->broadphase_cb);
    if (!cb_vtable || !*cb_vtable ||
        !(*cb_vtable)[bullet::callback_vtable::kProcess]) return false;
    auto* process = reinterpret_cast<bool (*)(void*, void*)>(
            (*cb_vtable)[bullet::callback_vtable::kProcess]);
    BroadphaseProxyAbi fallback{};
    void* proxy = broadphase_proxy_for(body, fallback);
    return process(ctx->broadphase_cb, proxy);
}

unsigned long long Bridge::contact_dispatch_count() const {
    return impl_ ? impl_->contact_dispatches.load(std::memory_order_relaxed) : 0;
}

const void* Bridge::contact_callback_slot() const {
    return impl_ ? static_cast<const void*>(impl_->contact_slot) : nullptr;
}

} // namespace physics_jolt
