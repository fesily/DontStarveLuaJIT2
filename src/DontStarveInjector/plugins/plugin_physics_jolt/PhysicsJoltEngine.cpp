#include "PhysicsJoltEngine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <iterator>
#include <cstring>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace physics_jolt_plugin {

static_assert(static_cast<unsigned int>(PhysicsJoltSdk::RAY_FILTER_BACKFACES) ==
                      static_cast<unsigned int>(DJ_RAY_FILTER_BACKFACES),
              "neutral ray flag values must match the backend ABI");
static_assert(static_cast<unsigned int>(PhysicsJoltSdk::RAY_KEEP_UNFLIPPED_NORMAL) ==
                      static_cast<unsigned int>(DJ_RAY_KEEP_UNFLIPPED_NORMAL),
              "neutral ray flag values must match the backend ABI");

namespace {

constexpr float kPositionEpsilonSq = 1.0e-8f;
constexpr float kVelocityEpsilonSq = 1.0e-8f;
constexpr float kRotationEpsilon = 1.0e-6f;

bool finite3(const float v[3]) {
    return std::isfinite(v[0]) && std::isfinite(v[1]) && std::isfinite(v[2]);
}

bool finite4(const float v[4]) {
    return std::isfinite(v[0]) && std::isfinite(v[1]) && std::isfinite(v[2]) &&
           std::isfinite(v[3]);
}

DJVec3 vec3(const float v[3]) {
    return {v[0], v[1], v[2]};
}

DJQuat quat(const float v[4]) {
    return {v[0], v[1], v[2], v[3]};
}

void to_array(const DJVec3& v, float out[3]) {
    out[0] = v.x;
    out[1] = v.y;
    out[2] = v.z;
}

void to_array(const DJQuat& q, float out[4]) {
    out[0] = q.x;
    out[1] = q.y;
    out[2] = q.z;
    out[3] = q.w;
}

float dist_sq3(const float a[3], const float b[3]) {
    const float dx = a[0] - b[0];
    const float dy = a[1] - b[1];
    const float dz = a[2] - b[2];
    return dx * dx + dy * dy + dz * dz;
}

bool rotation_differs(const float a[4], const float b[4]) {
    const float dot = std::fabs(a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3]);
    return dot < 1.0f - kRotationEpsilon;
}

thread_local std::vector<const void*> t_engine_call_impls;
} // namespace

bool Engine::ShapeKey::operator==(const ShapeKey& other) const {
    if (kind != other.kind || up_axis != other.up_axis || flags != other.flags) return false;
    for (int i = 0; i < 12; ++i)
        if (dims[i] != other.dims[i]) return false;
    return true;
}

void Engine::SetLogger(LogFn fn, void* user) {
    log_fn_ = fn;
    log_user_ = user;
}

void Engine::Log(int level, const std::string& message) const {
    if (log_fn_) log_fn_(log_user_, level, message.c_str());
}

bool Engine::OnCurrentThread(const Engine* engine) {
    for (const void* item : t_engine_call_impls)
        if (item == engine) return true;
    return false;
}

void Engine::CallGuard::Release() {
    if (!active || !engine) return;
    active = false;
    Engine* owner = engine;
    engine = nullptr;
    auto held = std::move(state);
    owner->ReleaseCall(held);
}

bool Engine::Initialize(PhysicsJoltSdk::IPhysicsJolt* sdk, const DJApi* api) {
    std::lock_guard lock(mutex_);
    if (started_) return true;
    sdk_ = sdk;
    api_ = nullptr;
    if (!sdk) {
        Log(4, "[physics_jolt] provider PhysicsJoltSdk unavailable");
        sdk_ = nullptr;
        return false;
    }
    if (!api) {
        Log(4, "[physics_jolt] backend dj_backend unavailable (missing libdj_backend)");
        sdk_ = nullptr;
        return false;
    }
    if (api->version != DJ_ABI_VERSION || api->size < sizeof(DJApi) ||
        !api->create || !api->destroy || !api->step || !api->release ||
        (options.require_queries &&
         (!api->ray_test || !api->aabb_test || !api->ray_test_stream ||
          !api->aabb_test_stream || !api->broadphase_ray_test_stream))) {
        Log(4, "[physics_jolt] backend ABI refused (version/size/queries mismatch)");
        sdk_ = nullptr;
        return false;
    }
    api_ = api;
    stats_ = {};
    worlds_.clear();
    shutdown_requested_ = false;
    shutting_down_ = false;
    active_calls_ = 0;
    if (!sdk->Install(this)) {
        Log(4, "[physics_jolt] provider detour install refused; native Bullet intact");
        sdk_ = nullptr;
        api_ = nullptr;
        return false;
    }
    started_ = true;
    Log(2, "[physics_jolt] installed backend=v" + std::to_string(api_->version) +
                   " worlds_max=" + std::to_string(options.max_worlds));
    return true;
}

bool Engine::Shutdown() {
    PhysicsJoltSdk::IPhysicsJolt* provider = nullptr;
    bool external = false;
    bool deferred = false;
    {
        std::unique_lock lock(mutex_);
        // With no entered calls this thread cannot be one, and shutdown may run
        // late enough that lazily resolving this module's TLS is unsafe.
        external = active_calls_ == 0 || !OnCurrentThread(this);
        if (external) provider = sdk_;
        if (shutting_down_) {
            cv_.wait(lock, [&] { return !shutting_down_; });
            // If the thread that owned the shutdown was reentrant, it could
            // have deferred finalization; an external caller still waits for
            // the draining boundary, an entered caller reports deferral.
            deferred = !external && shutdown_requested_;
        } else if (!started_ && worlds_.empty() && !shutdown_requested_ &&
                   active_calls_ == 0) {
            // Nothing to finalize.
        } else {
            shutdown_requested_ = true;
            if (active_calls_ > 0) {
                if (!external) {
                    deferred = true; // completed at outer call boundary
                } else {
                    cv_.wait(lock, [&] { return !shutdown_requested_ && !shutting_down_; });
                }
            } else {
                lock.unlock();
                FinalizeShutdown();
            }
        }
    }
    // The entered thread can only defer provider uninstall until its callback
    // returns; an external waiter must join the provider's drain itself.
    if (external && provider) provider->Uninstall();
    return !deferred;
}

void Engine::FinalizeShutdown() {
    std::vector<std::shared_ptr<WorldState>> states;
    PhysicsJoltSdk::IPhysicsJolt* sdk = nullptr;
    const DJApi* api = nullptr;
    {
        std::unique_lock lock(mutex_);
        if (shutting_down_) return;
        if (active_calls_ > 0) return;
        shutting_down_ = true;
        shutdown_requested_ = false;
        sdk = sdk_;
        api = api_;
        for (auto &item : worlds_) {
            item.second->cleaned = true;
            states.push_back(item.second);
        }
        worlds_.clear();
    }
    if (sdk) sdk->Uninstall();
    for (auto &state : states) {
        if (state) DestroyState(*state, api, true);
    }
    LogStatus("[physics_jolt] shutdown");
    std::lock_guard lock(mutex_);
    started_ = false;
    shutting_down_ = false;
    sdk_ = nullptr;
    api_ = nullptr;
    shutdown_requested_ = false;
    cv_.notify_all();
}

bool Engine::Started() const {
    std::lock_guard lock(mutex_);
    return started_;
}

bool Engine::BackendAvailable() const {
    std::lock_guard lock(mutex_);
    return api_ != nullptr;
}

unsigned int Engine::active_worlds() const {
    std::lock_guard lock(mutex_);
    unsigned int count = 0;
    for (const auto &item : worlds_)
        if (item.second && !item.second->failed && !item.second->retire_pending &&
            item.second->jolt)
            ++count;
    return count;
}

void Engine::LogStatus(const char* prefix) const {
    char buffer[768];
    std::snprintf(buffer, sizeof(buffer),
                  "%s worlds=%llu active=%u steps=%llu substeps=%llu bodies=%llu destroyed=%llu "
                  "writes=%llu teleports=%llu velocities=%llu forces=%llu contacts=%llu "
                  "rays=%llu ray_hits=%llu aabbs=%llu aabb_hits=%llu refused=%llu failed=%llu",
                  prefix, stats_.worlds_registered, active_worlds(), stats_.steps,
                  stats_.substeps, stats_.bodies_created, stats_.bodies_destroyed,
                  stats_.body_writes, stats_.teleports, stats_.velocity_writes,
                  stats_.force_commands, stats_.contacts, stats_.ray_queries, stats_.ray_hits,
                  stats_.aabb_queries, stats_.aabb_hits, stats_.worlds_refused,
                  stats_.failures);
    Log(2, buffer);
}

void Engine::DestroyState(WorldState& state, const DJApi* api, bool log_destroyed) {
    const bool active = state.jolt != nullptr && !state.failed;
    const unsigned long long steps = state.steps;
    const unsigned long long contacts = state.contacts;
    if (state.jolt && api && api->destroy) api->destroy(state.jolt);
    state.jolt = nullptr;
    if (active) {
        ++stats_.worlds_destroyed;
        if (log_destroyed) {
            char line[256];
            std::snprintf(line, sizeof(line),
                          "[physics_jolt] world destroyed world=%p active=1 steps=%llu contacts=%llu",
                          state.world, steps, contacts);
            Log(2, line);
        }
    }
}

Engine::ShapeKey Engine::MakeShapeKey(const PhysicsJoltSdk::BodyInfo& info) const {
    ShapeKey key;
    key.kind = static_cast<unsigned int>(info.shape.kind);
    key.up_axis = info.shape.up_axis;
    key.flags = (info.dynamic ? 1u : 0u) | (info.kinematic ? 2u : 0u) |
                ((info.angular_factor[0] == 0.0f && info.angular_factor[1] == 0.0f &&
                  info.angular_factor[2] == 0.0f)
                         ? 4u
                         : 0u) |
                ((info.collision_flags & 4u) ? 8u : 0u);
    key.dims[0] = info.shape.radius;
    key.dims[1] = info.shape.half_height;
    key.dims[2] = info.shape.half_extent[0];
    key.dims[3] = info.shape.half_extent[1];
    key.dims[4] = info.shape.half_extent[2];
    key.dims[5] = info.shape.plane_constant;
    key.dims[6] = info.friction;
    key.dims[7] = info.restitution;
    key.dims[8] = info.inverse_mass;
    key.dims[9] = info.shape.offset[0];
    key.dims[10] = info.shape.offset[1];
    key.dims[11] = info.shape.offset[2];
    return key;
}

unsigned int Engine::EffectiveMask(const PhysicsJoltSdk::BodyInfo& info) {
    unsigned int mask = info.mask;
    if (info.shape.kind == PhysicsJoltSdk::ShapeKind::TriangleMesh)
        mask &= ~64u; // original concave boat rim has no mesh/mesh response in Bullet
    return mask;
}

bool Engine::ValidateBoatRim(const PhysicsJoltSdk::BodyInfo& info) const {
    const bool angular_zero = info.angular_factor[0] == 0.0f &&
                              info.angular_factor[1] == 0.0f &&
                              info.angular_factor[2] == 0.0f;
    const bool radius_ok = std::fabs(info.shape.radius - 3.95f) < 0.01f ||
                           std::fabs(info.shape.radius - 4.2f) < 0.01f;
    return info.dynamic != 0 && info.kinematic == 0 && info.group == 64 && info.mask == 2528 &&
           std::fabs(info.inverse_mass - 0.001f) < 1.0e-7f && angular_zero && radius_ok &&
           std::fabs(info.shape.offset[0]) < 1.0e-4f &&
           std::fabs(info.shape.offset[1]) < 1.0e-4f &&
           std::fabs(info.shape.offset[2]) < 1.0e-4f;
}

bool Engine::ValidateBoatHull(const PhysicsJoltSdk::BodyInfo& info) const {
    if (!info.dynamic || info.kinematic) return false;
    if (info.shape.kind != PhysicsJoltSdk::ShapeKind::Cylinder ||
        info.shape.up_axis != 1)
        return false;
    if (info.group != 512 || info.mask != 736) return false;
    if (std::fabs(info.inverse_mass - 0.002f) > 1.0e-5f) return false;
    const bool radius_ok = std::fabs(info.shape.radius - 4.0f) < 0.01f ||
                           std::fabs(info.shape.radius - 3.75f) < 0.01f;
    if (!radius_ok || std::fabs(info.shape.half_height - 1.5f) > 0.05f) return false;
    return std::fabs(info.shape.offset[0]) < 1.0e-3f &&
           std::fabs(info.shape.offset[1] - 1.5f) < 0.05f &&
           std::fabs(info.shape.offset[2]) < 1.0e-3f;
}

bool Engine::ValidateBody(const PhysicsJoltSdk::BodyInfo& info, std::string& reason) const {
    using PhysicsJoltSdk::ShapeKind;
    if (!info.body) {
        reason = "null body";
        return false;
    }
    if (!finite3(info.position) || !finite4(info.rotation) ||
        !finite3(info.linear_velocity) || !finite3(info.angular_velocity)) {
        reason = "non-finite body state";
        return false;
    }
    switch (info.shape.kind) {
        case ShapeKind::Box:
            if (!finite3(info.shape.half_extent) || info.shape.half_extent[0] <= 0 ||
                info.shape.half_extent[1] <= 0 || info.shape.half_extent[2] <= 0) {
                reason = "invalid box";
                return false;
            }
            return true;
        case ShapeKind::Sphere:
            if (!std::isfinite(info.shape.radius) || info.shape.radius <= 0) {
                reason = "invalid sphere";
                return false;
            }
            return true;
        case ShapeKind::Capsule:
            if (info.shape.up_axis != 1) {
                reason = "capsule up axis is not Y";
                return false;
            }
            if (!std::isfinite(info.shape.radius) || info.shape.radius <= 0 ||
                !std::isfinite(info.shape.half_height) || info.shape.half_height <= 0) {
                reason = "invalid capsule";
                return false;
            }
            return true;
        case ShapeKind::Cylinder:
            if (info.shape.up_axis != 1) {
                reason = "cylinder up axis is not Y";
                return false;
            }
            if (!std::isfinite(info.shape.radius) || info.shape.radius <= 0 ||
                !std::isfinite(info.shape.half_height) || info.shape.half_height <= 0) {
                reason = "invalid cylinder";
                return false;
            }
            return true;
        case ShapeKind::Plane:
            if (!finite3(info.shape.plane_normal) || !std::isfinite(info.shape.plane_constant)) {
                reason = "invalid plane";
                return false;
            }
            if (std::fabs(info.shape.plane_normal[0]) > 1.0e-4f ||
                std::fabs(info.shape.plane_normal[1] - 1.0f) > 1.0e-4f ||
                std::fabs(info.shape.plane_normal[2]) > 1.0e-4f ||
                std::fabs(info.shape.plane_constant) > 1.0e-4f) {
                reason = "plane is not Y=0";
                return false;
            }
            return true;
        case ShapeKind::BoatRim:
            if (!ValidateBoatRim(info) || std::fabs(info.shape.half_height - 1.5f) > 1.0e-4f ||
                std::fabs(info.shape.offset[0]) > 1.0e-4f ||
                std::fabs(info.shape.offset[1]) > 1.0e-4f ||
                std::fabs(info.shape.offset[2]) > 1.0e-4f) {
                reason = "boat rim profile mismatch";
                return false;
            }
            return true;
        case ShapeKind::TriangleMesh:
            if (info.dynamic || info.kinematic || info.inverse_mass != 0.0f) {
                reason = "dynamic triangle mesh outside boat rim profile";
                return false;
            }
            if (std::fabs(info.shape.offset[0]) > 1.0e-4f ||
                std::fabs(info.shape.offset[1]) > 1.0e-4f ||
                std::fabs(info.shape.offset[2]) > 1.0e-4f) {
                reason = "translated triangle mesh terrain";
                return false;
            }
            return ValidateTerrain(info, reason);
        case ShapeKind::Compound:
            reason = "compound shape";
            return false;
        case ShapeKind::ConvexHull:
            reason = "convex hull shape";
            return false;
        default:
            reason = "unsupported shape kind";
            return false;
    }
}

bool Engine::ValidateTerrain(const PhysicsJoltSdk::BodyInfo& info, std::string& reason) const {
    if (info.dynamic || info.kinematic || info.inverse_mass != 0.0f) {
        reason = "dynamic triangle mesh";
        return false;
    }
    const unsigned int parts = sdk_->BodyMeshPartCount(info.body);
    if (parts == 0 || parts > 1024) {
        reason = "unreadable triangle mesh";
        return false;
    }
    unsigned long long total_triangles = 0;
    for (unsigned int p = 0; p < parts; ++p) {
        PhysicsJoltSdk::MeshInfo mesh{};
        if (!sdk_->BodyMeshPart(info.body, p, &mesh)) {
            reason = "invalid triangle mesh part " + std::to_string(p);
            return false;
        }
        if (mesh.triangle_count == 0 || mesh.vertex_count == 0 || !mesh.vertices ||
            !mesh.indices || (mesh.index_size != 2 && mesh.index_size != 4) ||
            mesh.vertex_stride < 12 || mesh.index_stride < mesh.index_size * 3 ||
            !finite3(mesh.scaling) || mesh.scaling[0] <= 0 || mesh.scaling[1] <= 0 ||
            mesh.scaling[2] <= 0) {
            reason = "invalid triangle mesh part " + std::to_string(p);
            return false;
        }
        total_triangles += mesh.triangle_count;
    }
    if (total_triangles == 0 || total_triangles > 262144) {
        reason = "triangle mesh too large";
        return false;
    }
    return true;
}

bool Engine::ValidateConstraints(const void* world, const PhysicsJoltSdk::BodyInfo* infos,
                                 unsigned int count, std::vector<std::pair<void*, void*>>& pairs,
                                 std::string& reason) const {
    pairs.clear();
    const unsigned int constraints = sdk_->WorldConstraintCount(world);
    if (constraints == 0) return true;
    std::unordered_set<void*> used;
    for (unsigned int i = 0; i < constraints; ++i) {
        PhysicsJoltSdk::ConstraintInfo constraint{};
        if (!sdk_->WorldConstraint(world, i, &constraint)) {
            reason = "unreadable constraint " + std::to_string(i);
            return false;
        }
        if (!constraint.enabled || constraint.type != 11u) { // FIXED_CONSTRAINT_TYPE
            reason = "unsupported constraint type=" + std::to_string(constraint.type) +
                     " enabled=" + std::to_string(constraint.enabled);
            return false;
        }
        const PhysicsJoltSdk::BodyInfo* a = nullptr;
        const PhysicsJoltSdk::BodyInfo* b = nullptr;
        for (unsigned int j = 0; j < count; ++j) {
            if (infos[j].body == constraint.body_a) a = &infos[j];
            if (infos[j].body == constraint.body_b) b = &infos[j];
        }
        if (!a || !b || a->body == b->body) {
            reason = "constraint references missing/invalid bodies";
            return false;
        }
        const bool a_rim = a->shape.kind == PhysicsJoltSdk::ShapeKind::BoatRim;
        const bool b_rim = b->shape.kind == PhysicsJoltSdk::ShapeKind::BoatRim;
        if (a_rim == b_rim) {
            reason = "fixed constraint is not a boat rim/hull pair";
            return false;
        }
        const auto& rim = a_rim ? *a : *b;
        const auto& hull = a_rim ? *b : *a;
        if (!ValidateBoatHull(hull)) {
            reason = "fixed constraint hull profile mismatch";
            return false;
        }
        if (std::fabs((rim.shape.radius - 0.2f) - hull.shape.radius) > 0.001f) {
            reason = "boat rim/hull radius mismatch";
            return false;
        }
        if (!used.insert(rim.body).second || !used.insert(hull.body).second) {
            reason = "unsupported boat constraint graph";
            return false;
        }
        pairs.emplace_back(rim.body, hull.body);
    }
    return true;
}

bool Engine::AllocateSlot(WorldState& state, void* body, BodySlot** out_slot) {
    if (!out_slot) return false;
    unsigned int slot_index = 0;
    if (!state.free_slots.empty()) {
        slot_index = state.free_slots.back();
        state.free_slots.pop_back();
    } else if (state.next_slot < state.slots.size()) {
        slot_index = state.next_slot++;
    } else {
        return false;
    }
    BodySlot &slot = state.slots[slot_index];
    const unsigned int next_generation =
            slot.generation == 0xffffffffu ? 1u : slot.generation + 1u;
    slot = BodySlot{};
    slot.generation = next_generation;
    slot.body = body;
    slot.alive = true;
    *out_slot = &slot;
    return true;
}

void Engine::FreeSlot(WorldState& state, unsigned int slot_index) {
    if (slot_index == 0 || slot_index >= state.slots.size()) return;
    BodySlot &slot = state.slots[slot_index];
    if (slot.body) state.slot_by_body.erase(slot.body);
    slot.alive = false;
    slot.body = nullptr;
    state.free_slots.push_back(slot_index);
}

void* Engine::BodyForHandle(const WorldState& state, DJHandle handle) const {
    if (handle.slot == 0 || handle.slot >= state.slots.size()) return nullptr;
    const BodySlot &slot = state.slots[handle.slot];
    if (!slot.alive || slot.generation != handle.generation) return nullptr;
    return slot.body;
}

bool Engine::FillShapeCommand(const PhysicsJoltSdk::BodyInfo& info, DJBody* body) const {
    if (!body) return false;
    using PhysicsJoltSdk::ShapeKind;
    std::string ignored;
    switch (info.shape.kind) {
        case ShapeKind::Box:
            body->shape = DJ_BOX;
            body->half_extent = vec3(info.shape.half_extent);
            break;
        case ShapeKind::Sphere:
            body->shape = DJ_SPHERE;
            body->radius = info.shape.radius;
            break;
        case ShapeKind::Capsule:
            body->shape = DJ_CAPSULE;
            body->radius = info.shape.radius;
            body->half_height = info.shape.half_height;
            break;
        case ShapeKind::Cylinder:
            body->shape = DJ_CYLINDER;
            body->radius = info.shape.radius;
            body->half_height = info.shape.half_height;
            break;
        case ShapeKind::Plane:
            body->shape = DJ_PLANE;
            break;
        case ShapeKind::BoatRim:
            body->shape = DJ_BOAT_RIM;
            body->radius = info.shape.radius;
            body->half_height = 1.5f;
            body->offset = DJVec3{0.0f, 1.5f, 0.0f};
            return true;
        case ShapeKind::TriangleMesh:
            body->shape = DJ_TERRAIN;
            break;
        default:
            (void)ignored;
            return false;
    }
    body->offset = vec3(info.shape.offset);
    return true;
}

bool Engine::AppendTerrainMesh(WorldState& state, void* body, unsigned int command_index) {
    const unsigned int parts = sdk_->BodyMeshPartCount(body);
    if (parts == 0 || parts > 1024) return false;
    const unsigned int start_vertex = static_cast<unsigned int>(state.mesh_vertices.size());
    unsigned int total_triangles = 0;
    for (unsigned int p = 0; p < parts; ++p) {
        PhysicsJoltSdk::MeshInfo mesh{};
        if (!sdk_->BodyMeshPart(body, p, &mesh) || mesh.triangle_count == 0 ||
            mesh.vertex_count == 0 || !mesh.vertices || !mesh.indices ||
            (mesh.index_size != 2 && mesh.index_size != 4) || mesh.vertex_stride < 12 ||
            mesh.index_stride < mesh.index_size * 3 || !finite3(mesh.scaling))
            return false;
        const auto* vertices = static_cast<const std::uint8_t*>(mesh.vertices);
        const auto* indices = static_cast<const std::uint8_t*>(mesh.indices);
        state.mesh_vertices.reserve(state.mesh_vertices.size() +
                                    static_cast<std::size_t>(mesh.triangle_count) * 3);
        for (unsigned int t = 0; t < mesh.triangle_count; ++t) {
            for (unsigned int k = 0; k < 3; ++k) {
                const std::size_t index_offset =
                        static_cast<std::size_t>(t) * mesh.index_stride +
                        static_cast<std::size_t>(k) * mesh.index_size;
                std::uint32_t index = 0;
                if (mesh.index_size == 4) {
                    std::memcpy(&index, indices + index_offset, sizeof(index));
                } else {
                    std::uint16_t short_index = 0;
                    std::memcpy(&short_index, indices + index_offset, sizeof(short_index));
                    index = short_index;
                }
                if (index >= mesh.vertex_count) return false;
                const std::uint8_t* vertex =
                        vertices + static_cast<std::size_t>(index) * mesh.vertex_stride;
                float xyz[3];
                std::memcpy(xyz, vertex, sizeof(xyz));
                xyz[0] *= mesh.scaling[0];
                xyz[1] *= mesh.scaling[1];
                xyz[2] *= mesh.scaling[2];
                if (!finite3(xyz) || std::fabs(xyz[0]) > 4096.0f ||
                    std::fabs(xyz[1]) > 4096.0f || std::fabs(xyz[2]) > 4096.0f)
                    return false;
                state.mesh_vertices.push_back(DJVec3{xyz[0], xyz[1], xyz[2]});
            }
        }
        total_triangles += mesh.triangle_count;
    }
    if (total_triangles == 0) return false;
    state.pending_meshes.push_back({command_index, total_triangles, start_vertex});
    return true;
}

bool Engine::BuildCommands(WorldState& state, const void* world, unsigned int max_substeps,
                           std::vector<void*>& clear_forces, std::string& reason) {
    (void)max_substeps;
    state.commands.clear();
    state.force_commands.clear();
    state.pending_meshes.clear();
    state.mesh_vertices.clear();
    state.meshes.clear();
    clear_forces.clear();

    const unsigned int count = sdk_->WorldBodyCount(world);
    if (count > options.capacity) {
        reason = "body count exceeds capacity";
        return false;
    }
    std::vector<PhysicsJoltSdk::BodyInfo> current;
    current.reserve(count);
    std::unordered_set<void*> seen;
    seen.reserve(count * 2 + 1);
    for (unsigned int i = 0; i < count; ++i) {
        PhysicsJoltSdk::BodyInfo info{};
        if (!sdk_->WorldBody(world, i, &info) || !info.body) {
            reason = "cannot read body " + std::to_string(i);
            return false;
        }
        if (!seen.insert(info.body).second) {
            reason = "duplicate body pointer at index " + std::to_string(i);
            return false;
        }
        if (!ValidateBody(info, reason)) {
            reason = "body " + std::to_string(i) + " " + reason;
            return false;
        }
        current.push_back(info);
    }
    std::vector<std::pair<void*, void*>> desired_pairs;
    if (!ValidateConstraints(world, current.data(), static_cast<unsigned int>(current.size()),
                             desired_pairs, reason))
        return false;

    // Phase 1: unbind every previously bound pair before any destroy/recreate.
    std::vector<DJCommand> unbinds;
    unbinds.reserve(state.bound_pairs.size());
    for (const BoundPair &pair : state.bound_pairs) {
        DJCommand cmd{};
        cmd.op = DJ_UNBIND_FIXED;
        cmd.body.motion.handle = {pair.slot_a, pair.generation_a};
        cmd.body.group = pair.slot_b;
        cmd.body.mask = pair.generation_b;
        unbinds.push_back(cmd);
    }
    state.bound_pairs.clear();

    std::vector<DJCommand> destroys;
    std::vector<DJCommand> updates;
    std::vector<DJCommand> binds;

    // Phase 2: destroy removed bodies.
    std::vector<unsigned int> removed_slots;
    for (const auto &[body, slot_index] : state.slot_by_body) {
        if (seen.find(body) == seen.end()) removed_slots.push_back(slot_index);
    }
    for (const unsigned int slot_index : removed_slots) {
        if (slot_index == 0 || slot_index >= state.slots.size()) continue;
        BodySlot &slot = state.slots[slot_index];
        if (!slot.alive) continue;
        DJCommand cmd{};
        cmd.op = DJ_DESTROY;
        cmd.body.motion.handle = {slot_index, slot.generation};
        destroys.push_back(cmd);
        state.destroys++;
        ++stats_.bodies_destroyed;
        FreeSlot(state, slot_index);
    }

    for (const auto &info : current) {
        auto existing = state.slot_by_body.find(info.body);
        const ShapeKey key = MakeShapeKey(info);
        bool need_create = existing == state.slot_by_body.end();
        unsigned int slot_index = 0;
        if (!need_create) {
            slot_index = existing->second;
            BodySlot &slot = state.slots[slot_index];
            if (!(slot.shape == key)) {
                DJCommand destroy{};
                destroy.op = DJ_DESTROY;
                destroy.body.motion.handle = {slot_index, slot.generation};
                destroys.push_back(destroy);
                state.destroys++;
                ++stats_.bodies_destroyed;
                FreeSlot(state, slot_index);
                need_create = true;
            }
        }
        if (need_create) {
            BodySlot *slot_ptr = nullptr;
            if (!AllocateSlot(state, info.body, &slot_ptr)) {
                reason = "body capacity exhausted";
                return false;
            }
            slot_index = static_cast<unsigned int>(slot_ptr - state.slots.data());
            BodySlot &slot = *slot_ptr;
            slot.shape = key;
            slot.dynamic = info.dynamic != 0;
            slot.kinematic = info.kinematic != 0;
            slot.sensor = (info.collision_flags & 4u) != 0;
            slot.group = info.group;
            slot.mask = EffectiveMask(info);
            slot.damping[0] = info.linear_damping;
            slot.damping[1] = info.angular_damping;
            slot.friction = info.friction;
            slot.restitution = info.restitution;
            std::copy(info.position, info.position + 3, slot.position);
            std::copy(info.rotation, info.rotation + 4, slot.rotation);
            std::copy(info.linear_velocity, info.linear_velocity + 3, slot.linear_velocity);
            std::copy(info.angular_velocity, info.angular_velocity + 3, slot.angular_velocity);
            slot.activation = info.active;
            state.slot_by_body.emplace(info.body, slot_index);

            DJCommand create{};
            create.op = DJ_CREATE;
            create.velocity_axes = 7;
            auto &motion = create.body.motion;
            motion.handle = {slot_index, slot.generation};
            motion.position = vec3(info.position);
            motion.rotation = quat(info.rotation);
            motion.linear = vec3(info.linear_velocity);
            motion.angular = vec3(info.angular_velocity);
            motion.active = (info.active != 2 && info.active != 5) ? 1u : 0u;
            create.body.group = info.group;
            create.body.mask = EffectiveMask(info);
            create.body.lock_rotation = (key.flags & 4u) ? 1u : 0u;
            create.body.mass = info.dynamic ? 1.0f / info.inverse_mass : 0.0f;
            create.body.kinematic = info.kinematic ? 1u : 0u;
            create.body.sensor = (info.collision_flags & 4u) ? 1u : 0u;
            create.body.friction = info.friction;
            create.body.restitution = info.restitution;
            create.body.linear_damping = info.linear_damping;
            create.body.angular_damping = info.angular_damping;
            if (!FillShapeCommand(info, &create.body)) {
                reason = "unsupported shape command";
                return false;
            }
            const unsigned int update_index = static_cast<unsigned int>(updates.size());
            updates.push_back(create);
            state.creates++;
            ++stats_.bodies_created;
            if (info.shape.kind == PhysicsJoltSdk::ShapeKind::TriangleMesh) {
                if (!AppendTerrainMesh(state, info.body, update_index)) {
                    reason = "terrain mesh conversion failed";
                    return false;
                }
            }
        } else {
            BodySlot &slot = state.slots[slot_index];
            const DJHandle handle{slot_index, slot.generation};
            if (dist_sq3(info.position, slot.position) > kPositionEpsilonSq ||
                rotation_differs(info.rotation, slot.rotation)) {
                DJCommand teleport{};
                teleport.op = DJ_TELEPORT;
                teleport.body.motion.handle = handle;
                teleport.body.motion.position = vec3(info.position);
                teleport.body.motion.rotation = quat(info.rotation);
                updates.push_back(teleport);
                std::copy(info.position, info.position + 3, slot.position);
                std::copy(info.rotation, info.rotation + 4, slot.rotation);
                ++stats_.teleports;
            }
            if (dist_sq3(info.linear_velocity, slot.linear_velocity) > kVelocityEpsilonSq ||
                dist_sq3(info.angular_velocity, slot.angular_velocity) > kVelocityEpsilonSq) {
                DJCommand velocity{};
                velocity.op = DJ_VELOCITY;
                velocity.velocity_axes = 7;
                velocity.body.motion.handle = handle;
                velocity.body.motion.linear = vec3(info.linear_velocity);
                velocity.body.motion.angular = vec3(info.angular_velocity);
                updates.push_back(velocity);
                std::copy(info.linear_velocity, info.linear_velocity + 3, slot.linear_velocity);
                std::copy(info.angular_velocity, info.angular_velocity + 3, slot.angular_velocity);
                ++stats_.velocity_writes;
            }
            const unsigned int mask = EffectiveMask(info);
            if (slot.group != info.group || slot.mask != mask) {
                DJCommand filter{};
                filter.op = DJ_FILTER;
                filter.body.motion.handle = handle;
                filter.body.group = info.group;
                filter.body.mask = mask;
                updates.push_back(filter);
                slot.group = info.group;
                slot.mask = mask;
            }
            if (slot.damping[0] != info.linear_damping ||
                slot.damping[1] != info.angular_damping) {
                DJCommand damping{};
                damping.op = DJ_DAMPING;
                damping.body.motion.handle = handle;
                damping.body.linear_damping = info.linear_damping;
                damping.body.angular_damping = info.angular_damping;
                updates.push_back(damping);
                slot.damping[0] = info.linear_damping;
                slot.damping[1] = info.angular_damping;
            }
            slot.activation = info.active;
        }
        if (info.dynamic) {
            const unsigned int force_slot = state.slot_by_body[info.body];
            const BodySlot &slot = state.slots[force_slot];
            const float mass = 1.0f / info.inverse_mass;
            const float force[3] = {
                    info.gravity[0] + info.total_force[0] - mass * state.gravity[0],
                    info.gravity[1] + info.total_force[1] - mass * state.gravity[1],
                    info.gravity[2] + info.total_force[2] - mass * state.gravity[2]};
            if (std::fabs(force[0]) > 1e-5f || std::fabs(force[1]) > 1e-5f ||
                std::fabs(force[2]) > 1e-5f) {
                DJCommand cmd{};
                cmd.op = DJ_FORCE;
                cmd.body.motion.handle = {force_slot, slot.generation};
                cmd.body.motion.linear = vec3(force);
                state.force_commands.push_back(cmd);
                ++stats_.force_commands;
            }
        }
        clear_forces.push_back(info.body);
    }

    for (const auto &pair : desired_pairs) {
        auto ita = state.slot_by_body.find(pair.first);
        auto itb = state.slot_by_body.find(pair.second);
        if (ita == state.slot_by_body.end() || itb == state.slot_by_body.end()) {
            reason = "constraint pair missing from exported body set";
            return false;
        }
        const unsigned int slot_a = ita->second;
        const unsigned int slot_b = itb->second;
        BodySlot &a = state.slots[slot_a];
        BodySlot &b = state.slots[slot_b];
        DJCommand bind{};
        bind.op = DJ_BIND_FIXED;
        bind.body.motion.handle = {slot_a, a.generation};
        bind.body.group = slot_b;
        bind.body.mask = b.generation;
        binds.push_back(bind);
        state.bound_pairs.push_back({slot_a, a.generation, slot_b, b.generation});
    }

    const unsigned int prefix =
            static_cast<unsigned int>(unbinds.size() + destroys.size());
    state.commands.reserve(prefix + updates.size() + binds.size());
    state.commands.insert(state.commands.end(), unbinds.begin(), unbinds.end());
    state.commands.insert(state.commands.end(), destroys.begin(), destroys.end());
    state.commands.insert(state.commands.end(), updates.begin(), updates.end());
    state.commands.insert(state.commands.end(), binds.begin(), binds.end());

    state.meshes.clear();
    if (!state.pending_meshes.empty()) {
        state.meshes.reserve(state.pending_meshes.size());
        for (const auto &pending : state.pending_meshes) {
            state.meshes.push_back(DJMesh{pending.command_index + prefix, pending.triangle_count,
                                          state.mesh_vertices.data() + pending.vertex_offset});
        }
    }
    return true;
}

bool Engine::ValidateWorld(Engine::WorldState& state, const void* world, std::string& reason) const {
    float gravity[3] = {0, 0, 0};
    if (!sdk_->WorldGravity(world, gravity) || !finite3(gravity)) {
        reason = "invalid world gravity";
        return false;
    }
    const unsigned int count = sdk_->WorldBodyCount(world);
    if (count > options.capacity) {
        reason = "body count " + std::to_string(count) + " exceeds capacity " +
                 std::to_string(options.capacity);
        return false;
    }
    std::vector<PhysicsJoltSdk::BodyInfo> infos;
    infos.reserve(count);
    for (unsigned int i = 0; i < count; ++i) {
        PhysicsJoltSdk::BodyInfo info{};
        if (!sdk_->WorldBody(world, i, &info) || !info.body) {
            reason = "cannot read body " + std::to_string(i);
            return false;
        }
        if (!ValidateBody(info, reason)) {
            reason = "body " + std::to_string(i) + " " + reason;
            return false;
        }
        infos.push_back(info);
    }
    std::vector<std::pair<void*, void*>> pairs;
    if (!ValidateConstraints(world, infos.data(), static_cast<unsigned int>(infos.size()),
                             pairs, reason))
        return false;
    state.capacity = std::max<unsigned int>(count + 64, 1024);
    if (state.capacity > options.capacity) state.capacity = options.capacity;
    for (int i = 0; i < 3; ++i) state.gravity[i] = gravity[i];
    return true;
}

std::shared_ptr<Engine::WorldState> Engine::EnsureWorldState(void* world) {
    if (!world) return nullptr;
    {
        std::lock_guard lock(mutex_);
        if (!sdk_ || !api_ || shutdown_requested_ || shutting_down_) return nullptr;
        auto found = worlds_.find(world);
        if (found != worlds_.end()) return found->second;
        if (worlds_.size() >= options.max_worlds) {
            Log(3, "[physics_jolt] world refused: max_worlds reached");
            ++stats_.worlds_refused;
            return nullptr;
        }
    }
    if (!sdk_->IsPhysicsWorld(world)) return nullptr;
    WorldState tmp;
    tmp.world = world;
    std::string reason;
    if (!ValidateWorld(tmp, world, reason)) {
        Log(3, "[physics_jolt] world refused: " + reason + "; native Bullet stays active");
        ++stats_.worlds_refused;
        return nullptr;
    }
    DJConfig config{};
    config.capacity = tmp.capacity;
    config.threads = options.threads;
    config.gravity = vec3(tmp.gravity);
    void* jolt = api_->create(&config);
    if (!jolt) {
        Log(3, "[physics_jolt] world refused: dj_backend create failed; native Bullet stays active");
        ++stats_.worlds_refused;
        ++stats_.failures;
        return nullptr;
    }
    auto state = std::make_shared<WorldState>();
    state->world = tmp.world;
    state->capacity = tmp.capacity;
    for (int i = 0; i < 3; ++i) state->gravity[i] = tmp.gravity[i];
    state->jolt = jolt;
    const unsigned int bodies = sdk_->WorldBodyCount(world);
    state->slots.resize(state->capacity + 1);
    state->commands.reserve(bodies * 2 + 8);
    state->force_commands.reserve(bodies);
    {
        std::lock_guard lock(mutex_);
        if (!sdk_ || !api_ || shutdown_requested_ || shutting_down_ ||
            worlds_.size() >= options.max_worlds) {
            if (api_ && api_->destroy) api_->destroy(state->jolt);
            state->jolt = nullptr;
            if (shutdown_requested_ || shutting_down_) return nullptr;
            Log(3, "[physics_jolt] world refused: max_worlds reached");
            ++stats_.worlds_refused;
            return nullptr;
        }
        auto [it, ok] = worlds_.emplace(world, state);
        if (!ok) {
            if (api_ && api_->destroy) api_->destroy(state->jolt);
            state->jolt = nullptr;
            return it->second;
        }
    }
    char line[256];
    std::snprintf(line, sizeof(line),
                  "[physics_jolt] world registered world=%p bodies=%u gravity=(%.2f,%.2f,%.2f) "
                  "capacity=%u",
                  world, bodies, state->gravity[0], state->gravity[1], state->gravity[2],
                  state->capacity);
    Log(2, line);
    ++stats_.worlds_registered;
    return state;
}

bool Engine::AcquireStepCall(const std::shared_ptr<WorldState>& state, CallGuard& guard) {
    if (!state) return false;
    {
        std::lock_guard lock(mutex_);
        if (!sdk_ || !api_ || shutdown_requested_ || shutting_down_) return false;
        auto it = worlds_.find(state->world);
        if (it == worlds_.end() || it->second != state) return false;
        if (state->cleaned || state->destroy_pending || state->retire_pending || state->failed)
            return false;
        ++state->in_flight;
        ++active_calls_;
    }
    t_engine_call_impls.push_back(this);
    guard.engine = this;
    guard.state = state;
    guard.active = true;
    return true;
}

bool Engine::AcquireExistingCall(void* world, CallGuard& guard) {
    if (!world) return false;
    std::shared_ptr<WorldState> state;
    {
        std::lock_guard lock(mutex_);
        if (!sdk_ || !api_ || shutdown_requested_ || shutting_down_) return false;
        auto it = worlds_.find(world);
        if (it == worlds_.end()) return false;
        state = it->second;
        if (!state || state->cleaned || state->destroy_pending || state->retire_pending ||
            state->failed || !state->jolt)
            return false;
        ++state->in_flight;
        ++active_calls_;
    }
    t_engine_call_impls.push_back(this);
    guard.engine = this;
    guard.state = state;
    guard.active = true;
    return true;
}

void Engine::ReleaseCall(const std::shared_ptr<WorldState>& state) {
    std::shared_ptr<WorldState> to_destroy;
    const DJApi* api = nullptr;
    bool do_shutdown = false;
    {
        std::lock_guard lock(mutex_);
        if (state) {
            if (state->in_flight) --state->in_flight;
            if (state->in_flight == 0 &&
                (state->destroy_pending || state->retire_pending || state->failed) &&
                !state->cleaned) {
                state->cleaned = true;
                auto it = worlds_.find(state->world);
                if (it != worlds_.end() && it->second == state) worlds_.erase(it);
                to_destroy = state;
                api = api_;
            }
        }
        if (!to_destroy) {
            if (active_calls_) --active_calls_;
            if (active_calls_ == 0 && shutdown_requested_ && !shutting_down_) do_shutdown = true;
        }
    }
    // Keep the entered-call count until backend destruction has returned.
    if (to_destroy) {
        DestroyState(*to_destroy, api, to_destroy->destroy_pending);
        {
            std::lock_guard lock(mutex_);
            if (active_calls_) --active_calls_;
            if (active_calls_ == 0 && shutdown_requested_ && !shutting_down_) do_shutdown = true;
        }
    }
    for (auto it = t_engine_call_impls.rbegin(); it != t_engine_call_impls.rend(); ++it) {
        if (*it == this) {
            t_engine_call_impls.erase(std::next(it).base());
            break;
        }
    }
    cv_.notify_all();
    if (do_shutdown) FinalizeShutdown();
}

void Engine::DestroyWorld(void* world) {
    if (!world) return;
    std::shared_ptr<WorldState> state;
    const DJApi* api = nullptr;
    CallGuard guard;
    {
        std::lock_guard lock(mutex_);
        auto it = worlds_.find(world);
        if (it == worlds_.end()) return;
        state = it->second;
        if (!state || state->cleaned) return;
        state->destroy_pending = true;
        if (state->in_flight > 0) return;
        state->cleaned = true;
        worlds_.erase(it);
        api = api_;
        ++state->in_flight;
        ++active_calls_;
        guard.engine = this;
        guard.state = state;
        guard.active = true;
        t_engine_call_impls.push_back(this);
    }
    // Backend destruction stays inside an entered call; the guard releases the
    // ownership count only after DestroyState has returned.
    DestroyState(*state, api, true);
    guard.Release();
}

int Engine::StepWorld(void* world, float time_step, int max_substeps,
                      float fixed_time_step, int* out_steps) {
    if (out_steps) *out_steps = 0;
    if (!world) return 0;
    std::shared_ptr<WorldState> state_ptr = EnsureWorldState(world);
    if (!state_ptr) return 0;
    CallGuard guard;
    if (!AcquireStepCall(state_ptr, guard)) return 0;
    WorldState &state = *state_ptr;
    if (!std::isfinite(time_step) || time_step < 0.0f) {
        state.retire_pending = true;
        return 0;
    }

    int num_substeps = 0;
    int actual_substeps = 0;
    float dt = fixed_time_step;
    if (max_substeps > 0) {
        if (!(fixed_time_step > 0.0f) || fixed_time_step > 1.0f) {
            state.retire_pending = true;
            return 0;
        }
        state.fixed_dt = fixed_time_step;
        state.local_time += time_step;
        if (state.local_time >= fixed_time_step) {
            num_substeps = static_cast<int>(state.local_time / fixed_time_step);
            state.local_time -= static_cast<float>(num_substeps) * fixed_time_step;
        }
        actual_substeps = std::min(num_substeps, max_substeps);
        dt = fixed_time_step;
    } else {
        dt = time_step;
        state.fixed_dt = 0.0f;
        if (std::fabs(time_step) < 1.0e-6f) {
            num_substeps = 0;
            actual_substeps = 0;
            dt = 1.0f / 60.0f;
        } else {
            num_substeps = 1;
            actual_substeps = 1;
        }
    }
    if (!(dt > 0.0f) || dt > 1.0f) {
        Log(4, "[physics_jolt] step refused: invalid dt");
        state.retire_pending = true;
        return 0;
    }

    std::vector<void*> clear_forces;
    std::string reason;
    if (!BuildCommands(state, world, static_cast<unsigned int>(actual_substeps), clear_forces,
                       reason)) {
        Log(3, "[physics_jolt] world unsupported after takeover: " + reason +
                       "; falling back to native Bullet");
        state.failed = true;
        state.retire_pending = true;
        ++stats_.failures;
        return 0;
    }

    std::vector<DJContact> contacts;
    std::vector<DJMotion> motions;
    std::vector<DJCommand> combined;
    static const std::vector<DJCommand> kNoCommands;
    auto run_one = [&](const std::vector<DJCommand>& commands, unsigned int steps,
                       bool include_force, const std::vector<DJMesh>* meshes) -> bool {
        combined.clear();
        if (include_force) {
            combined.reserve(commands.size() + state.force_commands.size());
            combined.insert(combined.end(), commands.begin(), commands.end());
            combined.insert(combined.end(), state.force_commands.begin(),
                            state.force_commands.end());
        } else {
            combined.assign(commands.begin(), commands.end());
        }
        DJOutput output{};
        int rc = DJ_OK;
        if (meshes && !meshes->empty()) {
            if (!api_->step_mesh) {
                Log(4, "[physics_jolt] backend lacks step_mesh for terrain world");
                return false;
            }
            rc = api_->step_mesh(state.jolt, combined.empty() ? nullptr : combined.data(),
                                 static_cast<uint32_t>(combined.size()), dt, steps, &output,
                                 meshes->data(), static_cast<uint32_t>(meshes->size()));
        } else {
            rc = api_->step(state.jolt, combined.empty() ? nullptr : combined.data(),
                            static_cast<uint32_t>(combined.size()), dt, steps, &output);
        }
        if (rc != DJ_OK) {
            // DJ_BUSY means another operation owns the sealed output; never
            // release an output this call does not own.
            char detail[160];
            std::snprintf(detail, sizeof(detail),
                          "[physics_jolt] dj_backend step rc=%d commands=%zu dt=%.6f steps=%u",
                          rc, combined.size(), dt, steps);
            Log(4, detail);
            return false;
        }
        if (output.contact_count) {
            contacts.insert(contacts.end(), output.contacts,
                            output.contacts + output.contact_count);
        }
        if (output.motion_count) {
            motions.assign(output.motions, output.motions + output.motion_count);
        }
        api_->release(state.jolt);
        return true;
    };

    bool ok = true;
    if (actual_substeps == 0) {
        ok = run_one(state.commands, 0, false, &state.meshes);
    } else {
        for (int i = 0; i < actual_substeps && ok; ++i) {
            ok = run_one(i == 0 ? state.commands : kNoCommands, 1, true,
                         i == 0 ? &state.meshes : nullptr);
        }
    }
    if (!ok) {
        Log(4, "[physics_jolt] dj_backend step failed; marking world failed and returning to Bullet");
        state.failed = true;
        state.retire_pending = true;
        ++stats_.failures;
        return 0;
    }

    // Commit force consumption only after the full backend step succeeded.
    for (void* body : clear_forces) sdk_->ClearBodyForces(body);

    for (const auto &motion : motions) {
        void* body = BodyForHandle(state, motion.handle);
        if (!body) continue;
        const unsigned int slot_index = motion.handle.slot;
        BodySlot &slot = state.slots[slot_index];
        if (!slot.alive || (!slot.dynamic && !slot.kinematic)) continue;
        float position[3], rotation[4], linear[3], angular[3];
        to_array(motion.position, position);
        to_array(motion.rotation, rotation);
        to_array(motion.linear, linear);
        to_array(motion.angular, angular);
        sdk_->WriteBodyMotion(body, position, rotation, linear, angular, motion.active ? 1u : 0u);
        std::copy(position, position + 3, slot.position);
        std::copy(rotation, rotation + 4, slot.rotation);
        std::copy(linear, linear + 3, slot.linear_velocity);
        std::copy(angular, angular + 3, slot.angular_velocity);
        state.writes++;
        ++stats_.body_writes;
    }
    if (state.destroy_pending || shutdown_requested_) {
        if (out_steps) *out_steps = num_substeps;
        return 1;
    }
    sdk_->SynchronizeMotionStates(world);
    if (state.destroy_pending || shutdown_requested_) {
        if (out_steps) *out_steps = num_substeps;
        return 1;
    }
    for (const auto &contact : contacts) {
        if (state.destroy_pending || shutdown_requested_) break;
        void* body_a = BodyForHandle(state, contact.a);
        void* body_b = BodyForHandle(state, contact.b);
        if (!body_a || !body_b) continue;
        const float point[3] = {contact.point.x, contact.point.y, contact.point.z};
        const float normal[3] = {contact.normal.x, contact.normal.y, contact.normal.z};
        state.contacts++;
        ++stats_.contacts;
        sdk_->DispatchContact(world, body_a, body_b, point, normal, 0.0f);
        if (state.destroy_pending || shutdown_requested_) break;
    }
    if (state.destroy_pending || shutdown_requested_) {
        if (out_steps) *out_steps = num_substeps;
        return 1;
    }

    state.steps++;
    state.substeps += static_cast<unsigned long long>(actual_substeps);
    ++stats_.steps;
    stats_.substeps += static_cast<unsigned long long>(actual_substeps);
    if (!state.first_step_logged) {
        state.first_step_logged = true;
        char line[256];
        std::snprintf(line, sizeof(line),
                      "[physics_jolt] first step world=%p substeps=%d bodies=%zu contacts=%zu",
                      world, actual_substeps, state.slot_by_body.size(), contacts.size());
        Log(2, line);
    }
    if (++state.log_counter >= std::max(1u, options.log_every)) {
        state.log_counter = 0;
        LogStatus("[physics_jolt] status");
    }
    if (out_steps) *out_steps = num_substeps;
    return 1;
}

int Engine::RayQuery(void* world, const float from[3], const float to[3],
                     float max_fraction, unsigned int ray_flags, void* query_context) {
    CallGuard guard;
    if (!AcquireExistingCall(world, guard)) return -1;
    WorldState &state = *guard.state;
    if (!from || !to || !api_->ray_test_stream) return -1;
    ++state.ray_queries;
    ++stats_.ray_queries;
    const float initial_clip = std::isfinite(max_fraction)
            ? std::clamp(max_fraction, 0.0f, 1.0f) : 1.0f;
    struct Context {
        Engine* engine;
        WorldState* state;
        void* provider_query;
        float clip_fraction;
    } context{this, &state, query_context, initial_clip};
    auto filter = [](void* user, DJHandle handle) -> int {
        auto* ctx = static_cast<Context*>(user);
        void* body = ctx->engine->BodyForHandle(*ctx->state, handle);
        if (!body || ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        return ctx->engine->sdk_->QueryNeedsCollision(ctx->provider_query, body) ? 1 : 0;
    };
    auto visitor = [](void* user, const DJRayHit* hit) -> int {
        auto* ctx = static_cast<Context*>(user);
        if (!hit || ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        if (!(hit->fraction >= 0.0f && hit->fraction < ctx->clip_fraction)) return 0;
        void* body = ctx->engine->BodyForHandle(*ctx->state, hit->handle);
        if (!body) return 1;
        ctx->state->ray_hits++;
        ++ctx->engine->stats_.ray_hits;
        float point[3] = {hit->point.x, hit->point.y, hit->point.z};
        float normal[3] = {hit->normal.x, hit->normal.y, hit->normal.z};
        float next_clip = ctx->clip_fraction;
        const bool keep = ctx->engine->sdk_->QueryDeliverRayHit(
                ctx->provider_query, body, point, normal, hit->fraction, &next_clip);
        ctx->clip_fraction = std::min(ctx->clip_fraction, next_clip);
        if (ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        return keep && ctx->clip_fraction > hit->fraction ? 1 : 0;
    };
    const int rc = api_->ray_test_stream(state.jolt, vec3(from), vec3(to), initial_clip,
                                         ray_flags, 0, 0, filter, &context, visitor, &context);
    return rc == DJ_OK ? 0 : -1;
}

int Engine::AabbQuery(void* world, const float min[3], const float max[3],
                      void* query_context) {
    CallGuard guard;
    if (!AcquireExistingCall(world, guard)) return -1;
    WorldState &state = *guard.state;
    if (!min || !max || !api_->aabb_test_stream) return -1;
    ++state.aabb_queries;
    ++stats_.aabb_queries;
    struct Context {
        Engine* engine;
        WorldState* state;
        void* provider_query;
        int delivered;
    } context{this, &state, query_context, 0};
    auto visitor = [](void* user, DJHandle handle) -> int {
        auto* ctx = static_cast<Context*>(user);
        if (ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        void* body = ctx->engine->BodyForHandle(*ctx->state, handle);
        if (!body) return 1;
        ++ctx->delivered;
        ctx->state->aabb_hits++;
        ++ctx->engine->stats_.aabb_hits;
        const bool keep = ctx->engine->sdk_->QueryBroadphaseCandidate(ctx->provider_query, body);
        if (ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        return keep ? 1 : 0;
    };
    const int rc = api_->aabb_test_stream(state.jolt, vec3(min), vec3(max), 0, 0,
                                          visitor, &context);
    return rc == DJ_OK ? context.delivered : -1;
}

int Engine::BroadphaseRayQuery(void* world, const float from[3], const float to[3],
                               const float sweep_min[3], const float sweep_max[3],
                               void* query_context) {
    CallGuard guard;
    if (!AcquireExistingCall(world, guard)) return -1;
    WorldState &state = *guard.state;
    if (!from || !to || !api_->broadphase_ray_test_stream) return -1;
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    const float* smin = sweep_min ? sweep_min : zero;
    const float* smax = sweep_max ? sweep_max : zero;
    struct Context {
        Engine* engine;
        WorldState* state;
        void* provider_query;
    } context{this, &state, query_context};
    auto visitor = [](void* user, DJHandle handle) -> int {
        auto* ctx = static_cast<Context*>(user);
        if (ctx->state->destroy_pending || ctx->state->retire_pending) return 0;
        void* body = ctx->engine->BodyForHandle(*ctx->state, handle);
        if (!body) return 1;
        const bool keep = ctx->engine->sdk_->QueryBroadphaseCandidate(ctx->provider_query, body);
        if (ctx->state->destroy_pending || ctx->state->retire_pending ||
            ctx->engine->shutdown_requested_)
            return 0;
        return keep ? 1 : 0;
    };
    const int rc = api_->broadphase_ray_test_stream(state.jolt, vec3(from), vec3(to),
                                                    vec3(smin), vec3(smax), visitor, &context);
    return rc == DJ_OK ? 0 : -1;
}

} // namespace physics_jolt_plugin
