#include "PhysicsJoltEngine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace physics_jolt_plugin {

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

bool shape_supported(const PhysicsJoltSdk::ShapeInfo& shape, std::string& reason) {
    using PhysicsJoltSdk::ShapeKind;
    switch (shape.kind) {
        case ShapeKind::Box:
            if (!finite3(shape.half_extent) || shape.half_extent[0] <= 0 ||
                shape.half_extent[1] <= 0 || shape.half_extent[2] <= 0) {
                reason = "invalid box";
                return false;
            }
            return true;
        case ShapeKind::Sphere:
            if (!std::isfinite(shape.radius) || shape.radius <= 0) {
                reason = "invalid sphere";
                return false;
            }
            return true;
        case ShapeKind::Capsule:
            if (shape.up_axis != 1) {
                reason = "capsule up axis is not Y";
                return false;
            }
            if (!std::isfinite(shape.radius) || shape.radius <= 0 ||
                !std::isfinite(shape.half_height) || shape.half_height <= 0) {
                reason = "invalid capsule";
                return false;
            }
            return true;
        case ShapeKind::Cylinder:
            if (shape.up_axis != 1) {
                reason = "cylinder up axis is not Y";
                return false;
            }
            if (!std::isfinite(shape.radius) || shape.radius <= 0 ||
                !std::isfinite(shape.half_height) || shape.half_height <= 0) {
                reason = "invalid cylinder";
                return false;
            }
            return true;
        case ShapeKind::Plane:
            if (!finite3(shape.plane_normal) || !std::isfinite(shape.plane_constant)) {
                reason = "invalid plane";
                return false;
            }
            if (std::fabs(shape.plane_normal[0]) > 1.0e-4f ||
                std::fabs(shape.plane_normal[1] - 1.0f) > 1.0e-4f ||
                std::fabs(shape.plane_normal[2]) > 1.0e-4f ||
                std::fabs(shape.plane_constant) > 1.0e-4f) {
                reason = "plane is not Y=0";
                return false;
            }
            return true;
        case ShapeKind::Compound:
            reason = "compound shape";
            return false;
        case ShapeKind::ConvexHull:
            reason = "convex hull shape";
            return false;
        case ShapeKind::TriangleMesh:
            return true;
        default:
            reason = "unsupported shape kind";
            return false;
    }
}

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

bool Engine::Initialize(PhysicsJoltSdk::IPhysicsJolt* sdk, const DJApi* api) {
    if (started_) return true;
    sdk_ = sdk;
    api_ = nullptr;
    if (!sdk_) {
        Log(4, "[physics_jolt] provider PhysicsJoltSdk unavailable");
        return false;
    }
    if (!api) {
        Log(4, "[physics_jolt] backend dj_backend unavailable (missing libdj_backend)");
        return false;
    }
    if (api->version != DJ_ABI_VERSION || api->size < sizeof(DJApi) ||
        !api->create || !api->destroy || !api->step || !api->release ||
        (options.require_queries && (!api->ray_test || !api->aabb_test))) {
        Log(4, "[physics_jolt] backend ABI refused (version/size/queries mismatch)");
        return false;
    }
    api_ = api;
    stats_ = {};
    worlds_.clear();
    if (!sdk_->Install(this)) {
        Log(4, "[physics_jolt] provider detour install refused; native Bullet intact");
        api_ = nullptr;
        return false;
    }
    started_ = true;
    Log(2, "[physics_jolt] installed backend=v1 worlds_max=" + std::to_string(options.max_worlds));
    return true;
}

void Engine::Shutdown() {
    if (!started_ && worlds_.empty()) return;
    if (started_ && sdk_) sdk_->Uninstall();
    for (auto &[world, state] : worlds_) {
        if (state.jolt && api_) api_->destroy(state.jolt);
        state.jolt = nullptr;
    }
    worlds_.clear();
    LogStatus("[physics_jolt] shutdown");
    started_ = false;
    sdk_ = nullptr;
    api_ = nullptr;
}

unsigned int Engine::active_worlds() const {
    unsigned int count = 0;
    for (const auto &[world, state] : worlds_)
        if (!state.refused && !state.failed && state.jolt) ++count;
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

Engine::ShapeKey Engine::MakeShapeKey(const PhysicsJoltSdk::BodyInfo& info) const {
    ShapeKey key;
    key.kind = static_cast<unsigned int>(info.shape.kind);
    key.up_axis = info.shape.up_axis;
    key.flags = (info.dynamic ? 1u : 0u) | (info.kinematic ? 2u : 0u) |
                ((info.angular_factor[0] == 0.0f && info.angular_factor[1] == 0.0f &&
                  info.angular_factor[2] == 0.0f)
                         ? 4u
                         : 0u);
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

bool Engine::FillShapeCommand(const PhysicsJoltSdk::BodyInfo& info, DJBody* body) const {
    if (!body) return false;
    std::string ignored;
    if (!shape_supported(info.shape, ignored)) return false;
    using PhysicsJoltSdk::ShapeKind;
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
        case ShapeKind::TriangleMesh:
            body->shape = DJ_TERRAIN;
            break;
        default:
            return false;
    }
    body->offset = vec3(info.shape.offset);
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

Engine::WorldState* Engine::EnsureWorldState(void* world) {
    if (!world || !sdk_ || !api_) return nullptr;
    auto found = worlds_.find(world);
    if (found != worlds_.end()) return &found->second;
    if (worlds_.size() >= options.max_worlds) {
        Log(3, "[physics_jolt] world refused: max_worlds reached");
        ++stats_.worlds_refused;
        auto [it, ok] = worlds_.emplace(world, WorldState{});
        it->second.world = world;
        it->second.refused = true;
        return nullptr;
    }
    if (!sdk_->IsPhysicsWorld(world)) return nullptr;
    WorldState state;
    state.world = world;
    std::string reason;
    if (!ValidateWorld(state, world, reason)) {
        Log(3, "[physics_jolt] world refused: " + reason + "; native Bullet stays active");
        ++stats_.worlds_refused;
        state.refused = true;
        auto [it, ok] = worlds_.emplace(world, std::move(state));
        return nullptr;
    }
    DJConfig config{};
    config.capacity = state.capacity;
    config.threads = options.threads;
    config.gravity = vec3(state.gravity);
    state.jolt = api_->create(&config);
    if (!state.jolt) {
        Log(3, "[physics_jolt] world refused: dj_backend create failed; native Bullet stays active");
        ++stats_.worlds_refused;
        ++stats_.failures;
        state.refused = true;
        auto [it, ok] = worlds_.emplace(world, std::move(state));
        return nullptr;
    }
    const unsigned int bodies = sdk_->WorldBodyCount(world);
    state.slots.resize(state.capacity + 1);
    state.commands.reserve(bodies * 2 + 8);
    state.force_commands.reserve(bodies);
    state.aabb_handles.reserve(256);
    char line[256];
    std::snprintf(line, sizeof(line),
                  "[physics_jolt] world registered world=%p bodies=%u gravity=(%.2f,%.2f,%.2f) "
                  "capacity=%u",
                  world, bodies, state.gravity[0], state.gravity[1], state.gravity[2],
                  state.capacity);
    Log(2, line);
    ++stats_.worlds_registered;
    auto [it, ok] = worlds_.emplace(world, std::move(state));
    return &it->second;
}

bool Engine::ValidateWorld(Engine::WorldState& state, const void* world, std::string& reason) {
    const unsigned int constraints = sdk_->WorldConstraintCount(world);
    if (constraints > 0) {
        reason = "constraints=" + std::to_string(constraints);
        return false;
    }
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
    for (unsigned int i = 0; i < count; ++i) {
        PhysicsJoltSdk::BodyInfo info{};
        if (!sdk_->WorldBody(world, i, &info)) {
            reason = "cannot read body " + std::to_string(i);
            return false;
        }
        if (!shape_supported(info.shape, reason)) {
            reason = "body " + std::to_string(i) + " " + reason;
            return false;
        }
        if (SkipDynamicTerrain(info)) continue;
        if (info.shape.kind == PhysicsJoltSdk::ShapeKind::TriangleMesh &&
            !ValidateTerrain(info, reason)) {
            reason = "body " + std::to_string(i) + " " + reason;
            return false;
        }
        if (!finite3(info.position) || !finite4(info.rotation) ||
            !finite3(info.linear_velocity) || !finite3(info.angular_velocity)) {
            reason = "body " + std::to_string(i) + " non-finite state";
            return false;
        }
    }
    state.capacity = std::max<unsigned int>(count + 64, 1024);
    if (state.capacity > options.capacity) state.capacity = options.capacity;
    for (int i = 0; i < 3; ++i) state.gravity[i] = gravity[i];
    return true;
}

bool Engine::ValidateTerrain(const PhysicsJoltSdk::BodyInfo& info, std::string& reason) const {
    if (info.dynamic || info.kinematic || info.inverse_mass != 0.0f) {
        reason = "dynamic triangle mesh";
        return false;
    }
    PhysicsJoltSdk::MeshInfo mesh{};
    if (!sdk_->BodyMesh(info.body, &mesh)) {
        reason = "unreadable triangle mesh";
        return false;
    }
    if (mesh.triangle_count == 0 || mesh.vertex_count == 0 || !mesh.vertices || !mesh.indices ||
        (mesh.index_size != 2 && mesh.index_size != 4) || mesh.vertex_stride < 12 ||
        mesh.index_stride < mesh.index_size * 3) {
        reason = "invalid triangle mesh";
        return false;
    }
    if (mesh.triangle_count > 200000) {
        reason = "triangle mesh too large";
        return false;
    }
    return true;
}

bool Engine::AppendTerrainMesh(Engine::WorldState& state, void* body, unsigned int command_index) {
    PhysicsJoltSdk::MeshInfo mesh{};
    if (!sdk_->BodyMesh(body, &mesh) || mesh.triangle_count == 0 || mesh.vertex_count == 0 ||
        !mesh.vertices || !mesh.indices || (mesh.index_size != 2 && mesh.index_size != 4) ||
        mesh.vertex_stride < 12 || mesh.index_stride < mesh.index_size * 3)
        return false;
    const auto* vertices = static_cast<const std::uint8_t*>(mesh.vertices);
    const auto* indices = static_cast<const std::uint8_t*>(mesh.indices);
    const unsigned int vertex_offset = static_cast<unsigned int>(state.mesh_vertices.size());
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
            const std::uint8_t* vertex = vertices + static_cast<std::size_t>(index) * mesh.vertex_stride;
            float xyz[3];
            std::memcpy(xyz, vertex, sizeof(xyz));
            if (!finite3(xyz) || std::fabs(xyz[0]) > 4096.0f || std::fabs(xyz[1]) > 4096.0f ||
                std::fabs(xyz[2]) > 4096.0f)
                return false;
            state.mesh_vertices.push_back(DJVec3{xyz[0], xyz[1], xyz[2]});
        }
    }
    state.pending_meshes.push_back(
            {command_index, mesh.triangle_count, vertex_offset});
    return true;
}

void Engine::BuildCommands(Engine::WorldState& state, const void* world, unsigned int max_substeps) {
    (void)max_substeps;
    state.commands.clear();
    state.force_commands.clear();
    state.pending_meshes.clear();
    state.mesh_vertices.clear();
    state.meshes.clear();
    const unsigned int count = sdk_->WorldBodyCount(world);
    std::vector<PhysicsJoltSdk::BodyInfo> current;
    current.reserve(count);
    std::unordered_set<void*> seen;
    seen.reserve(count * 2 + 1);
    for (unsigned int i = 0; i < count; ++i) {
        PhysicsJoltSdk::BodyInfo info{};
        if (!sdk_->WorldBody(world, i, &info) || !info.body) continue;
        std::string reason;
        if (SkipDynamicTerrain(info)) {
            if (!state.skipped_dynamic_terrain) {
                state.skipped_dynamic_terrain = true;
                Log(2, "[physics_jolt] skipping dynamic triangle-mesh collision body (unsupported in Jolt adapter)");
            }
            continue;
        }
        if (!shape_supported(info.shape, reason) ||
            (info.shape.kind == PhysicsJoltSdk::ShapeKind::TriangleMesh &&
             !ValidateTerrain(info, reason))) {
            Log(3, "[physics_jolt] world unsupported after takeover: body_index=" +
                       std::to_string(i) + " " + reason + "; falling back to native Bullet");
            state.failed = true;
            ++stats_.failures;
            return;
        }
        if (!seen.insert(info.body).second) continue;
        current.push_back(info);
    }

    // Bodies removed from the Bullet world. FreeSlot() erases from
    // slot_by_body, so collect first and mutate after the scan.
    std::vector<unsigned int> removed_slots;
    for (const auto &[body, slot_index] : state.slot_by_body) {
        if (seen.find(body) != seen.end()) continue;
        removed_slots.push_back(slot_index);
    }
    for (const unsigned int slot_index : removed_slots) {
        if (slot_index == 0 || slot_index >= state.slots.size()) continue;
        BodySlot &slot = state.slots[slot_index];
        if (!slot.alive) continue;
        DJCommand cmd{};
        cmd.op = DJ_DESTROY;
        cmd.body.motion.handle = {slot_index, slot.generation};
        state.commands.push_back(cmd);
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
                state.commands.push_back(destroy);
                state.destroys++;
                ++stats_.bodies_destroyed;
                FreeSlot(state, slot_index);
                need_create = true;
            }
        }
        if (need_create) {
            BodySlot *slot_ptr = nullptr;
            if (!AllocateSlot(state, info.body, &slot_ptr)) {
                Log(3, "[physics_jolt] body capacity exhausted; falling back to native Bullet");
                state.failed = true;
                ++stats_.failures;
                return;
            }
            slot_index = static_cast<unsigned int>(slot_ptr - state.slots.data());
            BodySlot &slot = *slot_ptr;
            slot.shape = key;
            slot.dynamic = info.dynamic != 0;
            slot.kinematic = info.kinematic != 0;
            slot.group = info.group;
            slot.mask = info.mask;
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
            create.body.mask = info.mask;
            create.body.lock_rotation = key.flags & 4u ? 1u : 0u;
            create.body.mass = info.dynamic ? 1.0f / info.inverse_mass : 0.0f;
            create.body.friction = info.friction;
            create.body.restitution = info.restitution;
            create.body.linear_damping = info.linear_damping;
            create.body.angular_damping = info.angular_damping;
            if (!FillShapeCommand(info, &create.body)) {
                state.failed = true;
                ++stats_.failures;
                return;
            }
            const unsigned int command_index =
                    static_cast<unsigned int>(state.commands.size());
            state.commands.push_back(create);
            state.creates++;
            ++stats_.bodies_created;
            if (info.shape.kind == PhysicsJoltSdk::ShapeKind::TriangleMesh) {
                if (!AppendTerrainMesh(state, info.body, command_index)) {
                    Log(3, "[physics_jolt] terrain mesh conversion failed; falling back to native Bullet");
                    state.failed = true;
                    ++stats_.failures;
                    return;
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
                state.commands.push_back(teleport);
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
                state.commands.push_back(velocity);
                std::copy(info.linear_velocity, info.linear_velocity + 3, slot.linear_velocity);
                std::copy(info.angular_velocity, info.angular_velocity + 3, slot.angular_velocity);
                ++stats_.velocity_writes;
            }
            if (slot.group != info.group || slot.mask != info.mask) {
                DJCommand filter{};
                filter.op = DJ_FILTER;
                filter.body.motion.handle = handle;
                filter.body.group = info.group;
                filter.body.mask = info.mask;
                state.commands.push_back(filter);
                slot.group = info.group;
                slot.mask = info.mask;
            }
            if (slot.damping[0] != info.linear_damping ||
                slot.damping[1] != info.angular_damping) {
                DJCommand damping{};
                damping.op = DJ_DAMPING;
                damping.body.motion.handle = handle;
                damping.body.linear_damping = info.linear_damping;
                damping.body.angular_damping = info.angular_damping;
                state.commands.push_back(damping);
                slot.damping[0] = info.linear_damping;
                slot.damping[1] = info.angular_damping;
            }
            slot.activation = info.active;
        }
        if (info.dynamic) {
            const auto it_slot = state.slot_by_body.find(info.body);
            if (it_slot == state.slot_by_body.end()) continue;
            const unsigned int force_slot = it_slot->second;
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
        sdk_->ClearBodyForces(info.body);
    }
    state.meshes.clear();
    if (!state.pending_meshes.empty()) {
        state.meshes.reserve(state.pending_meshes.size());
        for (const auto &pending : state.pending_meshes) {
            state.meshes.push_back(DJMesh{pending.command_index, pending.triangle_count,
                                          state.mesh_vertices.data() + pending.vertex_offset});
        }
    }
}

int Engine::StepWorld(void* world, float time_step, int max_substeps,
                      float fixed_time_step, int* out_steps) {
    if (out_steps) *out_steps = 0;
    if (!sdk_ || !api_) return 0;
    WorldState* state_ptr = EnsureWorldState(world);
    if (!state_ptr) return 0;
    WorldState &state = *state_ptr;
    if (state.refused || state.failed || !state.jolt) return 0;
    if (!std::isfinite(time_step) || time_step < 0.0f) return 0;

    int num_substeps = 0;
    int actual_substeps = 0;
    float dt = fixed_time_step;
    if (max_substeps > 0) {
        if (!(fixed_time_step > 0.0f) || fixed_time_step > 1.0f) return 0;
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
        return 0;
    }

    BuildCommands(state, world, static_cast<unsigned int>(actual_substeps));
    if (state.failed) return 0;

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
            if (rc == DJ_BUSY) api_->release(state.jolt);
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
        ++stats_.failures;
        return 0;
    }

    for (const auto &motion : motions) {
        void* body = BodyForHandle(state, motion.handle);
        if (!body) continue;
        const unsigned int slot_index = motion.handle.slot;
        BodySlot &slot = state.slots[slot_index];
        if (!slot.alive || !slot.dynamic) continue;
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
    sdk_->SynchronizeMotionStates(world);
    for (const auto &contact : contacts) {
        void* body_a = BodyForHandle(state, contact.a);
        void* body_b = BodyForHandle(state, contact.b);
        if (!body_a || !body_b) continue;
        const float point[3] = {contact.point.x, contact.point.y, contact.point.z};
        const float normal[3] = {contact.normal.x, contact.normal.y, contact.normal.z};
        sdk_->DispatchContact(body_a, body_b, point, normal, 0.0f);
        state.contacts++;
        ++stats_.contacts;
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

void Engine::DestroyWorldState(Engine::WorldState& state) {
    if (state.jolt && api_) {
        api_->destroy(state.jolt);
        state.jolt = nullptr;
    }
}

void Engine::DestroyWorld(void* world) {
    auto it = worlds_.find(world);
    if (it == worlds_.end()) return;
    WorldState &state = it->second;
    const bool active = state.jolt != nullptr && !state.refused && !state.failed;
    const unsigned long long steps = state.steps;
    const unsigned long long contacts = state.contacts;
    DestroyWorldState(state);
    if (active) ++stats_.worlds_destroyed;
    char line[256];
    std::snprintf(line, sizeof(line),
                  "[physics_jolt] world destroyed world=%p active=%d steps=%llu contacts=%llu",
                  world, active ? 1 : 0, steps, contacts);
    if (active) Log(2, line);
    worlds_.erase(it);
}

int Engine::RayQuery(void* world, const float from[3], const float to[3],
                     unsigned int group, unsigned int mask,
                     PhysicsJoltSdk::RayHit* hits, unsigned int max_hits) {
    auto it = worlds_.find(world);
    if (it == worlds_.end()) return -1;
    WorldState &state = it->second;
    if (state.refused || state.failed || !state.jolt || !api_->ray_test) return -1;
    if (!from || !to || !hits || max_hits == 0) return 0;
    DJRayHit raw[1]{};
    uint32_t count = 0;
    const int rc = api_->ray_test(state.jolt, vec3(from), vec3(to), group, mask,
                                  raw, 1, &count);
    if (rc != DJ_OK) return -1;
    state.ray_queries++;
    ++stats_.ray_queries;
    if (count == 0) return 0;
    void* body = BodyForHandle(state, {raw[0].handle.slot, raw[0].handle.generation});
    if (!body) return 0;
    hits[0].body = body;
    hits[0].point[0] = raw[0].point.x;
    hits[0].point[1] = raw[0].point.y;
    hits[0].point[2] = raw[0].point.z;
    hits[0].normal[0] = raw[0].normal.x;
    hits[0].normal[1] = raw[0].normal.y;
    hits[0].normal[2] = raw[0].normal.z;
    hits[0].fraction = raw[0].fraction;
    state.ray_hits++;
    ++stats_.ray_hits;
    return 1;
}

int Engine::AabbQuery(void* world, const float min[3], const float max[3],
                      unsigned int group, unsigned int mask,
                      void** bodies, unsigned int max_bodies) {
    auto it = worlds_.find(world);
    if (it == worlds_.end()) return -1;
    WorldState &state = it->second;
    if (state.refused || state.failed || !state.jolt || !api_->aabb_test) return -1;
    if (!min || !max || !bodies || max_bodies == 0) return 0;
    const unsigned int limit = std::min<unsigned int>(max_bodies, 4096);
    state.aabb_handles.resize(limit);
    uint32_t count = 0;
    const int rc = api_->aabb_test(state.jolt, vec3(min), vec3(max), group, mask,
                                   state.aabb_handles.data(), limit, &count);
    if (rc != DJ_OK) return -1;
    state.aabb_queries++;
    ++stats_.aabb_queries;
    unsigned int written = 0;
    for (uint32_t i = 0; i < count && written < limit; ++i) {
        const DJHandle handle = state.aabb_handles[i];
        void* body = BodyForHandle(state, {handle.slot, handle.generation});
        if (body) bodies[written++] = body;
    }
    state.aabb_hits += written;
    stats_.aabb_hits += written;
    return static_cast<int>(written);
}

} // namespace physics_jolt_plugin
