#include "backend_api.h"
#include "jolt_backend.hpp"
#ifdef DJ_FLIGHT
#include "flight.hpp"
#endif

#include <cmath>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <vector>

namespace {
    using namespace jolt_proto;

    struct World {
        explicit World(const BackendConfig &config) : backend(config), capacity(config.max_entities) {}
        JoltBackend backend;
#ifdef DJ_FLIGHT
        flight::Recorder recorder;
        std::unique_ptr<flight::Trial> trial;
#endif
        uint32_t capacity;
        std::vector<BodyCommand> commands;
        std::vector<Vec3> vertices;
        std::vector<DJMotion> motions;
        std::vector<DJContact> contacts;
        bool failed = false;
        uint32_t budget = 0;
#ifdef DJ_EXPERIMENTS
        DJTiming elapsed{};
        int mode = 0;
        DJProfile profile{};
        unsigned block = 0;
#endif
    };

#ifdef DJ_EXPERIMENTS
    int profile(void *ptr, DJProfile *end) {
        if (!ptr) return 0;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed || w.backend.outputSealed()) return 0;
        if (end) {
            *end = w.profile;
            int mode = w.mode;
            w.mode = 0;
            return mode;
        }
        const char *mode = std::getenv("DJ_ABLATION");
        if (w.mode || !mode) return 0;
        if (mode[0] == ':') {
            if (w.block >= std::strlen(mode + 1)) return 0;
            mode += 1 + w.block++;
        } else if (!*mode || mode[1]) return 0;
        if (*mode < 'A' || *mode > 'F') return 0;
        w.profile = {};
        return w.mode = *mode;
    }
#endif

    Vec3 vec(DJVec3 v) { return {v.x, v.y, v.z}; }
    DJVec3 pack(Vec3 v) { return {v.x, v.y, v.z}; }
    DJHandle pack(EntityHandle h) { return {h.slot, h.generation}; }
    bool valid(DJVec3 v) { return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z); }
    bool unit(float value) { return value >= 0 && value <= 1; }

    bool convert(const DJCommand &src, BodyCommand &cmd) {
        const auto &b = src.body;
        const auto &m = b.motion;
        cmd.handle = {m.handle.slot, m.handle.generation};
        if (!cmd.handle.valid()) return false;
        if (src.op == DJ_CREATE || src.op == DJ_TELEPORT) {
            const auto q = m.rotation;
            if (!valid(m.position) || !(std::abs(q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w - 1.f) < 1e-5f))
                return false;
            cmd.transform = {vec(m.position), {q.x, q.y, q.z, q.w}};
        }
        switch (src.op) {
            case DJ_CREATE: {
                auto &out = cmd.body;
                auto &shape = out.shape;
                if (!valid(m.linear) || !valid(m.angular) || !valid(b.offset) ||
                    !std::isfinite(b.mass) || b.mass < 0 || !unit(b.linear_damping) || !unit(b.angular_damping) ||
                    !unit(b.restitution) || !std::isfinite(b.friction) || b.friction < 0 ||
                    !std::isfinite(b.radius) || !std::isfinite(b.half_height)) return false;
                switch (b.shape) {
                    case DJ_TERRAIN:
                        if (b.mass != 0 || b.offset.x || b.offset.y || b.offset.z) return false;
                        shape.kind = ShapeKind::Terrain;
                        break;
                    case DJ_BOAT_RIM:
                        if (!(b.mass > 0 && b.lock_rotation && b.radius >= 3.9f &&
                              b.radius <= 4.21f && b.half_height == 1.5f)) return false;
                        shape.kind = ShapeKind::BoatRim;
                        shape.radius = b.radius;
                        shape.halfHeight = b.half_height;
                        break;
                    case DJ_PLANE:
                        if (b.mass != 0) return false;
                        shape.kind = ShapeKind::GroundPlane;
                        break;
                    case DJ_BOX:
                        if (!valid(b.half_extent) || b.half_extent.x <= 0 ||
                            b.half_extent.y <= 0 || b.half_extent.z <= 0) return false;
                        shape.kind = ShapeKind::Box;
                        shape.halfExtent = vec(b.half_extent);
                        break;
                    case DJ_SPHERE:
                    case DJ_CAPSULE:
                    case DJ_CYLINDER:
                        if (b.radius <= 0 || (b.shape != DJ_SPHERE && b.half_height <= 0)) return false;
                        shape.kind = b.shape == DJ_SPHERE ? ShapeKind::Sphere : b.shape == DJ_CAPSULE ? ShapeKind::Capsule
                                                                                                      : ShapeKind::Cylinder;
                        shape.radius = b.radius;
                        shape.halfHeight = b.half_height;
                        break;
                    default:
                        return false;
                }
                if (b.kinematic != 0 && b.mass != 0) return false;
                cmd.type = CommandType::Create;
                shape.localOffset = vec(b.offset);
                out.transform = cmd.transform;
                out.linearVelocity = vec(m.linear);
                out.angularVelocity = vec(m.angular);
                out.motion = b.kinematic != 0
                                     ? MotionType::Kinematic
                                     : (b.mass == 0 ? MotionType::Static : MotionType::Dynamic);
                out.mass = b.mass;
                out.lockRotation = b.lock_rotation != 0;
                out.initiallySleeping = !m.active;
                out.sensor = b.sensor != 0;
                out.filter = b.group;
                out.mask = b.mask;
                out.friction = b.friction;
                out.restitution = b.restitution;
                out.linearDamping = b.linear_damping;
                out.angularDamping = b.angular_damping;
                return true;
            }
            case DJ_BIND_FIXED:
            case DJ_UNBIND_FIXED:
                cmd.type = src.op == DJ_BIND_FIXED ? CommandType::BindFixed : CommandType::UnbindFixed;
                cmd.partner = {b.group, b.mask};
                return cmd.partner.valid() && cmd.partner != cmd.handle;
            case DJ_DESTROY:
                cmd.type = CommandType::Destroy;
                return true;
            case DJ_TELEPORT:
                cmd.type = CommandType::Teleport;
                return true;
            case DJ_VELOCITY:
                cmd.type = CommandType::SetVelocity;
                cmd.velocityAxes = uint8_t(src.velocity_axes);
                cmd.linearVelocity = vec(m.linear);
                cmd.angularVelocity = vec(m.angular);
                return src.velocity_axes <= 7 && valid(m.linear) && valid(m.angular);
            case DJ_FORCE:
                cmd.type = CommandType::AddForce;
                cmd.force = vec(m.linear);
                return valid(m.linear);
            case DJ_DAMPING:
                cmd.type = CommandType::SetDamping;
                cmd.body.linearDamping = b.linear_damping;
                cmd.body.angularDamping = b.angular_damping;
                cmd.setAngularDamping = true;
                return unit(b.linear_damping) && unit(b.angular_damping);
            case DJ_FILTER:
                cmd.type = CommandType::SetFilter;
                cmd.filter = b.group;
                cmd.mask = b.mask;
                return true;
            default:
                return false;
        }
    }

    void *create(const DJConfig *cfg, bool adaptive) try {
        if (!cfg || !cfg->capacity || cfg->capacity > 8192 || !cfg->threads ||
            cfg->threads > 16 || !valid(cfg->gravity)) return nullptr;
        BackendConfig config;
        config.max_entities = cfg->capacity;
        config.thread_budget = cfg->threads;
        config.adaptive = adaptive;
        config.gravity = vec(cfg->gravity);
        config.pipeline = Pipeline::Consume;
        config.productFriction = config.productRestitution = true;
        config.max_body_pairs = config.max_contact_constraints = 65536;
        auto world = std::make_unique<World>(config);
#ifdef DJ_FLIGHT
        world->recorder.open(*cfg, adaptive);
#endif
        return world.release();
    } catch (...) {
        return nullptr;
    }

    int runStep(void *ptr, const DJCommand *commands, uint32_t count, float dt, uint32_t steps, DJOutput *out,
                const DJMesh *meshes, uint32_t meshCount, std::span<const uint32_t> listeners,
                uint32_t *points) {
        if (!ptr || !out || (!commands && count) || count > 65536 || steps > 64 ||
            (!meshes && meshCount) || meshCount > count || !(dt > 0 && dt <= 1)) return DJ_INVALID;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        *out = {};
        try {
#ifdef DJ_EXPERIMENTS
            using Clock = std::chrono::steady_clock;
            const auto start = Clock::now();
#endif
            w.commands.clear();
            uint32_t triangles = 0, mesh = 0;
            for (uint32_t i = 0; i < meshCount; ++i) {
                const auto &m = meshes[i];
                if (!m.vertices || !m.triangle_count || m.triangle_count > 262144 - triangles)
                    return DJ_INVALID;
                triangles += m.triangle_count;
            }
            w.vertices.clear();
            w.vertices.reserve(3 * triangles);
            for (uint32_t i = 0; i < count; ++i) {
                if (commands[i].op == DJ_FORCE && steps != 1) return DJ_INVALID;
                auto &cmd = w.commands.emplace_back();
                if (!convert(commands[i], cmd)) return DJ_INVALID;
                if (cmd.body.shape.kind != ShapeKind::Terrain) continue;
                if (mesh >= meshCount || meshes[mesh].command_index != i) return DJ_INVALID;
                const auto &m = meshes[mesh++];
                const auto startVertex = w.vertices.size();
                for (uint32_t j = 0; j < 3 * m.triangle_count; ++j) {
                    auto v = m.vertices[j];
                    if (!valid(v) || std::abs(v.x) > 4096 || std::abs(v.y) > 4096 || std::abs(v.z) > 4096)
                        return DJ_INVALID;
                    w.vertices.push_back(vec(v));
                }
                cmd.body.shape.vertices = {w.vertices.data() + startVertex, 3 * m.triangle_count};
            }
            if (mesh != meshCount) return DJ_INVALID;
            StepOutput output;
            StepTiming timing;
            StepStats stats;
            std::string error;
#ifdef DJ_EXPERIMENTS
            const auto converted = Clock::now();
#endif
            // A failed update may have applied a prefix of the command batch.
            w.failed = true;
            StepInput input{w.commands, dt, steps, listeners};
#ifdef DJ_FLIGHT
            if (w.recorder.stream) input.probes = &w.recorder.next().probes;
            if (w.trial) {
                input.trial = w.trial->mode;
                input.trialTarget = w.trial->target;
                input.warmStats = &w.trial->warm;
                w.trial->warm = {};
                w.trial->probes.clear();
                input.probes = &w.trial->probes;
            }
#endif
#ifdef DJ_EXPERIMENTS
            input.profileSort = w.mode != 0;
            if (w.mode == 'C') input.contactMode = ContactMode::CountOnly;
            if (w.mode == 'F') input.contactMode = ContactMode::Disabled;
#endif
            if (w.backend.step(input, output, timing, stats, error) != StepStatus::Ok ||
                stats.invalid_commands || stats.pending_tasks) return DJ_FAILED;
            if (points) *points = stats.physical_points;
#ifdef DJ_EXPERIMENTS
            const auto packing = Clock::now();
#endif
            w.budget = stats.update_budget;
            w.motions.clear();
            w.contacts.clear();
            for (const auto &m: output.motions) {
                Vec3 v, a;
                bool active;
                if (!w.backend.readMotion(m.entity, v, a, active)) return DJ_FAILED;
                const auto &t = m.worldTransform;
                const auto q = t.rotation;
                if (!valid(pack(t.position)) || !valid(pack(v)) || !valid(pack(a))) return DJ_FAILED;
                w.motions.push_back({pack(m.entity), pack(t.position), {q.x, q.y, q.z, q.w}, pack(v), pack(a), active});
            }
            for (const auto &c: output.contacts)
                w.contacts.push_back({pack(c.a), pack(c.b), pack(c.point), pack(c.normal)});
            *out = {w.motions.data(), w.contacts.data(), uint32_t(w.motions.size()), uint32_t(w.contacts.size())};
#ifdef DJ_FLIGHT
            if (w.recorder.stream) w.recorder.finish(commands, count, meshes, meshCount, listeners, dt, steps, *out);
#endif
#ifdef DJ_EXPERIMENTS
            using Us = std::chrono::duration<double, std::micro>;
            const auto packUs = Us(Clock::now() - packing).count();
            if (w.mode) {
                auto &p = w.profile;
                p.update += timing.update_us;
                p.gather += timing.gather_us;
                p.extract += timing.extract_us;
                p.merge += timing.merge_us;
                p.sort += timing.sort_us;
                p.pack += packUs;
                for (unsigned i = 0; i < 4; ++i) p.points[i] += stats.points_by_thread[i];
                p.contacts += stats.contacts;
                p.steps += steps;
            }
            w.elapsed = {Us(converted - start).count() + timing.input_us, timing.update_us,
                         timing.gather_us + timing.extract_us + timing.merge_us + packUs};
#endif
            w.failed = false;
            return DJ_OK;
        } catch (...) {
            w.failed = true;
            return DJ_FAILED;
        }
    }

    int stepMesh(void *ptr, const DJCommand *commands, uint32_t count, float dt, uint32_t steps, DJOutput *out,
                 const DJMesh *meshes, uint32_t meshCount) {
        return runStep(ptr, commands, count, dt, steps, out, meshes, meshCount, {}, nullptr);
    }

    int stepSparse(void *ptr, const DJCommand *commands, uint32_t count, float dt, uint32_t steps, DJOutput *out,
                   const DJMesh *meshes, uint32_t meshCount, const uint32_t *listeners, uint32_t capacity,
                   uint32_t *points) {
        if (!ptr || !listeners || !points || capacity != static_cast<World *>(ptr)->capacity) return DJ_INVALID;
        return runStep(ptr, commands, count, dt, steps, out, meshes, meshCount, {listeners, capacity}, points);
    }

    int step(void *ptr, const DJCommand *commands, uint32_t count, float dt, uint32_t steps, DJOutput *out) {
        return stepMesh(ptr, commands, count, dt, steps, out, nullptr, 0);
    }

    int queryRay(void *ptr, DJVec3 from, DJVec3 to, uint32_t group, uint32_t mask,
                 DJRayHit *hits, uint32_t maxHits, uint32_t *hitCount) {
        if (hitCount) *hitCount = 0;
        if (!ptr || !hitCount || (!hits && maxHits) || maxHits > 1024) return DJ_INVALID;
        if (!maxHits) return DJ_OK;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        try {
            std::function<bool(EntityHandle)> no_filter;
            uint32_t count = 0;
            const int rc = w.backend.rayTestStream(
                    vec(from), vec(to), 1.0f, 0, group, mask, no_filter,
                    [&](const JoltBackend::RayHit &result) {
                        if (count >= maxHits) return false;
                        hits[count++] = {pack(result.handle), pack(result.point),
                                         pack(result.normal), result.fraction};
                        return count < maxHits;
                    });
            if (rc != 0) return DJ_FAILED;
            *hitCount = count;
            return DJ_OK;
        } catch (...) {
            return DJ_FAILED;
        }
    }

    int queryAabb(void *ptr, DJVec3 min, DJVec3 max, uint32_t group, uint32_t mask,
                  DJHandle *handles, uint32_t maxHandles, uint32_t *handleCount) {
        if (handleCount) *handleCount = 0;
        if (!ptr || !handleCount || (!handles && maxHandles) || maxHandles > 4096) return DJ_INVALID;
        if (!maxHandles) return DJ_OK;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        try {
            uint32_t count = 0;
            const int rc = w.backend.aabbTestStream(
                    vec(min), vec(max), group, mask, [&](EntityHandle handle) {
                        if (count >= maxHandles) return false;
                        handles[count++] = pack(handle);
                        return count < maxHandles;
                    });
            if (rc != 0) return DJ_FAILED;
            *handleCount = count;
            return DJ_OK;
        } catch (...) {
            return DJ_FAILED;
        }
    }

    int queryRayStream(void *ptr, DJVec3 from, DJVec3 to, float maxFraction,
                       uint32_t rayFlags, uint32_t group, uint32_t mask,
                       int (*filter)(void *, DJHandle), void *filterUser,
                       int (*onHit)(void *, const DJRayHit *), void *hitUser) {
        if (!ptr || !onHit) return DJ_INVALID;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        try {
            std::function<bool(EntityHandle)> filterFn;
            if (filter) {
                filterFn = [filter, filterUser](EntityHandle handle) {
                    return filter(filterUser, pack(handle)) != 0;
                };
            }
            const int rc = w.backend.rayTestStream(
                    vec(from), vec(to), maxFraction, rayFlags, group, mask, filterFn,
                    [&](const JoltBackend::RayHit &result) {
                        DJRayHit hit{pack(result.handle), pack(result.point),
                                     pack(result.normal), result.fraction};
                        return onHit(hitUser, &hit) != 0;
                    });
            return rc == 0 ? DJ_OK : DJ_FAILED;
        } catch (...) {
            return DJ_FAILED;
        }
    }

    int queryAabbStream(void *ptr, DJVec3 min, DJVec3 max, uint32_t group, uint32_t mask,
                        int (*visitor)(void *, DJHandle), void *user) {
        if (!ptr || !visitor) return DJ_INVALID;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        try {
            const int rc = w.backend.aabbTestStream(
                    vec(min), vec(max), group, mask, [&](EntityHandle handle) {
                        return visitor(user, pack(handle)) != 0;
                    });
            return rc == 0 ? DJ_OK : DJ_FAILED;
        } catch (...) {
            return DJ_FAILED;
        }
    }

    int queryBroadphaseRayStream(void *ptr, DJVec3 from, DJVec3 to,
                                 DJVec3 sweepMin, DJVec3 sweepMax,
                                 int (*visitor)(void *, DJHandle), void *user) {
        if (!ptr || !visitor) return DJ_INVALID;
        auto &w = *static_cast<World *>(ptr);
        if (w.failed) return DJ_FAILED;
        if (w.backend.outputSealed()) return DJ_BUSY;
        try {
            const int rc = w.backend.broadphaseRayTestStream(
                    vec(from), vec(to), vec(sweepMin), vec(sweepMax),
                    [&](EntityHandle handle) {
                        return visitor(user, pack(handle)) != 0;
                    });
            return rc == 0 ? DJ_OK : DJ_FAILED;
        } catch (...) {
            return DJ_FAILED;
        }
    }
}// namespace

#ifdef DJ_FLIGHT
flight::Trial *flight::attach(void *ptr) {
    auto &world = *static_cast<World *>(ptr);
    if (world.recorder.stream || world.trial) return nullptr;
    world.trial = std::make_unique<Trial>();
    return world.trial.get();
}
#endif

extern "C" const DJApi *dj_get_api(uint32_t version) {
    static const DJApi api{
            DJ_ABI_VERSION, sizeof(DJApi), [](const DJConfig *cfg) { return create(cfg, false); },
            [](void *ptr) { delete static_cast<World *>(ptr); },
            step, [](void *ptr) { if (ptr) static_cast<World *>(ptr)->backend.releaseOutput(); },
#ifdef DJ_EXPERIMENTS
            [](void *ptr) { return static_cast<World *>(ptr)->elapsed; },
#else
            [](void *) { return DJTiming{}; },
#endif
            [](const DJConfig *cfg) { return create(cfg, true); },
            [](void *ptr) { return static_cast<World *>(ptr)->budget; }, 1, stepMesh, stepSparse,
#ifdef DJ_EXPERIMENTS
            profile,
            []() -> uint32_t {
                const char *b = std::getenv("DJ_BLOCK_BUDGET");
                return b && (*b == '1' || *b == '4') && !b[1] ? *b - '0' : 0;
            },
#else
            nullptr, nullptr,
#endif
            1, queryRay, queryAabb, queryRayStream, queryAabbStream,
            queryBroadphaseRayStream};
    return version == api.version ? &api : nullptr;
}
