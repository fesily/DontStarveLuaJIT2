#include "jolt_backend.hpp"

#include <Jolt/Jolt.h>

static_assert(JPH_VERSION_MAJOR == 5 && JPH_VERSION_MINOR == 7 && JPH_VERSION_PATCH == 0,
              "The DST adapter requires Jolt v5.7.0");

#include <Jolt/Core/Factory.h>
#include <Jolt/Core/JobSystemThreadPool.h>
#include <Jolt/Core/TempAllocator.h>
#include <Jolt/Physics/Body/BodyCreationSettings.h>
#include <Jolt/Physics/Body/BodyInterface.h>
#include <Jolt/Physics/Body/BodyLock.h>
#include <Jolt/Physics/Collision/BroadPhase/BroadPhaseLayer.h>
#include <Jolt/Physics/Collision/CollisionGroup.h>
#include <Jolt/Physics/Collision/ContactListener.h>
#include <Jolt/Physics/Collision/GroupFilter.h>
#include <Jolt/Physics/Collision/ObjectLayer.h>
#include <Jolt/Physics/Collision/Shape/BoxShape.h>
#include <Jolt/Physics/Collision/Shape/CapsuleShape.h>
#include <Jolt/Physics/Collision/Shape/CompoundShape.h>
#include <Jolt/Physics/Collision/Shape/CylinderShape.h>
#include <Jolt/Physics/Collision/Shape/MeshShape.h>
#include <Jolt/Physics/Collision/Shape/PlaneShape.h>
#include <Jolt/Physics/Collision/Shape/SphereShape.h>
#include <Jolt/Physics/Collision/Shape/StaticCompoundShape.h>
#include <Jolt/Physics/Collision/AABoxCast.h>
#include <Jolt/Physics/Collision/BroadPhase/BroadPhaseQuery.h>
#include <Jolt/Physics/Collision/CastResult.h>
#include <Jolt/Physics/Collision/RayCast.h>
#include <Jolt/Physics/Body/BodyFilter.h>
#include <Jolt/Physics/Body/BodyLock.h>
#include <Jolt/Geometry/AABox.h>
#include <Jolt/Physics/Constraints/FixedConstraint.h>
#include <Jolt/Physics/EPhysicsUpdateError.h>
#include <Jolt/Physics/PhysicsSettings.h>
#include <Jolt/Physics/PhysicsSystem.h>
#include <Jolt/RegisterTypes.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <numbers>
#include <thread>
#include <vector>

#include "backend_api.h"
#include "contact_merge.hpp"
#ifdef DJ_FLIGHT
#include <Jolt/Physics/StateRecorderImpl.h>
#include "flight_probe.hpp"
#endif

namespace jolt_proto {
namespace {

    constexpr uint32_t kMaxScratchThreads = 64;

#ifdef DJ_EXPERIMENTS
    using Clock = std::chrono::steady_clock;

    double elapsedUs(Clock::time_point start, Clock::time_point end) {
        return std::chrono::duration<double, std::micro>(end - start).count();
    }
#endif

    void traceImpl(const char *format, ...) {
        va_list args;
        va_start(args, format);
        std::vfprintf(stderr, format, args);
        va_end(args);
    }

#ifdef JPH_ENABLE_ASSERTS
    bool assertImpl(const char *expression, const char *message, const char *file, JPH::uint line) {
        std::fprintf(stderr, "Jolt assert failed %s:%u: (%s) %s\n",
                     file, line, expression, message ? message : "");
        return true;
    }
#endif

    void ensureJoltInit() {
        static std::once_flag once;
        std::call_once(once, [] {
            JPH::RegisterDefaultAllocator();
            JPH::Trace = traceImpl;
#ifdef JPH_ENABLE_ASSERTS
            JPH::AssertFailed = assertImpl;
#endif
            JPH::Factory::sInstance = new JPH::Factory();
            JPH::RegisterTypes();
        });
    }

    struct WorkerScratch {
#ifdef DJ_FLIGHT
        std::vector<DJProbe> probes;
        DJTrial trial = DJTrial::Baseline;
        uint64_t trialTarget = 0;
        DJWarmStats warm;
#endif
        void *owner = nullptr;
        std::vector<RawContact> contacts;
        uint32_t growths = 0;
        uint32_t physicalPoints = 0;
        bool contact_touched = false;
        bool extract_touched = false;
    };

    thread_local WorkerScratch *t_scratch = nullptr;
#ifdef DJ_FLIGHT
} // namespace
} // namespace jolt_proto

void dj_probe(DJProbe probe) {
    if (auto *scratch = jolt_proto::t_scratch) scratch->probes.push_back(probe);
}

float dj_warm_start_ratio(uint64_t a, uint64_t b, float history,
                          float ratio, float inv_a, float inv_b) {
    auto *scratch = jolt_proto::t_scratch;
    if (!scratch || !dj_local_warm(scratch->trial)) return ratio;
    return dj_local_ratio(scratch->trial, scratch->trialTarget, a, b,
                          history, ratio, inv_a, inv_b, scratch->warm);
}

namespace jolt_proto {
namespace {
#endif

    struct BroadPhaseLayers {
        static constexpr JPH::BroadPhaseLayer NonMoving{0};
        static constexpr JPH::BroadPhaseLayer Moving{1};
        static constexpr uint32_t Count = 2;
    };

    struct ObjectLayers {
        static constexpr JPH::ObjectLayer NonMoving = 0;
        static constexpr JPH::ObjectLayer Moving = 1;
    };

    class BroadPhaseLayerInterfaceImpl final : public JPH::BroadPhaseLayerInterface {
    public:
        JPH::uint GetNumBroadPhaseLayers() const override { return BroadPhaseLayers::Count; }

        JPH::BroadPhaseLayer GetBroadPhaseLayer(JPH::ObjectLayer layer) const override {
            if (layer == ObjectLayers::NonMoving) return BroadPhaseLayers::NonMoving;
            return BroadPhaseLayers::Moving;
        }

#if defined(JPH_EXTERNAL_PROFILE) || defined(JPH_PROFILE_ENABLED)
        const char *GetBroadPhaseLayerName(JPH::BroadPhaseLayer layer) const override {
            return layer == BroadPhaseLayers::NonMoving ? "NON_MOVING" : "MOVING";
        }
#endif
    };

    class ObjectVsBroadPhaseLayerFilterImpl final : public JPH::ObjectVsBroadPhaseLayerFilter {
    public:
        bool ShouldCollide(JPH::ObjectLayer layer, JPH::BroadPhaseLayer broadPhase) const override {
            if (layer == ObjectLayers::NonMoving) return broadPhase == BroadPhaseLayers::Moving;
            return true;
        }
    };

    class ObjectLayerPairFilterImpl final : public JPH::ObjectLayerPairFilter {
    public:
        bool ShouldCollide(JPH::ObjectLayer first, JPH::ObjectLayer second) const override {
            if (first == ObjectLayers::NonMoving && second == ObjectLayers::NonMoving) return false;
            return true;
        }
    };

    // Per-body 32-bit group filter: body collides when each body belongs to a group
    // the other body accepts. GroupID is the stable entity slot.
    class MaskGroupFilter final : public JPH::GroupFilter {
    public:
        JPH_OVERRIDE_NEW_DELETE
        std::vector<uint32_t> filters;
        std::vector<uint32_t> masks;

        bool CanCollide(const JPH::CollisionGroup &first, const JPH::CollisionGroup &second) const override {
            const JPH::CollisionGroup::GroupID id1 = first.GetGroupID();
            const JPH::CollisionGroup::GroupID id2 = second.GetGroupID();
            if (id1 == JPH::CollisionGroup::cInvalidGroup || id2 == JPH::CollisionGroup::cInvalidGroup) {
                return true;
            }
            if (id1 >= filters.size() || id2 >= filters.size()) return false;
            const uint32_t f1 = filters[id1];
            const uint32_t m1 = masks[id1];
            const uint32_t f2 = filters[id2];
            const uint32_t m2 = masks[id2];
            return (f1 & m2) != 0 && (f2 & m1) != 0;
        }
    };

    JPH::Ref<JPH::ShapeSettings> makeShapeSettings(const ShapeDesc &shape) {
        JPH::Ref<JPH::ShapeSettings> base;
        switch (shape.kind) {
            case ShapeKind::Terrain: {
                JPH::TriangleList faces;
                faces.reserve(shape.vertices.size() / 3 * 2);
                auto vertex = [](Vec3 v) { return JPH::Vec3(v.x, v.y, v.z); };
                for (size_t i = 0; i < shape.vertices.size(); i += 3) {
                    auto a = vertex(shape.vertices[i]);
                    auto b = vertex(shape.vertices[i + 1]);
                    auto c = vertex(shape.vertices[i + 2]);
                    // Bullet boundaries block both sides; Jolt simulation culls back faces.
                    // Reverse-winding copies are tagged so ray queries only see the
                    // original face once.
                    faces.emplace_back(a, b, c, 0, 0);
                    faces.emplace_back(a, c, b, 0, 1);
                }
                auto *mesh = new JPH::MeshShapeSettings(faces);
                mesh->mPerTriangleUserData = true;
                base = mesh;
                break;
            }
            case ShapeKind::GroundPlane:
                base = new JPH::PlaneShapeSettings(JPH::Plane(JPH::Vec3::sAxisY(), 0));
                break;
            case ShapeKind::Sphere:
                base = new JPH::SphereShapeSettings(shape.radius);
                break;
            case ShapeKind::Capsule:
                base = new JPH::CapsuleShapeSettings(shape.halfHeight, shape.radius);
                break;
            case ShapeKind::Box:
                base = new JPH::BoxShapeSettings(
                        JPH::Vec3(shape.halfExtent.x, shape.halfExtent.y, shape.halfExtent.z));
                break;
            case ShapeKind::Cylinder:
                base = new JPH::CylinderShapeSettings(shape.halfHeight, shape.radius);
                break;
            case ShapeKind::BoatRim: {
                // Preserve the inner faces of boat.lua's polygon; add thickness outward.
                constexpr float halfAngle = std::numbers::pi_v<float> / 20;
                constexpr float thickness = 0.08f;
                const float apothem = shape.radius * std::cos(halfAngle);
                const float halfWidth = (apothem + thickness) * std::tan(halfAngle);
                auto *ring = new JPH::StaticCompoundShapeSettings();
                auto *panel = new JPH::BoxShapeSettings(
                        JPH::Vec3(thickness / 2, shape.halfHeight, halfWidth), 0.005f);
                for (int i = 0; i < 20; ++i) {
                    const auto rotation = JPH::Quat::sRotation(JPH::Vec3::sAxisY(), 2 * i * halfAngle);
                    ring->AddShape(rotation * JPH::Vec3(apothem + thickness / 2, 0, 0), rotation, panel);
                }
                base = ring;
                break;
            }
        }
        if (shape.localOffset.x != 0.0f || shape.localOffset.y != 0.0f || shape.localOffset.z != 0.0f) {
            auto compound = new JPH::StaticCompoundShapeSettings();
            compound->AddShape(
                    JPH::Vec3(shape.localOffset.x, shape.localOffset.y, shape.localOffset.z),
                    JPH::Quat::sIdentity(),
                    base.GetPtr());
            return compound;
        }
        return base;
    }

    JPH::EMotionType toJoltMotionType(MotionType type) {
        switch (type) {
            case MotionType::Static: return JPH::EMotionType::Static;
            case MotionType::Kinematic: return JPH::EMotionType::Kinematic;
            case MotionType::Dynamic: return JPH::EMotionType::Dynamic;
        }
        return JPH::EMotionType::Dynamic;
    }

    JPH::Vec3 toJoltVec3(Vec3 v) { return JPH::Vec3(v.x, v.y, v.z); }
    JPH::RVec3 toJoltRVec3(Vec3 v) { return JPH::RVec3(v.x, v.y, v.z); }
    JPH::Quat toJoltQuat(Quat q) { return JPH::Quat(q.x, q.y, q.z, q.w); }

}  // namespace

    struct JoltBackend::Impl {
        struct SlotEntry {
            bool alive = false;
            uint32_t generation = 0;
            JPH::BodyID bodyId;
            MotionType motion = MotionType::Dynamic;
            uint32_t filter = 1u;
            uint32_t mask = 0xffffffffu;
            JPH::Ref<JPH::TwoBodyConstraint> fixed;
        };

        BackendConfig config;
        BroadPhaseLayerInterfaceImpl broadPhaseLayerInterface;
        ObjectVsBroadPhaseLayerFilterImpl objectVsBroadPhase;
        ObjectLayerPairFilterImpl layerPairFilter;
        JPH::Ref<MaskGroupFilter> groupFilter;

        std::vector<SlotEntry> slots;
        std::vector<uint32_t> aliveSlots;
        std::vector<EntityHandle> handleByBodyIndex;
        std::vector<EntityHandle> frozenHandleByBody;
        bool mappingDirty = true;

        std::array<WorkerScratch, kMaxScratchThreads> scratch;

        JPH::TempAllocatorImpl tempAllocator;
        JPH::JobSystemThreadPool jobSystem;
        std::unique_ptr<JPH::JobSystemThreadPool> serial;
        bool parallel = false;
        uint32_t streak = 0;
        std::atomic<uint32_t> inFlightTasks{0};
        std::atomic<uint32_t> droppedContacts{0};
        std::atomic<uint32_t> currentSubstep{0};

        class ContactListenerImpl final : public JPH::ContactListener {
        public:
            explicit ContactListenerImpl(Impl *inOwner) : owner(inOwner) {}

            void OnContactAdded(
                    const JPH::Body &body1,
                    const JPH::Body &body2,
                    const JPH::ContactManifold &manifold,
                    JPH::ContactSettings &) override {
                owner->collectContacts(body1, body2, manifold);
            }

            void OnContactPersisted(
                    const JPH::Body &body1,
                    const JPH::Body &body2,
                    const JPH::ContactManifold &manifold,
                    JPH::ContactSettings &) override {
                owner->collectContacts(body1, body2, manifold);
            }

        private:
            Impl *owner;
        } contactListener;

        JPH::PhysicsSystem physics;

        std::vector<RawContact> rawContacts;
        std::span<const uint32_t> listeners;
#ifdef DJ_EXPERIMENTS
        bool countOnly = false;
#endif
        std::vector<MotionResult> motionResults;
        std::vector<CollisionEvent> contactResults;
        std::vector<Transform> slotTransforms;
        std::vector<uint8_t> slotActive;

        bool sealed = false;
        StepOutput sealedOutput;

        explicit Impl(const BackendConfig &inConfig)
            : config(inConfig),
              groupFilter(new MaskGroupFilter()),
              tempAllocator(std::max<uint32_t>(inConfig.temp_allocator_bytes, 16u * 1024u * 1024u)),
              contactListener(this) {
            ensureJoltInit();

            const uint32_t maxEntities = std::max<uint32_t>(config.max_entities, 1);
            config.max_entities = maxEntities;
            if (config.thread_budget == 0) config.thread_budget = 1;
            if (config.thread_budget > kMaxScratchThreads) config.thread_budget = kMaxScratchThreads;
            config.extract_chunk_slots = std::max<uint32_t>(config.extract_chunk_slots, 1);

            slots.resize(maxEntities);
            handleByBodyIndex.assign(maxEntities, EntityHandle{});
            frozenHandleByBody.assign(maxEntities, EntityHandle{});
            slotTransforms.resize(maxEntities);
            slotActive.resize(maxEntities, 0);
            aliveSlots.reserve(maxEntities);
            groupFilter->filters.assign(maxEntities, 0);
            groupFilter->masks.assign(maxEntities, 0);

            for (uint32_t i = 0; i < kMaxScratchThreads; ++i) scratch[i].owner = this;

            const int workerThreads = int(config.thread_budget) - 1;
            jobSystem.SetThreadInitFunction([this](int index) {
                const uint32_t slot = uint32_t(index) + 1;
                if (slot < kMaxScratchThreads) {
                    scratch[slot].owner = this;
                    t_scratch = &scratch[slot];
                } else {
                    t_scratch = nullptr;
                }
            });
            jobSystem.SetThreadExitFunction([](int) { t_scratch = nullptr; });
            jobSystem.Init(JPH::cMaxPhysicsJobs, JPH::cMaxPhysicsBarriers, workerThreads);
            if (config.adaptive && workerThreads > 0) {
                serial = std::make_unique<JPH::JobSystemThreadPool>(
                        JPH::cMaxPhysicsJobs, JPH::cMaxPhysicsBarriers, 0);
            }

            physics.Init(
                    int(config.max_entities),
                    0,
                    int(config.max_body_pairs),
                    int(config.max_contact_constraints),
                    broadPhaseLayerInterface,
                    objectVsBroadPhase,
                    layerPairFilter);
            JPH::PhysicsSettings settings = physics.GetPhysicsSettings();
            settings.mTimeBeforeSleep = config.time_before_sleep;
            settings.mPointVelocitySleepThreshold = config.point_velocity_sleep_threshold;
            physics.SetPhysicsSettings(settings);
            if (config.productRestitution)
                physics.SetCombineRestitution([](const JPH::Body &a, const JPH::SubShapeID &,
                                                 const JPH::Body &b, const JPH::SubShapeID &) {
                    return a.GetRestitution() * b.GetRestitution();
                });
            if (config.productFriction)
                physics.SetCombineFriction([](const JPH::Body &a, const JPH::SubShapeID &,
                                              const JPH::Body &b, const JPH::SubShapeID &) {
                    return a.GetFriction() * b.GetFriction();
                });
            physics.SetGravity(toJoltVec3(config.gravity));
            if (config.pipeline != Pipeline::Physics) physics.SetContactListener(&contactListener);
        }

        void clearScratchForStep() {
            for (WorkerScratch &entry : scratch) {
                entry.contacts.clear();
                entry.growths = 0;
                entry.physicalPoints = 0;
                entry.contact_touched = false;
                entry.extract_touched = false;
            }
        }

        EntityHandle handleForBodyId(JPH::BodyID id) const {
            const uint32_t index = id.GetIndex();
            if (index >= frozenHandleByBody.size()) return {};
            return frozenHandleByBody[index];
        }

#ifdef DJ_FLIGHT
        // Replay only: compare pair-cache invalidation with removing whole contact
        // histories. Never use the solver probes to select the neighborhood.
        bool trialContactCache(DJTrial mode, uint64_t target) {
            struct Filter final : JPH::StateRecorderFilter {
                std::vector<JPH::BodyID> ids;
                mutable unsigned omitted = 0;
                bool ShouldSaveContact(const JPH::BodyID &a, const JPH::BodyID &b) const override {
                    for (auto id : ids)
                        if (a == id || b == id) {
                            ++omitted;
                            return false;
                        }
                    return true;
                }
            } filter;
            if (mode != DJTrial::FilterControl) {
                const auto slot = uint32_t(target >> 32);
                if (slot >= slots.size() || !slots[slot].alive || slots[slot].generation != uint32_t(target))
                    return false;
                const auto id = slots[slot].bodyId;
                filter.ids.push_back(id);
                if (mode != DJTrial::FilterTarget)
                    for (auto index : aliveSlots) {
                        const auto &other = slots[index];
                        if (other.motion == MotionType::Dynamic && other.bodyId != id &&
                            physics.WereBodiesInContact(id, other.bodyId))
                            filter.ids.push_back(other.bodyId);
                    }
            }
            if (mode == DJTrial::InvalidateRing) {
                for (auto id : filter.ids) physics.GetBodyInterface().InvalidateContactCache(id);
            } else {
                JPH::StateRecorderImpl state;
                physics.SaveState(state, JPH::EStateRecorderState::Contacts, &filter);
                state.Rewind();
                if (!physics.RestoreState(state)) return false;
            }
            std::fprintf(stderr, "CACHE bodies=%zu omitted_pairs=%u\n", filter.ids.size(), filter.omitted);
            return true;
        }
#endif

        void collectContacts(
                const JPH::Body &body1,
                const JPH::Body &body2,
                const JPH::ContactManifold &manifold) {
            WorkerScratch *scratchPtr = t_scratch;
            if (!scratchPtr || scratchPtr->owner != this) {
                droppedContacts.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            const EntityHandle handle1 = handleForBodyId(body1.GetID());
            const EntityHandle handle2 = handleForBodyId(body2.GetID());
            if (!handle1.valid() || !handle2.valid()) {
                droppedContacts.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            scratchPtr->physicalPoints += uint32_t(manifold.mRelativeContactPointsOn1.size());
#ifdef DJ_EXPERIMENTS
            if (countOnly) return;
#endif
            if (!listeners.empty()) {
                if (listeners[handle1.slot] != handle1.generation &&
                    listeners[handle2.slot] != handle2.generation) return;
            } else if (config.subscription_percent < 100) {
                auto subscribed = [&](EntityHandle h) {
                    return slots[h.slot].motion != MotionType::Static &&
                           (h.slot * 2654435761u) % 100 < config.subscription_percent;
                };
                if (!subscribed(handle1) && !subscribed(handle2)) return;
            }
            // Jolt: body1 -> body2 normal (direction to move body2 out).
            // Contract: normal from B to A, so A = body2 and B = body1.
            JPH::Vec3 normal = manifold.mWorldSpaceNormal;
            const float normalLength = normal.Length();
            if (normalLength <= 1.0e-8f) return;
            normal /= normalLength;
            const Vec3 publicNormal{normal.GetX(), normal.GetY(), normal.GetZ()};

            const uint32_t count = std::min<uint32_t>(
                    uint32_t(manifold.mRelativeContactPointsOn1.size()),
                    uint32_t(manifold.mRelativeContactPointsOn2.size()));
            const uint32_t substep = currentSubstep.load(std::memory_order_relaxed);
            for (uint32_t i = 0; i < count; ++i) {
                const JPH::RVec3 p1 = manifold.GetWorldSpaceContactPointOn1(i);
                const JPH::RVec3 p2 = manifold.GetWorldSpaceContactPointOn2(i);
                const Vec3 point{
                        float(0.5 * (double(p1.GetX()) + double(p2.GetX()))),
                        float(0.5 * (double(p1.GetY()) + double(p2.GetY()))),
                        float(0.5 * (double(p1.GetZ()) + double(p2.GetZ())))};
                if (scratchPtr->contacts.size() == scratchPtr->contacts.capacity()) {
                    ++scratchPtr->growths;
                }
                scratchPtr->contacts.push_back({substep, handle2, handle1, point, publicNormal});
                scratchPtr->contact_touched = true;
            }
        }

        void applyCommands(std::span<const BodyCommand> commands, StepStats &stats) {
            JPH::BodyInterface &bodyInterface = physics.GetBodyInterface();
            stats.commands = uint32_t(commands.size());
            for (const BodyCommand &command : commands) {
                switch (command.type) {
                    case CommandType::Create:
                        applyCreate(bodyInterface, command, stats);
                        break;
                    case CommandType::Destroy:
                        applyDestroy(bodyInterface, command, stats);
                        break;
                    case CommandType::Teleport:
                        applyTeleport(bodyInterface, command, stats);
                        break;
                    case CommandType::SetVelocity:
                        applyVelocity(bodyInterface, command, stats);
                        break;
                    case CommandType::AddForce:
                        if (!validAliveSlot(command.handle) || slots[command.handle.slot].motion != MotionType::Dynamic) {
                            ++stats.invalid_commands;
                            break;
                        }
                        bodyInterface.AddForce(slots[command.handle.slot].bodyId, toJoltVec3(command.force),
                                               JPH::EActivation::DontActivate);
                        break;
                    case CommandType::SetDamping: {
                        if (!validAliveSlot(command.handle)) {
                            ++stats.invalid_commands;
                            break;
                        }
                        JPH::BodyLockWrite lock(physics.GetBodyLockInterface(), slots[command.handle.slot].bodyId);
                        if (!lock.Succeeded() || !lock.GetBody().IsDynamic()) {
                            ++stats.invalid_commands;
                            break;
                        }
                        lock.GetBody().GetMotionProperties()->SetLinearDamping(command.body.linearDamping);
                        if (command.setAngularDamping)
                            lock.GetBody().GetMotionProperties()->SetAngularDamping(command.body.angularDamping);
                        break;
                    }
                    case CommandType::SetFilter:
                        applyFilter(bodyInterface, command, stats);
                        break;
                    case CommandType::BindFixed:
                    case CommandType::UnbindFixed:
                        applyFixed(bodyInterface, command, stats);
                        break;
                }
            }
        }

        void applyCreate(JPH::BodyInterface &bodyInterface, const BodyCommand &command, StepStats &stats) {
            const EntityHandle handle = command.handle;
            if (!handle.valid() || handle.slot >= slots.size()) {
                ++stats.invalid_commands;
                return;
            }
            SlotEntry &entry = slots[handle.slot];
            if (entry.alive) {
                ++stats.invalid_commands;
                return;
            }

            const auto &desc = command.body.shape;
            if (desc.kind == ShapeKind::Terrain &&
                (command.body.motion != MotionType::Static || desc.vertices.empty() || desc.vertices.size() % 3)) {
                ++stats.invalid_commands;
                return;
            }
            JPH::Ref<JPH::ShapeSettings> shapeSettings = makeShapeSettings(desc);
            JPH::Shape::ShapeResult shapeResult = shapeSettings->Create();
            if (shapeResult.HasError()) {
                ++stats.invalid_commands;
                return;
            }
            JPH::RefConst<JPH::Shape> shape = shapeResult.Get();

            const JPH::ObjectLayer layer =
                    command.body.motion == MotionType::Static ? ObjectLayers::NonMoving : ObjectLayers::Moving;
            JPH::BodyCreationSettings creation(
                    shape.GetPtr(),
                    toJoltRVec3(command.body.transform.position),
                    toJoltQuat(command.body.transform.rotation),
                    toJoltMotionType(command.body.motion),
                    layer);
            creation.mLinearVelocity = toJoltVec3(command.body.linearVelocity);
            creation.mAngularVelocity = toJoltVec3(command.body.angularVelocity);
            creation.mCollisionGroup = JPH::CollisionGroup(groupFilter.GetPtr(), handle.slot, 0);
            creation.mIsSensor = command.body.sensor;
            creation.mAllowSleeping = command.body.allowSleeping;
            if (command.body.lockRotation) {
                using Dof = JPH::EAllowedDOFs;
                creation.mAllowedDOFs = Dof::TranslationX | Dof::TranslationY | Dof::TranslationZ;
            }
            creation.mMotionQuality = command.body.ccd ? JPH::EMotionQuality::LinearCast : JPH::EMotionQuality::Discrete;
            creation.mFriction = command.body.friction;
            creation.mRestitution = command.body.restitution;
            creation.mLinearDamping = command.body.linearDamping;
            creation.mAngularDamping = command.body.angularDamping;
            creation.mGravityFactor = command.body.gravityFactor;
            creation.mUserData = handle.key();
            if (command.body.motion == MotionType::Dynamic && command.body.mass > 0.0f) {
                creation.mOverrideMassProperties = JPH::EOverrideMassProperties::CalculateInertia;
                creation.mMassPropertiesOverride.mMass = command.body.mass;
            }

            const JPH::EActivation activation =
                    command.body.motion == MotionType::Static || command.body.initiallySleeping
                            ? JPH::EActivation::DontActivate : JPH::EActivation::Activate;
            const JPH::BodyID bodyId = bodyInterface.CreateAndAddBody(creation, activation);
            if (bodyId.IsInvalid()) {
                ++stats.invalid_commands;
                return;
            }

            entry.alive = true;
            entry.generation = handle.generation;
            entry.bodyId = bodyId;
            entry.motion = command.body.motion;
            entry.filter = command.body.filter;
            entry.mask = command.body.mask;
            groupFilter->filters[handle.slot] = entry.filter;
            groupFilter->masks[handle.slot] = entry.mask;

            const uint32_t bodyIndex = bodyId.GetIndex();
            if (bodyIndex < handleByBodyIndex.size()) {
                handleByBodyIndex[bodyIndex] = handle;
            }
            mappingDirty = true;
            insertAliveSlot(handle.slot);
        }

        void applyFixed(JPH::BodyInterface &bodies, const BodyCommand &command, StepStats &stats) {
            if (!validAliveSlot(command.handle) || !validAliveSlot(command.partner) ||
                command.handle == command.partner) {
                ++stats.invalid_commands;
                return;
            }
            auto &a = slots[command.handle.slot];
            auto &b = slots[command.partner.slot];
            if (command.type == CommandType::UnbindFixed) {
                if (!a.fixed || a.fixed.GetPtr() != b.fixed.GetPtr()) {
                    ++stats.invalid_commands;
                    return;
                }
                physics.RemoveConstraint(a.fixed);
                bodies.ActivateConstraint(a.fixed);
                a.fixed = nullptr;
                b.fixed = nullptr;
                return;
            }
            // This fixture only accepts disjoint dynamic pairs, not constraint graphs.
            if (a.fixed || b.fixed || a.motion != MotionType::Dynamic || b.motion != MotionType::Dynamic) {
                ++stats.invalid_commands;
                return;
            }
            JPH::FixedConstraintSettings settings;
            settings.mAutoDetectPoint = true;
            a.fixed = bodies.CreateConstraint(&settings, a.bodyId, b.bodyId);
            if (!a.fixed) {
                ++stats.invalid_commands;
                return;
            }
            b.fixed = a.fixed;
            physics.AddConstraint(a.fixed);
            bodies.ActivateConstraint(a.fixed);
        }

        void applyDestroy(JPH::BodyInterface &bodyInterface, const BodyCommand &command, StepStats &stats) {
            const EntityHandle handle = command.handle;
            if (!validAliveSlot(handle) || slots[handle.slot].fixed) {
                ++stats.invalid_commands;
                return;
            }
            SlotEntry &entry = slots[handle.slot];
            const JPH::BodyID bodyId = entry.bodyId;
            bodyInterface.RemoveBody(bodyId);
            bodyInterface.DestroyBody(bodyId);
            const uint32_t bodyIndex = bodyId.GetIndex();
            if (bodyIndex < handleByBodyIndex.size()) {
                handleByBodyIndex[bodyIndex] = EntityHandle{};
            }
            entry.alive = false;
            entry.bodyId = JPH::BodyID();
            groupFilter->filters[handle.slot] = 0;
            groupFilter->masks[handle.slot] = 0;
            mappingDirty = true;
            removeAliveSlot(handle.slot);
        }

        void applyTeleport(JPH::BodyInterface &bodyInterface, const BodyCommand &command, StepStats &stats) {
            if (!validAliveSlot(command.handle)) {
                ++stats.invalid_commands;
                return;
            }
            const SlotEntry &entry = slots[command.handle.slot];
            bodyInterface.SetPositionAndRotation(
                    entry.bodyId,
                    toJoltRVec3(command.transform.position),
                    toJoltQuat(command.transform.rotation),
                    JPH::EActivation::Activate);
        }

        void applyVelocity(JPH::BodyInterface &bodyInterface, const BodyCommand &command, StepStats &stats) {
            if (!validAliveSlot(command.handle)) {
                ++stats.invalid_commands;
                return;
            }
            const SlotEntry &entry = slots[command.handle.slot];
            if (entry.motion == MotionType::Static) return;
            auto v = toJoltVec3(command.linearVelocity);
            if (command.velocityAxes != 7) {
                const auto old = bodyInterface.GetLinearVelocity(entry.bodyId);
                if (!(command.velocityAxes & 1)) v.SetX(old.GetX());
                if (!(command.velocityAxes & 2)) v.SetY(old.GetY());
                if (!(command.velocityAxes & 4)) v.SetZ(old.GetZ());
            }
            bodyInterface.SetLinearVelocity(entry.bodyId, v);
            bodyInterface.SetAngularVelocity(entry.bodyId, toJoltVec3(command.angularVelocity));
            bodyInterface.ActivateBody(entry.bodyId);
        }

        void applyFilter(JPH::BodyInterface &bodyInterface, const BodyCommand &command, StepStats &stats) {
            if (!validAliveSlot(command.handle)) {
                ++stats.invalid_commands;
                return;
            }
            SlotEntry &entry = slots[command.handle.slot];
            entry.filter = command.filter;
            entry.mask = command.mask;
            groupFilter->filters[command.handle.slot] = command.filter;
            groupFilter->masks[command.handle.slot] = command.mask;
            bodyInterface.InvalidateContactCache(entry.bodyId);
        }

        bool validAliveSlot(EntityHandle handle) const {
            return handle.valid() && handle.slot < slots.size() &&
                   slots[handle.slot].alive && slots[handle.slot].generation == handle.generation;
        }

        void insertAliveSlot(uint32_t slot) {
            auto it = std::lower_bound(aliveSlots.begin(), aliveSlots.end(), slot);
            if (it == aliveSlots.end() || *it != slot) aliveSlots.insert(it, slot);
        }

        void removeAliveSlot(uint32_t slot) {
            auto it = std::lower_bound(aliveSlots.begin(), aliveSlots.end(), slot);
            if (it != aliveSlots.end() && *it == slot) aliveSlots.erase(it);
        }

        void freezeMapping() {
            if (!mappingDirty) return;
            frozenHandleByBody = handleByBodyIndex;
            mappingDirty = false;
        }

        void extractRange(uint32_t begin, uint32_t end) {
            WorkerScratch *scratchPtr = t_scratch;
            if (scratchPtr && scratchPtr->owner == this) scratchPtr->extract_touched = true;

            // All simulation jobs have completed: the world is read-only during extraction.
            const JPH::BodyLockInterface &lockInterface = physics.GetBodyLockInterfaceNoLock();
            for (uint32_t i = begin; i < end; ++i) {
                const uint32_t slot = aliveSlots[i];
                const SlotEntry &entry = slots[slot];
                if (!entry.alive) continue;
                JPH::BodyLockRead lock(lockInterface, entry.bodyId);
                if (!lock.Succeeded()) continue;
                const JPH::Body &body = lock.GetBody();
                const JPH::RVec3 position = body.GetPosition();
                const JPH::Quat rotation = body.GetRotation();
                slotTransforms[slot] = Transform{
                        Vec3{position.GetX(), position.GetY(), position.GetZ()},
                        Quat{rotation.GetX(), rotation.GetY(), rotation.GetZ(), rotation.GetW()}};
                slotActive[slot] = (entry.motion != MotionType::Static && body.IsActive()) ? 1 : 0;
            }
        }

        void extractSerial(StepStats &stats) {
            stats.tasks = aliveSlots.empty() ? 0 : 1;
            extractRange(0, uint32_t(aliveSlots.size()));
        }

        void extractParallel(StepStats &stats) {
            if (aliveSlots.empty()) {
                stats.tasks = 0;
                return;
            }
            const uint32_t chunkSlots = config.extract_chunk_slots;
            const uint32_t chunks = (uint32_t(aliveSlots.size()) + chunkSlots - 1) / chunkSlots;
            stats.tasks = chunks;
            if (config.thread_budget <= 1 || chunks <= 1) {
                extractRange(0, uint32_t(aliveSlots.size()));
                return;
            }

            JPH::JobSystem::Barrier *barrier = jobSystem.CreateBarrier();
            if (!barrier) {
                extractRange(0, uint32_t(aliveSlots.size()));
                return;
            }
            std::vector<JPH::JobSystem::JobHandle> jobs;
            jobs.reserve(chunks);
            for (uint32_t chunk = 0; chunk < chunks; ++chunk) {
                const uint32_t begin = chunk * chunkSlots;
                const uint32_t end = std::min<uint32_t>(begin + chunkSlots, uint32_t(aliveSlots.size()));
                jobs.push_back(jobSystem.CreateJob(
                        "ExtractTransforms",
                        JPH::Color::sGreen,
                        [this, begin, end]() {
                            inFlightTasks.fetch_add(1, std::memory_order_relaxed);
                            extractRange(begin, end);
                            inFlightTasks.fetch_sub(1, std::memory_order_relaxed);
                        },
                        0));
            }
            barrier->AddJobs(jobs.data(), JPH::uint(jobs.size()));
            jobSystem.WaitForJobs(barrier);
            jobSystem.DestroyBarrier(barrier);
        }

        void mergeScratchContacts(uint32_t substep, uint32_t &growths) {
            for (WorkerScratch &entry : scratch) {
                if (entry.contacts.empty()) continue;
                for (RawContact &contact : entry.contacts) contact.substep = substep;
                const size_t previousCapacity = rawContacts.capacity();
                rawContacts.insert(rawContacts.end(), entry.contacts.begin(), entry.contacts.end());
                if (rawContacts.capacity() != previousCapacity) ++growths;
                entry.contacts.clear();
            }
        }

        uint32_t countTouched(bool contact) const {
            uint32_t count = 0;
            for (const WorkerScratch &entry : scratch) {
                if (contact ? entry.contact_touched : entry.extract_touched) ++count;
            }
            return count;
        }

        StepStatus step(
                const StepInput &input,
                StepOutput &output,
                StepTiming &timing,
                StepStats &stats,
                std::string &error) {
            output = {};
            timing = {};
            stats = {};
            error.clear();

            if (sealed) {
                error = "previous StepOutput has not been released";
                return StepStatus::OutputNotReleased;
            }

            // The caller may step another world, or destroy this one on a different thread.
            struct RestoreScratch {
                WorkerScratch *previous;
                ~RestoreScratch() { t_scratch = previous; }
            } restore{t_scratch};
            if (!input.listeners.empty() && input.listeners.size() != slots.size()) {
                error = "invalid listener table";
                return StepStatus::InvalidState;
            }
            struct ClearListeners {
                std::span<const uint32_t> &table;
                ~ClearListeners() { table = {}; }
            } clear{listeners};
            listeners = input.listeners;
#ifdef DJ_EXPERIMENTS
            countOnly = input.contactMode == ContactMode::CountOnly;
            if (config.pipeline != Pipeline::Physics)
                physics.SetContactListener(input.contactMode == ContactMode::Disabled ? nullptr : &contactListener);
#endif
            t_scratch = &scratch[0];
            scratch[0].owner = this;
            clearScratchForStep();
#ifdef DJ_FLIGHT
            // Workers own their scratch while Update runs. Publish policy before
            // scheduling any jobs and combine counters only after they finish.
            for (auto &worker : scratch) {
                worker.probes.clear();
                worker.trial = input.trial;
                worker.trialTarget = input.trialTarget;
                worker.warm = {};
            }
            if (input.warmStats) *input.warmStats = {};
            if (input.trial != DJTrial::Baseline && !dj_local_warm(input.trial)) {
                auto settings = physics.GetPhysicsSettings();
                settings.mConstraintWarmStart = input.trial != DJTrial::Cold;
                if (input.trial == DJTrial::Velocity20) settings.mNumVelocitySteps = 20;
                if (input.trial == DJTrial::Position4) settings.mNumPositionSteps = 4;
                if (input.trial == DJTrial::NoPairCache) settings.mUseBodyPairContactCache = false;
                physics.SetPhysicsSettings(settings);
            }
#endif
            rawContacts.clear();
            droppedContacts.store(0, std::memory_order_relaxed);

#ifdef DJ_EXPERIMENTS
            const auto t0 = Clock::now();
#endif
            applyCommands(input.commands, stats);
            freezeMapping();
#ifdef DJ_FLIGHT
            if ((input.trial == DJTrial::InvalidateRing || input.trial == DJTrial::FilterControl ||
                 input.trial == DJTrial::FilterTarget || input.trial == DJTrial::FilterRing) &&
                !trialContactCache(input.trial, input.trialTarget)) {
                error = "contact cache trial failed";
                return StepStatus::InvalidState;
            }
#endif
#ifdef DJ_EXPERIMENTS
            timing.input_us = elapsedUs(t0, Clock::now());
#endif

            // Switch only between outer steps; never resize a live pool.
            if (serial && config.fastPromotion && !parallel && input.substeps && input.commands.size() >= 256) {
                uint32_t relocations = 0;
                for (const auto &command : input.commands) {
                    if (command.type == CommandType::Teleport || command.type == CommandType::Create)
                        ++relocations;
                }
                if (relocations >= 256) {
                    parallel = true;
                    streak = 0;
                }
            }
            auto &executor = serial && !parallel ? *serial : jobSystem;
            stats.update_budget = input.substeps ? executor.GetMaxConcurrency() : 0;
            stats.substeps = input.substeps;
            uint32_t growths = 0;

            // Update: each substep waits for its own jobs and checks the update status.
            if (input.substeps > 0) {
                if (!(input.fixedDt > 0.0f)) {
                    error = "fixedDt must be positive when substeps > 0";
                    return StepStatus::InvalidState;
                }
                for (uint32_t substep = 0; substep < input.substeps; ++substep) {
                    currentSubstep.store(substep, std::memory_order_relaxed);
#ifdef DJ_EXPERIMENTS
                    const auto updateStart = Clock::now();
#endif
#ifdef DJ_FLIGHT
                    const bool retry = input.trial == DJTrial::RetryControl || input.trial == DJTrial::RetryRing;
                    std::unique_ptr<JPH::StateRecorderImpl> checkpoint;
                    if (retry) {
                        if (input.substeps != 1) {
                            error = "cache retry requires a single step";
                            return StepStatus::InvalidState;
                        }
                        checkpoint = std::make_unique<JPH::StateRecorderImpl>();
                        physics.SaveState(*checkpoint);
                    }
#endif
                    auto result = physics.Update(input.fixedDt, 1, &tempAllocator, &executor);
#ifdef DJ_FLIGHT
                    // Retry once, before merging any events. Select by public post-step velocity only.
                    if (checkpoint && result == JPH::EPhysicsUpdateError::None) {
                        for (auto index : aliveSlots) {
                            const auto &body = slots[index];
                            if (body.motion != MotionType::Dynamic) continue;
                            auto v = physics.GetBodyInterface().GetLinearVelocity(body.bodyId);
                            if (v.LengthSq() < 40000.0f) continue;
                            std::fprintf(stderr, "RETRY handle=%u:%u speed=%g\n", index, body.generation, v.Length());
                            checkpoint->Rewind();
                            if (!physics.RestoreState(*checkpoint) ||
                                (input.trial == DJTrial::RetryRing &&
                                 !trialContactCache(DJTrial::FilterRing, handleForBodyId(body.bodyId).key()))) {
                                error = "contact retry restore failed";
                                return StepStatus::InvalidState;
                            }
                            clearScratchForStep();
                            for (auto &worker : scratch) worker.probes.clear();
                            result = physics.Update(input.fixedDt, 1, &tempAllocator, &executor);
                            break;
                        }
                    }
#endif
#ifdef DJ_EXPERIMENTS
                    const auto updateEnd = Clock::now();
                    timing.update_us += elapsedUs(updateStart, updateEnd);
#endif
                    if (result != JPH::EPhysicsUpdateError::None) {
                        error = "Jolt PhysicsSystem::Update reported error mask " +
                                std::to_string(uint32_t(result));
                        return StepStatus::JoltUpdateError;
                    }
                    if (config.pipeline >= Pipeline::Collect) {
                        mergeScratchContacts(substep, growths);
#ifdef DJ_EXPERIMENTS
                        timing.gather_us += elapsedUs(updateEnd, Clock::now());
#endif
                    }
                }
            }

            const uint32_t dropped = droppedContacts.load(std::memory_order_relaxed);
            if (dropped != 0) {
                error = "contact collection dropped " + std::to_string(dropped) + " contacts";
                return StepStatus::InvalidState;
            }
            stats.contact_threads = countTouched(true);
            for (unsigned i = 0; i < 4; ++i) stats.points_by_thread[i] = scratch[i].physicalPoints;
            stats.buffer_peak = uint32_t(rawContacts.size());
            for (const auto &entry : scratch) {
#ifdef DJ_FLIGHT
                if (input.probes)
                    input.probes->insert(input.probes->end(), entry.probes.begin(), entry.probes.end());
                if (input.warmStats) input.warmStats->merge(entry.warm);
#endif
                growths += entry.growths;
                stats.physical_points += entry.physicalPoints;
            }
            if (serial && input.substeps) {
                // A floor contact per active body is cheap. Extra contacts indicate denser work.
                const auto active = physics.GetNumActiveBodies(JPH::EBodyType::RigidBody);
                const auto points = stats.physical_points / input.substeps;
                const auto score = active + 2ull * (std::max(active, points) - active);
                const bool change = parallel ? score <= 1152 : score >= 1536;
                streak = change ? streak + 1 : 0;
                if (streak >= (parallel ? 4u : (config.fastPromotion ? 1u : 2u))) {
                    parallel = !parallel;
                    streak = 0;
                }
            }
            stats.alive_bodies = uint32_t(aliveSlots.size());
            if (config.pipeline < Pipeline::Extract) {
                stats.growths = growths;
                sealedOutput = {};
                sealed = true;
                return StepStatus::Ok;
            }

            // Extraction reads the final state of every alive body, including sleeping and teleported ones.
            for (WorkerScratch &entry : scratch) entry.extract_touched = false;
#ifdef DJ_EXPERIMENTS
            const auto extractStart = Clock::now();
#endif
            if (config.parallel_extract) {
                extractParallel(stats);
            } else {
                extractSerial(stats);
            }
            stats.extract_threads = countTouched(false);
            stats.pending_tasks = inFlightTasks.load(std::memory_order_relaxed);
            if (stats.pending_tasks != 0) {
                error = "extraction returned with pending tasks";
                return StepStatus::InvalidState;
            }
            uint32_t activeBodies = 0;
            for (uint32_t slot : aliveSlots) activeBodies += slotActive[slot];
            stats.active_bodies = activeBodies;
#ifdef DJ_EXPERIMENTS
            timing.extract_us = elapsedUs(extractStart, Clock::now());
#endif
            if (config.observeBehavior) {
                for (auto slot : aliveSlots) {
                    const auto &entry = slots[slot];
                    if (entry.motion != MotionType::Dynamic) continue;
                    JPH::BodyLockRead lock(physics.GetBodyLockInterfaceNoLock(), entry.bodyId);
                    if (!lock.Succeeded()) return StepStatus::InvalidState;
                    const float speed = lock.GetBody().GetLinearVelocity().Length();
                    const auto p = slotTransforms[slot].position;
                    if (!std::isfinite(speed) || !std::isfinite(p.x) || !std::isfinite(p.y) || !std::isfinite(p.z))
                        return StepStatus::InvalidState;
                    stats.peak_speed = std::max(stats.peak_speed, speed);
                    stats.peak_position = std::max({stats.peak_position, std::abs(p.x), std::abs(p.y), std::abs(p.z)});
                    stats.below_floor += p.y < -2;
                }
            }
            if (config.pipeline == Pipeline::Extract) {
                stats.growths = growths;
                sealedOutput = {};
                sealed = true;
                return StepStatus::Ok;
            }

            // Merge and seal output (caller thread only).
#ifdef DJ_EXPERIMENTS
            const auto mergeStart = Clock::now();
#endif
            uint32_t mergeGrowths = 0;

            motionResults.clear();
            const size_t motionCapacity = motionResults.capacity();
            if (aliveSlots.size() > motionResults.capacity()) motionResults.reserve(aliveSlots.size());
            if (motionResults.capacity() != motionCapacity) ++mergeGrowths;
            for (uint32_t slot : aliveSlots) {
                const SlotEntry &entry = slots[slot];
                if (!entry.alive) continue;
                const EntityHandle handle{slot, entry.generation};
                motionResults.push_back({handle, slotTransforms[slot]});
            }

            const StepStatus mergeStatus = mergeRawContacts(
                    rawContacts,
                    contactResults,
                    config.contact_capacity_limit,
                    mergeGrowths,
                    error, input.profileSort ? &timing.sort_us : nullptr);
            if (mergeStatus != StepStatus::Ok) {
                // Keep raw/thread buffers cleared; no truncated output is sealed.
                for (WorkerScratch &entry : scratch) entry.contacts.clear();
                return mergeStatus;
            }

            stats.growths = growths + mergeGrowths;
            stats.motions = uint32_t(motionResults.size());
            stats.contacts = uint32_t(contactResults.size());

            sealedOutput = StepOutput{motionResults, contactResults};
            output = sealedOutput;
            sealed = true;
#ifdef DJ_EXPERIMENTS
            timing.merge_us = elapsedUs(mergeStart, Clock::now());
#endif
            return StepStatus::Ok;
        }
    };

    JoltBackend::JoltBackend(const BackendConfig &config) {
        ensureJoltInit();
        impl = std::make_unique<Impl>(config);
    }

    JoltBackend::~JoltBackend() = default;

    StepStatus JoltBackend::step(
            const StepInput &input,
            StepOutput &output,
            StepTiming &timing,
            StepStats &stats,
            std::string &error) {
        return impl->step(input, output, timing, stats, error);
    }

    void JoltBackend::releaseOutput() {
        impl->sealed = false;
        impl->sealedOutput = {};
    }

    bool JoltBackend::outputSealed() const { return impl->sealed; }

    bool JoltBackend::readMotion(EntityHandle handle, Vec3 &linear, Vec3 &angular, bool &active) const {
        if (!impl->sealed || !impl->validAliveSlot(handle)) return false;
        JPH::BodyLockRead lock(impl->physics.GetBodyLockInterfaceNoLock(), impl->slots[handle.slot].bodyId);
        if (!lock.Succeeded()) return false;
        const auto &body = lock.GetBody();
        const auto v = body.GetLinearVelocity();
        const auto w = body.GetAngularVelocity();
        linear = {v.GetX(), v.GetY(), v.GetZ()};
        angular = {w.GetX(), w.GetY(), w.GetZ()};
        active = body.IsActive();
        return true;
    }

    uint32_t JoltBackend::pendingTasks() const {
        return impl->inFlightTasks.load(std::memory_order_relaxed);
    }

    uint32_t JoltBackend::aliveEntities() const {
        return uint32_t(impl->aliveSlots.size());
    }

    const BackendConfig &JoltBackend::config() const { return impl->config; }

    namespace {
        bool validVec(Vec3 v) {
            return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z);
        }
    }// namespace

    namespace {
        bool validRayVec(Vec3 v) {
            return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z);
        }
    }// namespace

    uint32_t JoltBackend::rayTest(Vec3 from, Vec3 to, uint32_t group, uint32_t mask,
                                  RayHit *hits, uint32_t maxHits) const {
        if (!impl || !hits || !maxHits) return 0;
        std::function<bool(EntityHandle)> no_filter;
        uint32_t count = 0;
        const int rc = rayTestStream(from, to, 1.0f, 0, group, mask, no_filter,
                                     [&](const RayHit &hit) {
                                         if (count >= maxHits) return false;
                                         hits[count++] = hit;
                                         return count < maxHits;
                                     });
        return rc == 0 ? count : 0;
    }

    int JoltBackend::rayTestStream(Vec3 from, Vec3 to, float maxFraction,
                                   uint32_t rayFlags, uint32_t group, uint32_t mask,
                                   const std::function<bool(EntityHandle)> &filter,
                                   const std::function<bool(const RayHit &)> &visitor) const {
        if (!impl || !visitor || !validRayVec(from) || !validRayVec(to)) return 1;
        const Vec3 delta{to.x - from.x, to.y - from.y, to.z - from.z};
        if (!validRayVec(delta) || delta.x * delta.x + delta.y * delta.y + delta.z * delta.z < 1.0e-12f)
            return 1;
        if (!std::isfinite(maxFraction)) return 1;
        const float limit = std::clamp(maxFraction, 0.0f, 1.0f);
        if (limit <= 0.0f) return 0;

        struct Filter final : JPH::BodyFilter {
            const JoltBackend::Impl *owner;
            uint32_t group, mask;
            const std::function<bool(EntityHandle)> *external;
            Filter(const JoltBackend::Impl *o, uint32_t g, uint32_t m,
                   const std::function<bool(EntityHandle)> *e) : owner(o), group(g), mask(m), external(e) {}
            bool allows(const EntityHandle &handle) const {
                if (!handle.valid() || handle.slot >= owner->slots.size()) return false;
                const auto &entry = owner->slots[handle.slot];
                if (!entry.alive || entry.generation != handle.generation) return false;
                if ((group != 0 || mask != 0) &&
                    (((entry.filter & mask) == 0) || ((group & entry.mask) == 0)))
                    return false;
                if (external && *external && !(*external)(handle)) return false;
                return true;
            }
            bool ShouldCollide(const JPH::BodyID &inBodyID) const override {
                const uint32_t index = inBodyID.GetIndex();
                const EntityHandle handle = index < owner->handleByBodyIndex.size()
                                                    ? owner->handleByBodyIndex[index] : EntityHandle{};
                return allows(handle);
            }
        };

        struct Collector final : JPH::CastRayCollector {
            std::vector<JPH::RayCastResult> hits;
            void AddHit(const JPH::RayCastResult &inResult) override {
                hits.push_back(inResult);
            }
        };

        Collector collector;
        collector.ResetEarlyOutFraction(limit);
        const JPH::RRayCast ray(JPH::RVec3(from.x, from.y, from.z),
                                JPH::Vec3(delta.x, delta.y, delta.z));
        JPH::RayCastSettings settings;
        settings.mBackFaceModeTriangles = JPH::EBackFaceMode::CollideWithBackFaces;
        // Bullet's convex cast reports the entry surface only.
        settings.mBackFaceModeConvex = JPH::EBackFaceMode::IgnoreBackFaces;
        settings.mTreatConvexAsSolid = true;
        Filter bodyFilter{impl.get(), group, mask, &filter};
        impl->physics.GetNarrowPhaseQuery().CastRay(
                ray, settings, collector, {}, {}, bodyFilter, {});
        std::sort(collector.hits.begin(), collector.hits.end(),
                  [](const JPH::RayCastResult &a, const JPH::RayCastResult &b) {
                      return a.mFraction < b.mFraction;
                  });
        for (const JPH::RayCastResult &result : collector.hits) {
            if (!(result.mFraction >= 0.0f && result.mFraction < limit)) continue;
            const uint32_t index = result.mBodyID.GetIndex();
            if (index >= impl->handleByBodyIndex.size()) continue;
            const EntityHandle handle = impl->handleByBodyIndex[index];
            if (!handle.valid() || handle.slot >= impl->slots.size()) continue;
            const auto &entry = impl->slots[handle.slot];
            if (!entry.alive || entry.generation != handle.generation) continue;
            const Vec3 point{from.x + delta.x * result.mFraction,
                             from.y + delta.y * result.mFraction,
                             from.z + delta.z * result.mFraction};
            Vec3 normal{0.0f, 0.0f, 0.0f};
            bool simulation_only_face = false;
            {
                JPH::BodyLockRead lock(impl->physics.GetBodyLockInterface(), result.mBodyID);
                if (lock.Succeeded()) {
                    const JPH::Body &body = lock.GetBody();
                    const JPH::Shape *shape = body.GetShape();
                    if (shape && shape->GetSubType() == JPH::EShapeSubType::Mesh) {
                        const auto *mesh = static_cast<const JPH::MeshShape *>(shape);
                        if ((mesh->GetTriangleUserData(result.mSubShapeID2) & 1u) != 0u)
                            simulation_only_face = true;
                    }
                    if (!simulation_only_face) {
                        const JPH::Vec3 n = body.GetWorldSpaceSurfaceNormal(
                                result.mSubShapeID2, JPH::RVec3(point.x, point.y, point.z));
                        normal = {n.GetX(), n.GetY(), n.GetZ()};
                    }
                }
            }
            if (simulation_only_face) continue;
            const float facing = normal.x * delta.x + normal.y * delta.y + normal.z * delta.z;
            const bool backface = facing > 0.0f;
            if (backface && (rayFlags & DJ_RAY_FILTER_BACKFACES) != 0u) continue;
            if (backface && (rayFlags & DJ_RAY_KEEP_UNFLIPPED_NORMAL) == 0u) {
                normal.x = -normal.x;
                normal.y = -normal.y;
                normal.z = -normal.z;
            }
            if (!visitor(RayHit{handle, point, normal, result.mFraction})) break;
        }
        return 0;
    }

    int JoltBackend::aabbTestStream(Vec3 min, Vec3 max, uint32_t group, uint32_t mask,
                                    const std::function<bool(EntityHandle)> &visitor) const {
        if (!impl || !visitor || !validRayVec(min) || !validRayVec(max)) return 1;
        if (min.x > max.x || min.y > max.y || min.z > max.z) return 1;
        struct Collector final : JPH::CollideShapeBodyCollector {
            const JoltBackend::Impl *owner;
            uint32_t group, mask;
            const std::function<bool(EntityHandle)> *visitor;
            Collector(const JoltBackend::Impl *o, uint32_t g, uint32_t m,
                      const std::function<bool(EntityHandle)> *v) : owner(o), group(g), mask(m), visitor(v) {}
            void AddHit(const JPH::BodyID &inBodyID) override {
                const uint32_t index = inBodyID.GetIndex();
                if (index >= owner->handleByBodyIndex.size()) return;
                const EntityHandle handle = owner->handleByBodyIndex[index];
                if (!handle.valid() || handle.slot >= owner->slots.size()) return;
                const auto &entry = owner->slots[handle.slot];
                if (!entry.alive || entry.generation != handle.generation) return;
                if ((group != 0 || mask != 0) &&
                    (((entry.filter & mask) == 0) || ((group & entry.mask) == 0)))
                    return;
                if (!(*visitor)(handle)) ForceEarlyOut();
            }
        };
        Collector collector{impl.get(), group, mask, &visitor};
        const JPH::AABox box = JPH::AABox::sFromTwoPoints(
                JPH::Vec3(min.x, min.y, min.z), JPH::Vec3(max.x, max.y, max.z));
        impl->physics.GetBroadPhaseQuery().CollideAABox(box, collector);
        return 0;
    }

    uint32_t JoltBackend::aabbTest(Vec3 min, Vec3 max, uint32_t group, uint32_t mask,
                                   EntityHandle *handles, uint32_t maxHandles) const {
        if (!impl || !handles || !maxHandles) return 0;
        uint32_t count = 0;
        const int rc = aabbTestStream(min, max, group, mask, [&](EntityHandle handle) {
            if (count >= maxHandles) return false;
            handles[count++] = handle;
            return count < maxHandles;
        });
        return rc == 0 ? count : 0;
    }

    int JoltBackend::broadphaseRayTestStream(Vec3 from, Vec3 to, Vec3 sweepMin, Vec3 sweepMax,
                                             const std::function<bool(EntityHandle)> &visitor) const {
        if (!impl || !visitor || !validRayVec(from) || !validRayVec(to) ||
            !validRayVec(sweepMin) || !validRayVec(sweepMax))
            return 1;
        const Vec3 delta{to.x - from.x, to.y - from.y, to.z - from.z};
        if (!validRayVec(delta)) return 1;
        const float delta_len_sq = delta.x * delta.x + delta.y * delta.y + delta.z * delta.z;
        const bool zero_margins = sweepMin.x == 0.0f && sweepMin.y == 0.0f && sweepMin.z == 0.0f &&
                                  sweepMax.x == 0.0f && sweepMax.y == 0.0f && sweepMax.z == 0.0f;
        if (zero_margins && delta_len_sq < 1.0e-12f) return 0;
        if (!zero_margins) {
            struct BoxCollector final : JPH::CastShapeBodyCollector {
                const JoltBackend::Impl *owner;
                const std::function<bool(EntityHandle)> *visitor;
                BoxCollector(const JoltBackend::Impl *o,
                             const std::function<bool(EntityHandle)> *v) : owner(o), visitor(v) {}
                void AddHit(const JPH::BroadPhaseCastResult &inResult) override {
                    const uint32_t index = inResult.mBodyID.GetIndex();
                    if (index >= owner->handleByBodyIndex.size()) return;
                    const EntityHandle handle = owner->handleByBodyIndex[index];
                    if (!handle.valid() || handle.slot >= owner->slots.size()) return;
                    const auto &entry = owner->slots[handle.slot];
                    if (!entry.alive || entry.generation != handle.generation) return;
                    if (!(*visitor)(handle)) ForceEarlyOut();
                }
            };
            const JPH::AABox box = JPH::AABox::sFromTwoPoints(
                    JPH::Vec3(from.x + sweepMin.x, from.y + sweepMin.y, from.z + sweepMin.z),
                    JPH::Vec3(from.x + sweepMax.x, from.y + sweepMax.y, from.z + sweepMax.z));
            BoxCollector box_collector{impl.get(), &visitor};
            if (delta_len_sq < 1.0e-12f) {
                struct CollideCollector final : JPH::CollideShapeBodyCollector {
                    const JoltBackend::Impl *owner;
                    const std::function<bool(EntityHandle)> *visitor;
                    CollideCollector(const JoltBackend::Impl *o,
                                     const std::function<bool(EntityHandle)> *v)
                            : owner(o), visitor(v) {}
                    void AddHit(const JPH::BodyID &inResult) override {
                        const uint32_t index = inResult.GetIndex();
                        if (index >= owner->handleByBodyIndex.size()) return;
                        const EntityHandle handle = owner->handleByBodyIndex[index];
                        if (!handle.valid() || handle.slot >= owner->slots.size()) return;
                        const auto &entry = owner->slots[handle.slot];
                        if (!entry.alive || entry.generation != handle.generation) return;
                        if (!(*visitor)(handle)) ForceEarlyOut();
                    }
                };
                CollideCollector collide_collector{impl.get(), &visitor};
                impl->physics.GetBroadPhaseQuery().CollideAABox(box, collide_collector);
                return 0;
            }
            JPH::AABoxCast cast;
            cast.mBox = box;
            cast.mDirection = JPH::Vec3(delta.x, delta.y, delta.z);
            impl->physics.GetBroadPhaseQuery().CastAABox(cast, box_collector);
            return 0;
        }
        if (delta_len_sq < 1.0e-12f) return 0;
        struct Collector final : JPH::RayCastBodyCollector {
            const JoltBackend::Impl *owner;
            const std::function<bool(EntityHandle)> *visitor;
            Collector(const JoltBackend::Impl *o,
                      const std::function<bool(EntityHandle)> *v) : owner(o), visitor(v) {}
            void AddHit(const JPH::BroadPhaseCastResult &inResult) override {
                const uint32_t index = inResult.mBodyID.GetIndex();
                if (index >= owner->handleByBodyIndex.size()) return;
                const EntityHandle handle = owner->handleByBodyIndex[index];
                if (!handle.valid() || handle.slot >= owner->slots.size()) return;
                const auto &entry = owner->slots[handle.slot];
                if (!entry.alive || entry.generation != handle.generation) return;
                if (!(*visitor)(handle)) ForceEarlyOut();
            }
        };
        Collector collector{impl.get(), &visitor};
        const JPH::RayCast ray(JPH::Vec3(from.x, from.y, from.z),
                               JPH::Vec3(delta.x, delta.y, delta.z));
        impl->physics.GetBroadPhaseQuery().CastRay(ray, collector);
        return 0;
    }

}  // namespace jolt_proto
