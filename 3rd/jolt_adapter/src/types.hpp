#pragma once
#ifdef DJ_FLIGHT
#include "flight_probe.hpp"
#include <vector>
#endif

#include <cstdint>
#include <span>
#include <string>

namespace jolt_proto {

using EntitySlot = uint32_t;
constexpr uint32_t kInvalidSlot = 0xffffffffu;
constexpr uint32_t kFirstGeneration = 1;

struct EntityHandle {
    EntitySlot slot = kInvalidSlot;
    uint32_t generation = 0;

    bool valid() const { return slot != kInvalidSlot && generation != 0; }

    uint64_t key() const { return (uint64_t(slot) << 32) | generation; }

    friend bool operator==(const EntityHandle &, const EntityHandle &) = default;
    friend bool operator!=(const EntityHandle &, const EntityHandle &) = default;
};

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;

    friend Vec3 operator-(Vec3 a, Vec3 b) { return {a.x - b.x, a.y - b.y, a.z - b.z}; }
    friend Vec3 operator+(Vec3 a, Vec3 b) { return {a.x + b.x, a.y + b.y, a.z + b.z}; }
    friend Vec3 operator*(Vec3 a, float s) { return {a.x * s, a.y * s, a.z * s}; }
    friend bool operator==(const Vec3 &, const Vec3 &) = default;
};

struct Quat {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 1.0f;

    friend bool operator==(const Quat &, const Quat &) = default;
};

struct Transform {
    Vec3 position;
    Quat rotation;

    friend bool operator==(const Transform &, const Transform &) = default;
};

enum class MotionType : uint8_t {
    Static,
    Kinematic,
    Dynamic,
};

enum class ShapeKind : uint8_t {
    GroundPlane,
    Sphere,
    Capsule,
    Box,
    Cylinder,
    BoatRim,
    Terrain,
};

struct ShapeDesc {
    ShapeKind kind = ShapeKind::Sphere;
    float radius = 0.5f;
    float halfHeight = 0.5f;  // capsule cylinder half-height / cylinder half-height
    Vec3 halfExtent{0.5f, 0.5f, 0.5f};
    Vec3 localOffset{0.0f, 0.0f, 0.0f};
    std::span<const Vec3> vertices{};  // Terrain only, borrowed through creation
};

struct BodyDesc {
    ShapeDesc shape;
    MotionType motion = MotionType::Dynamic;
    Transform transform;
    Vec3 linearVelocity;
    Vec3 angularVelocity;
    float mass = 0.0f;  // 0 -> shape density
    float friction = 0.5f;
    float restitution = 0.0f;
    float linearDamping = 0.05f;
    float angularDamping = 0.05f;
    float gravityFactor = 1.0f;
    uint32_t filter = 1u;
    uint32_t mask = 0xffffffffu;
    bool sensor = false;
    bool allowSleeping = true;
    bool lockRotation = false;
    bool initiallySleeping = false;
    bool ccd = false;
};

enum class CommandType : uint8_t {
    Create,
    Destroy,
    Teleport,
    SetVelocity,
    SetDamping,
    SetFilter,
    BindFixed,
    UnbindFixed,
    AddForce,
};

struct BodyCommand {
    uint8_t velocityAxes = 7;
    bool setAngularDamping = false;
    CommandType type = CommandType::Create;
    EntityHandle handle;
    BodyDesc body;  // Create
    Transform transform;  // Teleport
    Vec3 linearVelocity;  // SetVelocity
    Vec3 angularVelocity;  // SetVelocity
    Vec3 force;  // AddForce
    uint32_t filter = 0;
    uint32_t mask = 0;
    EntityHandle partner;  // BindFixed / UnbindFixed
};

enum class ContactMode { Normal, CountOnly, Disabled };

struct StepInput {
    std::span<const BodyCommand> commands;
    float fixedDt = 0.0f;
    unsigned substeps = 0;
    // Empty: normal delivery. Otherwise one interested generation per slot (zero = none).
    std::span<const uint32_t> listeners{};
    ContactMode contactMode = ContactMode::Normal;
    bool profileSort = false;
#ifdef DJ_FLIGHT
    std::vector<DJProbe> *probes = nullptr;
    DJTrial trial = DJTrial::Baseline;
    uint64_t trialTarget = 0;
    DJWarmStats *warmStats = nullptr;
#endif
};

struct MotionResult {
    EntityHandle entity;
    Transform worldTransform;
};

struct CollisionEvent {
    EntityHandle a;
    EntityHandle b;
    Vec3 point;
    Vec3 normal;  // from B to A, world space unit

    friend bool operator==(const CollisionEvent &, const CollisionEvent &) = default;
};

struct StepOutput {
    std::span<const MotionResult> motions;
    std::span<const CollisionEvent> contacts;
};

struct StepTiming {
    double input_us = 0.0;
    double update_us = 0.0;
    double gather_us = 0.0;
    double extract_us = 0.0;
    double merge_us = 0.0;
    double sort_us = 0.0;
};

struct StepStats {
    uint32_t below_floor = 0;
    float peak_speed = 0;
    float peak_position = 0;
    uint32_t update_budget = 0;
    uint32_t physical_points = 0;
    uint32_t points_by_thread[4]{}; // Fixed-four diagnostic, caller first.
    uint32_t commands = 0;
    uint32_t invalid_commands = 0;
    uint32_t substeps = 0;
    uint32_t tasks = 0;  // extraction tasks (1 inline serial, chunks for parallel)
    uint32_t alive_bodies = 0;
    uint32_t active_bodies = 0;  // active non-static bodies
    uint32_t motions = 0;
    uint32_t contacts = 0;
    uint32_t buffer_peak = 0;  // contact entries held in one step
    uint32_t growths = 0;  // scratch/output buffer reallocations
    uint32_t extract_threads = 0;  // distinct threads observed in extraction
    uint32_t contact_threads = 0;  // distinct threads observed in contact collection
    uint32_t pending_tasks = 0;  // extraction tasks still in flight at return
};

enum class StepStatus : uint8_t {
    Ok,
    OutputNotReleased,
    InvalidState,
    ContactCapacityExceeded,
    JoltUpdateError,
    RecursiveStep,
    ConsumerCallbackFailed,
};

const char *stepStatusName(StepStatus status);

enum class Pipeline { Physics, Collect, Extract, Merge, Consume, Hash };

struct BackendConfig {
    bool observeBehavior = false;
    bool productRestitution = false;
    bool productFriction = false;
    bool adaptive = false;
    bool fastPromotion = false;
    Pipeline pipeline = Pipeline::Hash;
    uint32_t subscription_percent = 100;
    uint32_t max_entities = 4096;
    uint32_t max_body_pairs = 32768;
    uint32_t max_contact_constraints = 32768;
    uint32_t thread_budget = 1;  // includes the calling thread
    bool parallel_extract = false;
    uint32_t extract_chunk_slots = 128;
    uint32_t contact_capacity_limit = 0;  // 0 -> grow dynamically
    uint32_t temp_allocator_bytes = 64u * 1024u * 1024u;
    Vec3 gravity{0.0f, -9.81f, 0.0f};
    float time_before_sleep = 0.5f;
    float point_velocity_sleep_threshold = 0.03f;
};

}  // namespace jolt_proto
