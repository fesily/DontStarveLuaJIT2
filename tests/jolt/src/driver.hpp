#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "jolt_backend.hpp"
#include "types.hpp"

namespace jolt_proto {

struct EntityState {
    EntityHandle handle;
    Transform transform;
    Vec3 linearVelocity;
    Vec3 angularVelocity;
    uint32_t filter = 1u;
    uint32_t mask = 0xffffffffu;
    uint32_t tag = 0;
};

struct ConsumerStats {
    uint64_t motions_committed = 0;
    uint64_t motions_skipped = 0;
    uint64_t contacts_processed = 0;
    uint64_t contacts_skipped = 0;
    uint64_t callbacks_invoked = 0;
    bool callback_failed = false;
    uint64_t first_failure_index = 0;
    bool caller_thread_only = true;
};

struct FrameReport {
    StepStatus status = StepStatus::Ok;
    std::string error;
    uint32_t requested_substeps = 0;
    uint32_t actual_substeps = 0;
    float fixed_dt = 0.0f;
    StepTiming timing;
    double commit_motion_us = 0.0;
    double commit_contact_us = 0.0;
    double total_us = 0.0;
    StepStats stats;
    ConsumerStats consumer;
    uint64_t motion_hash = 0;
    uint64_t contact_hash = 0;
};

class WorldDriver {
public:
    using ContactCallback = std::function<bool(const CollisionEvent &, WorldDriver &)>;

    WorldDriver(const BackendConfig &backendConfig, uint32_t maxEntities);

    WorldDriver(const WorldDriver &) = delete;
    WorldDriver &operator=(const WorldDriver &) = delete;

    // Command producers. Handles are stable slot+generation values.
    EntityHandle create(const BodyDesc &desc, uint32_t tag = 0);
    bool destroy(EntityHandle handle);
    bool teleport(EntityHandle handle, const Transform &transform);
    bool setVelocity(EntityHandle handle, Vec3 linear, Vec3 angular);
    bool setFilter(EntityHandle handle, uint32_t filter, uint32_t mask);

    bool isAlive(EntityHandle handle) const;
    const EntityState *entity(EntityHandle handle) const;
    uint32_t aliveEntities() const;

    void setContactCallback(ContactCallback callback);
    uint32_t queuedCommands() const;
    uint32_t recursiveStepRefusals() const;

    // Bullet-style time accumulation; returns the original requested substep count.
    FrameReport step(float timeStep, uint32_t maxSubsteps, float fixedDt);

private:
    struct Slot {
        uint32_t generation = 0;
        bool alive = false;
        EntityState state;
    };

    struct Schedule {
        uint32_t requested = 0;
        uint32_t actual = 0;
        float fixedDt = 0.0f;
    };

    Schedule accumulate(float timeStep, uint32_t maxSubsteps, float fixedDt);
    EntityState *findLive(EntityHandle handle);
    const EntityState *findLive(EntityHandle handle) const;
    void noteCallerThread();
    void commitMotions(std::span<const MotionResult> motions, FrameReport &report);
    StepStatus commitContacts(std::span<const CollisionEvent> contacts, FrameReport &report);

    JoltBackend mBackend;
    std::vector<Slot> mSlots;
    std::vector<EntitySlot> mFreeSlots;
    std::vector<BodyCommand> mPendingCommands;
    uint32_t mAliveCount = 0;
    double mAccumulator = 0.0;
    ContactCallback mContactCallback;
    bool mInCommit = false;
    uint32_t mRecursiveStepRefusals = 0;
    std::thread::id mCallerThread;
    std::atomic<bool> mCallerViolation{false};
};

}  // namespace jolt_proto
