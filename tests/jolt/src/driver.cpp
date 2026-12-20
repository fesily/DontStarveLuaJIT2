#include "driver.hpp"

#include <algorithm>
#include <bit>
#include <chrono>

#include "contact_merge.hpp"

namespace jolt_proto {
namespace {

    using Clock = std::chrono::steady_clock;

    double elapsedUs(Clock::time_point start, Clock::time_point end) {
        return std::chrono::duration<double, std::micro>(end - start).count();
    }

    uint32_t floatBits(float value) { return std::bit_cast<uint32_t>(value); }

    void fnvBytes(uint64_t &hash, const void *data, size_t size) {
        const auto *bytes = static_cast<const unsigned char *>(data);
        for (size_t i = 0; i < size; ++i) {
            hash ^= bytes[i];
            hash *= 1099511628211ULL;
        }
    }

    void fnvU32(uint64_t &hash, uint32_t value) { fnvBytes(hash, &value, sizeof(value)); }
    void fnvU64(uint64_t &hash, uint64_t value) { fnvBytes(hash, &value, sizeof(value)); }
    void fnvFloat(uint64_t &hash, float value) { fnvU32(hash, floatBits(value)); }

    void fnvTransform(uint64_t &hash, const Transform &transform) {
        fnvFloat(hash, transform.position.x);
        fnvFloat(hash, transform.position.y);
        fnvFloat(hash, transform.position.z);
        fnvFloat(hash, transform.rotation.x);
        fnvFloat(hash, transform.rotation.y);
        fnvFloat(hash, transform.rotation.z);
        fnvFloat(hash, transform.rotation.w);
    }

}  // namespace

    WorldDriver::WorldDriver(const BackendConfig &backendConfig, uint32_t maxEntities)
        : mBackend(backendConfig), mSlots(std::max<uint32_t>(maxEntities, 1)), mCallerThread(std::this_thread::get_id()) {
        mFreeSlots.reserve(mSlots.size());
        // First create gets slot 0, so slot order is deterministic and readable.
        for (uint32_t i = mSlots.size(); i > 0; --i) mFreeSlots.push_back(i - 1);
    }

    EntityHandle WorldDriver::create(const BodyDesc &desc, uint32_t tag) {
        noteCallerThread();
        if (mFreeSlots.empty()) return {};
        const EntitySlot slot = mFreeSlots.back();
        mFreeSlots.pop_back();

        Slot &entry = mSlots[slot];
        if (entry.generation == 0) {
            entry.generation = kFirstGeneration;
        } else {
            ++entry.generation;
            if (entry.generation == 0) entry.generation = kFirstGeneration;
        }
        entry.alive = true;
        const EntityHandle handle{slot, entry.generation};
        entry.state = EntityState{
                handle,
                desc.transform,
                desc.linearVelocity,
                desc.angularVelocity,
                desc.filter,
                desc.mask,
                tag};
        ++mAliveCount;

        BodyCommand command;
        command.type = CommandType::Create;
        command.handle = handle;
        command.body = desc;
        mPendingCommands.push_back(command);
        return handle;
    }

    bool WorldDriver::destroy(EntityHandle handle) {
        noteCallerThread();
        Slot *entry = nullptr;
        if (handle.valid() && handle.slot < mSlots.size()) {
            Slot &candidate = mSlots[handle.slot];
            if (candidate.alive && candidate.generation == handle.generation) entry = &candidate;
        }
        if (!entry) return false;
        entry->alive = false;
        --mAliveCount;
        mFreeSlots.push_back(handle.slot);

        BodyCommand command;
        command.type = CommandType::Destroy;
        command.handle = handle;
        mPendingCommands.push_back(command);
        return true;
    }

    bool WorldDriver::teleport(EntityHandle handle, const Transform &transform) {
        noteCallerThread();
        if (!isAlive(handle)) return false;
        BodyCommand command;
        command.type = CommandType::Teleport;
        command.handle = handle;
        command.transform = transform;
        mPendingCommands.push_back(command);
        return true;
    }

    bool WorldDriver::setVelocity(EntityHandle handle, Vec3 linear, Vec3 angular) {
        noteCallerThread();
        if (!isAlive(handle)) return false;
        BodyCommand command;
        command.type = CommandType::SetVelocity;
        command.handle = handle;
        command.linearVelocity = linear;
        command.angularVelocity = angular;
        mPendingCommands.push_back(command);
        return true;
    }

    bool WorldDriver::setFilter(EntityHandle handle, uint32_t filter, uint32_t mask) {
        noteCallerThread();
        EntityState *state = findLive(handle);
        if (!state) return false;
        state->filter = filter;
        state->mask = mask;
        BodyCommand command;
        command.type = CommandType::SetFilter;
        command.handle = handle;
        command.filter = filter;
        command.mask = mask;
        mPendingCommands.push_back(command);
        return true;
    }

    bool WorldDriver::isAlive(EntityHandle handle) const { return findLive(handle) != nullptr; }

    const EntityState *WorldDriver::entity(EntityHandle handle) const { return findLive(handle); }

    uint32_t WorldDriver::aliveEntities() const { return mAliveCount; }

    void WorldDriver::setContactCallback(ContactCallback callback) { mContactCallback = std::move(callback); }

    uint32_t WorldDriver::queuedCommands() const { return uint32_t(mPendingCommands.size()); }

    uint32_t WorldDriver::recursiveStepRefusals() const { return mRecursiveStepRefusals; }

    WorldDriver::Schedule WorldDriver::accumulate(float timeStep, uint32_t maxSubsteps, float fixedDt) {
        if (maxSubsteps != 0) {
            if (!(fixedDt > 0.0f)) return {0, 0, fixedDt};
            mAccumulator += double(timeStep);
            uint32_t requested = 0;
            const double epsilon = double(fixedDt) * 1.0e-9;
            if (mAccumulator + epsilon >= double(fixedDt)) {
                requested = uint32_t((mAccumulator + epsilon) / double(fixedDt));
                mAccumulator = std::max(0.0, mAccumulator - double(requested) * double(fixedDt));
            }
            return {requested, std::min(requested, maxSubsteps), fixedDt};
        }
        // Variable timestep branch, matching Bullet's "one step with timeStep" shape.
        mAccumulator = 0.0;
        if (std::abs(timeStep) <= 1.0e-12f) return {0, 0, 0.0f};
        return {1, 1, timeStep};
    }

    EntityState *WorldDriver::findLive(EntityHandle handle) {
        if (!handle.valid() || handle.slot >= mSlots.size()) return nullptr;
        Slot &entry = mSlots[handle.slot];
        if (!entry.alive || entry.generation != handle.generation) return nullptr;
        return &entry.state;
    }

    const EntityState *WorldDriver::findLive(EntityHandle handle) const {
        if (!handle.valid() || handle.slot >= mSlots.size()) return nullptr;
        const Slot &entry = mSlots[handle.slot];
        if (!entry.alive || entry.generation != handle.generation) return nullptr;
        return &entry.state;
    }

    void WorldDriver::noteCallerThread() {
        if (std::this_thread::get_id() != mCallerThread) mCallerViolation.store(true, std::memory_order_relaxed);
    }

    void WorldDriver::commitMotions(std::span<const MotionResult> motions, FrameReport &report) {
        noteCallerThread();
        const bool verify = mBackend.config().pipeline == Pipeline::Hash;
        uint64_t hash = 14695981039346656037ULL;
        for (const MotionResult &motion : motions) {
            EntityState *state = findLive(motion.entity);
            if (!state) {
                ++report.consumer.motions_skipped;
                continue;
            }
            state->transform = motion.worldTransform;
            ++report.consumer.motions_committed;
            if (verify) {
                fnvU64(hash, motion.entity.key());
                fnvTransform(hash, motion.worldTransform);
            } else {
                hash += motion.entity.key() ^ floatBits(state->transform.position.x);
            }
        }
        noteCallerThread();
        report.motion_hash = hash;
    }

    StepStatus WorldDriver::commitContacts(std::span<const CollisionEvent> contacts, FrameReport &report) {
        noteCallerThread();
        const bool verify = mBackend.config().pipeline == Pipeline::Hash;
        uint64_t hash = 14695981039346656037ULL;
        for (size_t index = 0; index < contacts.size(); ++index) {
            const CollisionEvent &event = contacts[index];
            const EntityState *entityA = findLive(event.a);
            const EntityState *entityB = findLive(event.b);
            if (!entityA || !entityB) {
                ++report.consumer.contacts_skipped;
                continue;
            }

            if (!verify) {
                // Observable lightweight read, not a substitute for verification.
                hash += event.a.key() ^ event.b.key() ^ floatBits(event.point.y) ^
                        floatBits(event.normal.y) ^ floatBits(entityA->transform.position.x) ^
                        floatBits(entityB->transform.position.z);
            } else {
                fnvU64(hash, event.a.key());
                fnvU64(hash, event.b.key());
                fnvFloat(hash, event.point.x);
                fnvFloat(hash, event.point.y);
                fnvFloat(hash, event.point.z);
                fnvFloat(hash, event.normal.x);
                fnvFloat(hash, event.normal.y);
                fnvFloat(hash, event.normal.z);
                fnvTransform(hash, entityA->transform);
                fnvTransform(hash, entityB->transform);
            }
            ++report.consumer.contacts_processed;

            if (mContactCallback) {
                ++report.consumer.callbacks_invoked;
                noteCallerThread();
                const bool ok = mContactCallback(event, *this);
                noteCallerThread();
                if (!ok) {
                    report.consumer.callback_failed = true;
                    report.consumer.first_failure_index = index;
                    report.contact_hash = hash;
                    return StepStatus::ConsumerCallbackFailed;
                }
            }
        }
        noteCallerThread();
        report.contact_hash = hash;
        return StepStatus::Ok;
    }

    FrameReport WorldDriver::step(float timeStep, uint32_t maxSubsteps, float fixedDt) {
        FrameReport report;
        if (mInCommit) {
            ++mRecursiveStepRefusals;
            report.status = StepStatus::RecursiveStep;
            report.error = "recursive step during contact dispatch is forbidden";
            report.consumer.caller_thread_only = !mCallerViolation.load(std::memory_order_relaxed);
            return report;
        }

        noteCallerThread();
        const Clock::time_point start = Clock::now();
        const Schedule schedule = accumulate(timeStep, maxSubsteps, fixedDt);
        report.requested_substeps = schedule.requested;
        report.actual_substeps = schedule.actual;
        report.fixed_dt = schedule.fixedDt;

        std::vector<BodyCommand> commands;
        commands.swap(mPendingCommands);
        const StepInput input{commands, schedule.fixedDt, schedule.actual};

        StepOutput output;
        StepStatus status = mBackend.step(input, output, report.timing, report.stats, report.error);
        report.status = status;

        if (status == StepStatus::Ok && mBackend.config().pipeline < Pipeline::Consume) {
            mBackend.releaseOutput();
        } else if (status == StepStatus::Ok) {
            mInCommit = true;

            const Clock::time_point motionStart = Clock::now();
            commitMotions(output.motions, report);
            const Clock::time_point motionEnd = Clock::now();
            report.commit_motion_us = elapsedUs(motionStart, motionEnd);

            const Clock::time_point contactStart = Clock::now();
            status = commitContacts(output.contacts, report);
            const Clock::time_point contactEnd = Clock::now();
            report.commit_contact_us = elapsedUs(contactStart, contactEnd);

            mInCommit = false;
            report.status = status;
            mBackend.releaseOutput();
        }

        const Clock::time_point end = Clock::now();
        report.total_us = elapsedUs(start, end);
        report.consumer.caller_thread_only = !mCallerViolation.load(std::memory_order_relaxed);
        noteCallerThread();
        return report;
    }

}  // namespace jolt_proto
