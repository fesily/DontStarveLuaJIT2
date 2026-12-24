#include "contact_merge.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>

namespace jolt_proto {
namespace {

    uint32_t floatBits(float value) {
        return std::bit_cast<uint32_t>(value);
    }

    int compareFloat(float a, float b) {
        const uint32_t ba = floatBits(a);
        const uint32_t bb = floatBits(b);
        if (ba < bb) return -1;
        if (ba > bb) return 1;
        return 0;
    }

    int compareVec3(Vec3 a, Vec3 b) {
        if (int c = compareFloat(a.x, b.x)) return c;
        if (int c = compareFloat(a.y, b.y)) return c;
        return compareFloat(a.z, b.z);
    }

    void fnvBytes(uint64_t &hash, const void *data, size_t size) {
        const auto *bytes = static_cast<const unsigned char *>(data);
        for (size_t i = 0; i < size; ++i) {
            hash ^= bytes[i];
            hash *= 1099511628211ULL;
        }
    }

    void fnvFloat(uint64_t &hash, float value) {
        const uint32_t bits = floatBits(value);
        fnvBytes(hash, &bits, sizeof(bits));
    }

    void fnvHash(uint64_t &hash, uint64_t value) {
        fnvBytes(hash, &value, sizeof(value));
    }

}  // namespace

    void normalizeRawContact(RawContact &contact) {
        if (contact.a.key() > contact.b.key()) {
            std::swap(contact.a, contact.b);
            contact.normal.x = -contact.normal.x;
            contact.normal.y = -contact.normal.y;
            contact.normal.z = -contact.normal.z;
        }
    }

    bool rawContactLess(const RawContact &lhs, const RawContact &rhs) {
        if (lhs.substep != rhs.substep) return lhs.substep < rhs.substep;
        if (lhs.a.key() != rhs.a.key()) return lhs.a.key() < rhs.a.key();
        if (lhs.b.key() != rhs.b.key()) return lhs.b.key() < rhs.b.key();
        if (int c = compareVec3(lhs.point, rhs.point)) return c < 0;
        return compareVec3(lhs.normal, rhs.normal) < 0;
    }

    StepStatus mergeRawContacts(
            std::vector<RawContact> &raw,
            std::vector<CollisionEvent> &out,
            uint32_t capacity_limit,
            uint32_t &growths,
            std::string &error, double *sort_us) {
        for (RawContact &contact : raw) normalizeRawContact(contact);

        if (capacity_limit != 0 && raw.size() > capacity_limit) {
            error = "contact capacity exceeded: " + std::to_string(raw.size()) +
                    " contacts > limit " + std::to_string(capacity_limit);
            raw.clear();
            out.clear();
            return StepStatus::ContactCapacityExceeded;
        }

#ifdef DJ_EXPERIMENTS
        using Clock = std::chrono::steady_clock;
        const auto start = sort_us ? Clock::now() : Clock::time_point{};
#else
        (void)sort_us;
#endif
        std::sort(raw.begin(), raw.end(), rawContactLess);
#ifdef DJ_EXPERIMENTS
        if (sort_us) *sort_us = std::chrono::duration<double, std::micro>(Clock::now() - start).count();
#endif

        out.clear();
        const size_t previousCapacity = out.capacity();
        if (raw.size() > out.capacity()) out.reserve(raw.size());
        if (out.capacity() != previousCapacity) ++growths;
        for (const RawContact &contact : raw) {
            out.push_back({contact.a, contact.b, contact.point, contact.normal});
        }
        raw.clear();
        return StepStatus::Ok;
    }

    uint64_t hashCollisionEvents(std::span<const CollisionEvent> events) {
        uint64_t hash = 14695981039346656037ULL;
        for (const CollisionEvent &event : events) {
            fnvHash(hash, event.a.key());
            fnvHash(hash, event.b.key());
            fnvFloat(hash, event.point.x);
            fnvFloat(hash, event.point.y);
            fnvFloat(hash, event.point.z);
            fnvFloat(hash, event.normal.x);
            fnvFloat(hash, event.normal.y);
            fnvFloat(hash, event.normal.z);
        }
        return hash;
    }

    uint64_t hashMotionResults(std::span<const MotionResult> motions) {
        uint64_t hash = 14695981039346656037ULL;
        for (const MotionResult &motion : motions) {
            fnvHash(hash, motion.entity.key());
            fnvFloat(hash, motion.worldTransform.position.x);
            fnvFloat(hash, motion.worldTransform.position.y);
            fnvFloat(hash, motion.worldTransform.position.z);
            fnvFloat(hash, motion.worldTransform.rotation.x);
            fnvFloat(hash, motion.worldTransform.rotation.y);
            fnvFloat(hash, motion.worldTransform.rotation.z);
            fnvFloat(hash, motion.worldTransform.rotation.w);
        }
        return hash;
    }

    const char *stepStatusName(StepStatus status) {
        switch (status) {
            case StepStatus::Ok: return "ok";
            case StepStatus::OutputNotReleased: return "output_not_released";
            case StepStatus::InvalidState: return "invalid_state";
            case StepStatus::ContactCapacityExceeded: return "contact_capacity_exceeded";
            case StepStatus::JoltUpdateError: return "jolt_update_error";
            case StepStatus::RecursiveStep: return "recursive_step";
            case StepStatus::ConsumerCallbackFailed: return "consumer_callback_failed";
        }
        return "unknown";
    }

}  // namespace jolt_proto
