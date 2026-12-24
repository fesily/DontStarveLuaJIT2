#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "types.hpp"

namespace jolt_proto {

struct RawContact {
    uint32_t substep = 0;
    EntityHandle a;
    EntityHandle b;
    Vec3 point;
    Vec3 normal;
};

// Canonicalizes A/B by stable handle order and flips the normal when swapped.
void normalizeRawContact(RawContact &contact);

// Stable ordering independent of worker completion order.
bool rawContactLess(const RawContact &lhs, const RawContact &rhs);

// Normalizes, sorts and converts raw contacts into the public event list.
// Capacity overflow is reported explicitly; the output is never truncated.
StepStatus mergeRawContacts(
        std::vector<RawContact> &raw,
        std::vector<CollisionEvent> &out,
        uint32_t capacity_limit,
        uint32_t &growths,
        std::string &error,
        double *sort_us = nullptr);

uint64_t hashCollisionEvents(std::span<const CollisionEvent> events);
uint64_t hashMotionResults(std::span<const MotionResult> motions);

}  // namespace jolt_proto
