#pragma once

#include <functional>
#include <memory>
#include <string>

#include "types.hpp"

namespace jolt_proto {

class JoltBackend {
public:
    explicit JoltBackend(const BackendConfig &config);
    ~JoltBackend();

    JoltBackend(const JoltBackend &) = delete;
    JoltBackend &operator=(const JoltBackend &) = delete;

    StepStatus step(
            const StepInput &input,
            StepOutput &output,
            StepTiming &timing,
            StepStats &stats,
            std::string &error);

    void releaseOutput();
    bool readMotion(EntityHandle handle, Vec3 &linear, Vec3 &angular, bool &active) const;
    bool outputSealed() const;
    uint32_t pendingTasks() const;
    uint32_t aliveEntities() const;
    const BackendConfig &config() const;

    struct RayHit {
        EntityHandle handle;
        Vec3 point;
        Vec3 normal;
        float fraction = 0.0f;
    };
    /* Closest narrow-phase ray hits sorted by increasing fraction. group/mask == 0
     * skips the built-in filter. */
    uint32_t rayTest(Vec3 from, Vec3 to, uint32_t group, uint32_t mask,
                     RayHit *hits, uint32_t maxHits) const;
    /* Callback-filtered narrow-phase traversal. filter(body) is evaluated during
     * traversal (rejected bodies do not mask farther hits); visitor receives all
     * accepted hits in ascending fraction order and returns false to stop.
     * rayFlags uses the neutral DJ_RAY_* bits. Returns 0 on completion, nonzero
     * on invalid input. */
    int rayTestStream(Vec3 from, Vec3 to, float maxFraction, uint32_t rayFlags,
                      uint32_t group, uint32_t mask,
                      const std::function<bool(EntityHandle)> &filter,
                      const std::function<bool(const RayHit &)> &visitor) const;
    // Broad-phase AABB overlap query (Bullet btDbvtBroadphase::aabbTest equivalent).
    uint32_t aabbTest(Vec3 min, Vec3 max, uint32_t group, uint32_t mask,
                      EntityHandle *handles, uint32_t maxHandles) const;
    // Streaming broad-phase AABB overlap; visitor returns false to stop.
    int aabbTestStream(Vec3 min, Vec3 max, uint32_t group, uint32_t mask,
                       const std::function<bool(EntityHandle)> &visitor) const;
    // Streaming broad-phase ray/AABB candidates; visitor returns false to stop.
    // sweepMin/sweepMax are Bullet's broadphase rayTest margins (swept AABB extents).
    int broadphaseRayTestStream(Vec3 from, Vec3 to, Vec3 sweepMin, Vec3 sweepMax,
                                const std::function<bool(EntityHandle)> &visitor) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};

}  // namespace jolt_proto
