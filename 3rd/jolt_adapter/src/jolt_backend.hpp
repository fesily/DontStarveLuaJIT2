#pragma once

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
    // Closest narrow-phase ray hit (at most one result). group/mask == 0 skips filtering.
    uint32_t rayTest(Vec3 from, Vec3 to, uint32_t group, uint32_t mask,
                     RayHit *hits, uint32_t maxHits) const;
    // Broad-phase AABB overlap query (Bullet btDbvtBroadphase::aabbTest equivalent).
    uint32_t aabbTest(Vec3 min, Vec3 max, uint32_t group, uint32_t mask,
                      EntityHandle *handles, uint32_t maxHandles) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};

}  // namespace jolt_proto
