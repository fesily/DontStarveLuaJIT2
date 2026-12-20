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

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};

}  // namespace jolt_proto
