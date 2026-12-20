#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "driver.hpp"
#include "types.hpp"

namespace jolt_proto {

struct ScenarioInfo {
    std::string name;
    uint32_t max_entities = 0;
    uint32_t max_body_pairs = 0;
    uint32_t max_contact_constraints = 0;
    uint32_t fixed_substeps = 1;
    float fixed_dt = 1.0f / 60.0f;
    Vec3 gravity{0.0f, -9.81f, 0.0f};
};

bool scenarioExists(const std::string &name);
bool isField(const std::string &name);
ScenarioInfo scenarioInfo(const std::string &name);

class Scenario {
public:
    Scenario(const std::string &name, uint64_t seed, uint32_t count = 0);

    const ScenarioInfo &info() const { return mInfo; }
    BackendConfig backendConfig(uint32_t threadBudget, bool parallelExtract) const;

    void setup(WorldDriver &driver);
    void beforeStep(WorldDriver &driver, uint64_t stepIndex);

private:
    BodyDesc fieldBody(uint32_t i) const;
    void setupMoving(WorldDriver &driver);
    void setupStacks(WorldDriver &driver);
    void beforeStepMoving(WorldDriver &driver, uint64_t stepIndex);
    void beforeStepStacks(WorldDriver &driver, uint64_t stepIndex);

    ScenarioInfo mInfo;
    uint64_t mSeed = 0;
    bool mStacks = false;
    std::vector<EntityHandle> mHandles;
    std::vector<Transform> mInitialTransforms;
    std::vector<uint32_t> mTopBodyIndices;
    uint32_t mDynamicCount = 0;
    uint32_t mClusterCount = 0;
    uint32_t mLayersPerCluster = 0;
    float mMovingSpeed = 4.0f;
};

}  // namespace jolt_proto
