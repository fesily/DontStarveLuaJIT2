#include "scenario.hpp"

#include <algorithm>
#include <cmath>

namespace jolt_proto {
namespace {

    uint64_t splitmix64(uint64_t value) {
        value += 0x9e3779b97f4a7c15ULL;
        value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
        value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
        return value ^ (value >> 31);
    }

    BodyDesc movingBody(uint32_t index, float speed) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Sphere;
        desc.shape.radius = 0.5f;
        desc.motion = MotionType::Dynamic;
        const uint32_t col = index % 16;
        const uint32_t row = (index / 16) % 16;
        const uint32_t layer = index / 256;
        desc.transform.position = {
                float(int(col) - 8) * 6.0f,
                50.0f + float(layer) * 3.0f,
                float(int(row) - 8) * 6.0f};
        desc.linearVelocity = {speed, 0.0f, 0.0f};
        desc.linearDamping = 0.0f;
        desc.angularDamping = 0.0f;
        desc.friction = 0.0f;
        desc.restitution = 0.0f;
        desc.gravityFactor = 1.0f;
        desc.allowSleeping = false;
        return desc;
    }

    BodyDesc stackBox(float x, float y, float z) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Box;
        desc.shape.halfExtent = {0.5f, 0.5f, 0.5f};
        desc.motion = MotionType::Dynamic;
        desc.transform.position = {x, y, z};
        desc.friction = 0.5f;
        desc.restitution = 0.0f;
        desc.allowSleeping = false;
        return desc;
    }

    BodyDesc floorBox(float halfX, float halfZ) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Box;
        desc.shape.halfExtent = {halfX, 0.5f, halfZ};
        desc.motion = MotionType::Static;
        desc.transform.position = {0.0f, -0.5f, 0.0f};
        desc.friction = 0.5f;
        desc.restitution = 0.0f;
        desc.allowSleeping = false;
        return desc;
    }

}  // namespace

    bool isField(const std::string &name) {
        return name == "burst" || name == "scatter" || name == "traffic" ||
               name == "capsule" || name == "ground" || name == "crowd" || name == "wave" ||
               name == "sparse" || name == "mask" || name == "churn";
    }

    bool scenarioExists(const std::string &name) {
        return isField(name) || name == "small" || name == "heavy" || name == "move_no_contact" || name == "dense_contact";
    }

    ScenarioInfo scenarioInfo(const std::string &name) {
        ScenarioInfo info;
        info.name = name;
        info.fixed_dt = 1.0f / 60.0f;
        info.fixed_substeps = 1;
        if (name == "small" || name == "move_no_contact") {
            const uint32_t count = name == "small" ? 256 : 64;
            info.max_entities = count + 16;
            info.max_body_pairs = 4096;
            info.max_contact_constraints = 4096;
            info.gravity = {0.0f, 0.0f, 0.0f};
        } else if (name == "heavy") {
            info.max_entities = 2048 + 16;
            info.max_body_pairs = 65536;
            info.max_contact_constraints = 32768;
            info.gravity = {0.0f, -9.81f, 0.0f};
        } else {  // dense_contact
            info.max_entities = 64 + 16;
            info.max_body_pairs = 4096;
            info.max_contact_constraints = 4096;
            info.gravity = {0.0f, -9.81f, 0.0f};
        }
        return info;
    }

    Scenario::Scenario(const std::string &name, uint64_t seed, uint32_t count) : mInfo(scenarioInfo(name)), mSeed(seed) {
        if (isField(name)) {
            mDynamicCount = count ? count : 1024;
            mInfo.max_entities = mDynamicCount + 16;
            mInfo.max_body_pairs = 65536;
            mInfo.max_contact_constraints = 65536;
            return;
        }
        mStacks = name == "heavy" || name == "dense_contact";
        if (mStacks) {
            mDynamicCount = name == "heavy" ? 2048 : 64;
            mLayersPerCluster = name == "heavy" ? 16 : 8;
            mClusterCount = mDynamicCount / mLayersPerCluster;
        } else {
            mDynamicCount = name == "small" ? 256 : 64;
        }
    }

    BackendConfig Scenario::backendConfig(uint32_t threadBudget, bool parallelExtract) const {
        BackendConfig config;
        config.max_entities = mInfo.max_entities;
        config.max_body_pairs = mInfo.max_body_pairs;
        config.max_contact_constraints = mInfo.max_contact_constraints;
        config.thread_budget = threadBudget;
        config.parallel_extract = parallelExtract;
        config.extract_chunk_slots = 128;
        config.temp_allocator_bytes = mStacks ? 128u * 1024u * 1024u : 64u * 1024u * 1024u;
        config.gravity = mInfo.gravity;
        config.time_before_sleep = 0.5f;
        return config;
    }

    BodyDesc Scenario::fieldBody(uint32_t i) const {
        const auto &name = mInfo.name;
        const uint32_t side = uint32_t(std::ceil(std::sqrt(double(mDynamicCount))));
        const float spacing = name == "crowd" || name == "mask" ? 0.995f : 2.0f;
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Capsule;
        desc.lockRotation = true;
        if (name == "traffic") {
            desc.friction = 0;
            desc.linearDamping = 0;
        }
        const bool offset = name != "capsule";
        if (offset) desc.shape.localOffset.y = 1.0f;
        desc.transform.position = {spacing * float(i % side), offset ? 0.0f : 1.0f, spacing * float(i / side)};
        desc.allowSleeping = name == "sparse" && i % 16 != 0;
        if (name == "mask") {
            desc.filter = 2u << ((i % side + i / side) % 2);
            desc.mask = 1u | desc.filter;
        }
        return desc;
    }

    void Scenario::setup(WorldDriver &driver) {
        mHandles.clear();
        mInitialTransforms.clear();
        mTopBodyIndices.clear();
        if (isField(mInfo.name)) {
            driver.create(floorBox(256, 256));
            for (uint32_t i = 0; i < mDynamicCount; ++i)
                mHandles.push_back(driver.create(fieldBody(i), i));
        } else if (mStacks) {
            setupStacks(driver);
        } else {
            setupMoving(driver);
        }
    }

    void Scenario::setupMoving(WorldDriver &driver) {
        mMovingSpeed = 4.0f;
        for (uint32_t i = 0; i < mDynamicCount; ++i) {
            const float speed = mMovingSpeed + 0.001f * float(i % 4);
            BodyDesc desc = movingBody(i, speed);
            const EntityHandle handle = driver.create(desc, i);
            mHandles.push_back(handle);
            mInitialTransforms.push_back(desc.transform);
        }
    }

    void Scenario::setupStacks(WorldDriver &driver) {
        const uint32_t cols = 16;
        const uint32_t rows = (mClusterCount + cols - 1) / cols;
        const float halfX = float(cols) * 4.0f * 0.5f + 8.0f;
        const float halfZ = float(rows) * 4.0f * 0.5f + 8.0f;
        driver.create(floorBox(halfX, halfZ), 0xffffffffu);
        for (uint32_t cluster = 0; cluster < mClusterCount; ++cluster) {
            const uint32_t col = cluster % cols;
            const uint32_t row = cluster / cols;
            const float x = (float(col) - float(cols - 1) * 0.5f) * 4.0f;
            const float z = (float(row) - float(rows - 1) * 0.5f) * 4.0f;
            for (uint32_t layer = 0; layer < mLayersPerCluster; ++layer) {
                BodyDesc desc = stackBox(x, 0.5f + float(layer) * 1.0f, z);
                const uint32_t index = uint32_t(mHandles.size());
                const EntityHandle handle = driver.create(desc, index + 1);
                mHandles.push_back(handle);
                mInitialTransforms.push_back(desc.transform);
                if (layer + 1 == mLayersPerCluster) mTopBodyIndices.push_back(index);
            }
        }
    }

    void Scenario::beforeStep(WorldDriver &driver, uint64_t stepIndex) {
        if (mInfo.name == "traffic") {
            // Opposing lanes converge and reverse without teleporting or rebuilding the world.
            if (stepIndex % 12 != 0) return;
            const auto side = uint32_t(std::ceil(std::sqrt(double(mDynamicCount))));
            const float direction = (stepIndex / 72) % 2 ? -1.0f : 1.0f;
            for (uint32_t i = 0; i < mDynamicCount; ++i) {
                const float speed = 6.0f + float(splitmix64(mSeed ^ i) % 100) / 100.0f;
                const float sign = (i % side < side / 2) ? 1.0f : -1.0f;
                driver.setVelocity(mHandles[i], {direction * sign * speed, 0, 0}, {});
            }
        } else if (mInfo.name == "burst" || mInfo.name == "scatter") {
            // Matched inputs: one grid compresses briefly, the control only translates.
            const auto tick = stepIndex % 48;
            const auto random = splitmix64(mSeed ^ (stepIndex / 48));
            const auto duration = 1 + random % 8;
            if (tick != 0 && tick != duration) return;
            const float shift = float(random % 31) * 0.125f;
            for (uint32_t i = 0; i < mDynamicCount; ++i) {
                auto target = fieldBody(i).transform;
                if (!tick && mInfo.name == "burst") target.position = target.position * (0.995f / 2);
                if (!tick) target.position.x += shift + 1;
                driver.teleport(mHandles[i], target);
                driver.setVelocity(mHandles[i], {}, {});
            }
        } else if (mInfo.name == "wave") {
            // Each 300-step cycle: 120 spaced, 120 dense, 60 spaced.
            const auto phase = stepIndex % 300;
            if (phase != 120 && phase != 240) return;
            const float scale = phase == 120 ? 0.995f / 2.0f : 1.0f;
            for (uint32_t i = 0; i < mDynamicCount; ++i) {
                auto target = fieldBody(i).transform;
                target.position.x *= scale;
                target.position.z *= scale;
                driver.teleport(mHandles[i], target);
                driver.setVelocity(mHandles[i], {}, {});
            }
        } else if (mInfo.name == "churn") {
            const uint32_t batch = std::max(1u, mDynamicCount / 64);
            for (uint32_t j = 0; j < batch; ++j) {
                const uint32_t i = (stepIndex * batch + j) % mDynamicCount;
                driver.destroy(mHandles[i]);
                mHandles[i] = driver.create(fieldBody(i), i);
            }
        } else if (isField(mInfo.name)) {
            return;
        } else if (mStacks) {
            beforeStepStacks(driver, stepIndex);
        } else {
            beforeStepMoving(driver, stepIndex);
        }
    }

    void Scenario::beforeStepMoving(WorldDriver &driver, uint64_t stepIndex) {
        if (mHandles.empty() || (stepIndex % 16) != 0) return;
        const uint64_t pick = splitmix64(mSeed ^ stepIndex) % mHandles.size();
        const uint32_t index = uint32_t(pick);
        const float speed = mMovingSpeed + 0.001f * float(index % 4);
        driver.setVelocity(mHandles[index], {speed, 0.0f, 0.0f}, {0.0f, 0.0f, 0.0f});
    }

    void Scenario::beforeStepStacks(WorldDriver &driver, uint64_t stepIndex) {
        if (mHandles.empty() || mTopBodyIndices.empty() || (stepIndex % 60) != 0) return;
        const uint64_t pick = splitmix64(mSeed ^ stepIndex) % mTopBodyIndices.size();
        const uint32_t bodyIndex = mTopBodyIndices[uint32_t(pick)];
        driver.teleport(mHandles[bodyIndex], mInitialTransforms[bodyIndex]);
    }

}  // namespace jolt_proto
