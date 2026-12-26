#pragma once
// Business-side Jolt backend driver. Owns one dj_backend world per real DST
// Bullet world, converts Bullet bodies through the PhysicsJoltSdk provider
// contract, and never receives Bullet offsets or game signatures.

#include "PhysicsJoltSdk.hpp"
#include "backend_api.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace physics_jolt_plugin {

struct EngineOptions {
    unsigned int capacity = 4096;
    unsigned int threads = 1;
    unsigned int max_worlds = 8;
    unsigned int log_every = 30;
    bool require_queries = true;
};

struct EngineStats {
    unsigned long long worlds_registered = 0;
    unsigned long long worlds_destroyed = 0;
    unsigned long long worlds_refused = 0;
    unsigned long long steps = 0;
    unsigned long long substeps = 0;
    unsigned long long bodies_created = 0;
    unsigned long long bodies_destroyed = 0;
    unsigned long long body_writes = 0;
    unsigned long long teleports = 0;
    unsigned long long velocity_writes = 0;
    unsigned long long force_commands = 0;
    unsigned long long contacts = 0;
    unsigned long long ray_queries = 0;
    unsigned long long ray_hits = 0;
    unsigned long long aabb_queries = 0;
    unsigned long long aabb_hits = 0;
    unsigned long long refused_bodies = 0;
    unsigned long long failures = 0;
};

class Engine final : public PhysicsJoltSdk::IPhysicsJoltCallbacks {
public:
    using LogFn = void (*)(void* user, int level, const char* message);

    Engine() = default;

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    EngineOptions options;
    void SetLogger(LogFn fn, void* user);

    bool Initialize(PhysicsJoltSdk::IPhysicsJolt* sdk, const DJApi* api);
    // Returns true when shutdown completed/drained (including external wait);
    // returns false when deferred because this thread is inside an active
    // engine callback and the outer call boundary will finish shutdown.
    bool Shutdown();
    bool Started() const;
    bool BackendAvailable() const;
    const EngineStats& stats() const {
        return stats_;
    }
    unsigned int active_worlds() const;

    int StepWorld(void* world, float time_step, int max_substeps,
                  float fixed_time_step, int* out_steps) override;
    void DestroyWorld(void* world) override;
    int RayQuery(void* world, const float from[3], const float to[3],
                 float max_fraction, unsigned int ray_flags, void* query_context) override;
    int AabbQuery(void* world, const float min[3], const float max[3],
                  void* query_context) override;
    int BroadphaseRayQuery(void* world, const float from[3], const float to[3],
                           const float sweep_min[3], const float sweep_max[3],
                           void* query_context) override;

private:
    struct ShapeKey {
        unsigned int kind = 0;
        unsigned int up_axis = 0;
        unsigned int flags = 0;
        float dims[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        bool operator==(const ShapeKey& other) const;
    };
    struct BodySlot {
        void* body = nullptr;
        unsigned int generation = 0;
        bool alive = false;
        bool dynamic = false;
        bool kinematic = false;
        bool sensor = false;
        unsigned int group = 0;
        unsigned int mask = 0;
        ShapeKey shape;
        float damping[2] = {0, 0};
        float friction = 0;
        float restitution = 0;
        float position[3] = {0, 0, 0};
        float rotation[4] = {0, 0, 0, 1};
        float linear_velocity[3] = {0, 0, 0};
        float angular_velocity[3] = {0, 0, 0};
        unsigned int activation = 0;
    };
    struct BoundPair {
        unsigned int slot_a = 0;
        unsigned int generation_a = 0;
        unsigned int slot_b = 0;
        unsigned int generation_b = 0;
    };
    struct WorldState {
        void* world = nullptr;
        void* jolt = nullptr;
        unsigned int capacity = 0;
        float gravity[3] = {0, 0, 0};
        float local_time = 0;
        float fixed_dt = 0;
        std::atomic<bool> failed{false};
        bool first_step_logged = false;
        unsigned int log_counter = 0;
        unsigned int in_flight = 0;
        std::atomic<bool> destroy_pending{false};
        std::atomic<bool> retire_pending{false};
        std::atomic<bool> cleaned{false};
        unsigned long long steps = 0;
        unsigned long long substeps = 0;
        unsigned long long creates = 0;
        unsigned long long destroys = 0;
        unsigned long long writes = 0;
        unsigned long long contacts = 0;
        unsigned long long ray_queries = 0;
        unsigned long long ray_hits = 0;
        unsigned long long aabb_queries = 0;
        unsigned long long aabb_hits = 0;
        std::unordered_map<void*, unsigned int> slot_by_body;
        std::vector<BodySlot> slots;
        std::vector<unsigned int> free_slots;
        unsigned int next_slot = 1;
        std::vector<DJCommand> commands;
        std::vector<DJCommand> force_commands;
        struct PendingMesh {
            unsigned int command_index = 0;
            unsigned int triangle_count = 0;
            unsigned int vertex_offset = 0;
        };
        std::vector<PendingMesh> pending_meshes;
        std::vector<DJVec3> mesh_vertices;
        std::vector<DJMesh> meshes;
        std::vector<BoundPair> bound_pairs;
    };
    struct CallGuard {
        CallGuard() = default;
        CallGuard(const CallGuard&) = delete;
        CallGuard& operator=(const CallGuard&) = delete;
        CallGuard(CallGuard&&) = delete;
        CallGuard& operator=(CallGuard&&) = delete;
        Engine* engine = nullptr;
        std::shared_ptr<WorldState> state;
        bool active = false;
        ~CallGuard() { Release(); }
        void Release();
    };

    void Log(int level, const std::string& message) const;
    std::shared_ptr<WorldState> EnsureWorldState(void* world);
    bool AcquireStepCall(const std::shared_ptr<WorldState>& state, CallGuard& guard);
    bool AcquireExistingCall(void* world, CallGuard& guard);
    void ReleaseCall(const std::shared_ptr<WorldState>& state);
    void FinalizeShutdown();
    static bool OnCurrentThread(const Engine* engine);

    bool ValidateWorld(WorldState& state, const void* world, std::string& reason) const;
    bool ValidateBody(const PhysicsJoltSdk::BodyInfo& info, std::string& reason) const;
    bool ValidateTerrain(const PhysicsJoltSdk::BodyInfo& info, std::string& reason) const;
    bool ValidateConstraints(const void* world, const PhysicsJoltSdk::BodyInfo* infos,
                             unsigned int count, std::vector<std::pair<void*, void*>>& pairs,
                             std::string& reason) const;
    bool ValidateBoatRim(const PhysicsJoltSdk::BodyInfo& info) const;
    bool ValidateBoatHull(const PhysicsJoltSdk::BodyInfo& info) const;
    bool AllocateSlot(WorldState& state, void* body, BodySlot** out_slot);
    void FreeSlot(WorldState& state, unsigned int slot);
    void* BodyForHandle(const WorldState& state, DJHandle handle) const;
    bool FillShapeCommand(const PhysicsJoltSdk::BodyInfo& info, DJBody* body) const;
    ShapeKey MakeShapeKey(const PhysicsJoltSdk::BodyInfo& info) const;
    static unsigned int EffectiveMask(const PhysicsJoltSdk::BodyInfo& info);
    bool BuildCommands(WorldState& state, const void* world, unsigned int max_substeps,
                       std::vector<void*>& clear_forces, std::string& reason);
    bool AppendTerrainMesh(WorldState& state, void* body, unsigned int command_index);
    void LogStatus(const char* prefix) const;
    void DestroyState(WorldState& state, const DJApi* api, bool log_destroyed);

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    PhysicsJoltSdk::IPhysicsJolt* sdk_ = nullptr;
    const DJApi* api_ = nullptr;
    LogFn log_fn_ = nullptr;
    void* log_user_ = nullptr;
    std::atomic<bool> started_{false};
    std::atomic<bool> shutdown_requested_{false};
    std::atomic<bool> shutting_down_{false};
    unsigned int active_calls_ = 0;
    EngineStats stats_{};
    std::unordered_map<void*, std::shared_ptr<WorldState>> worlds_;
};

} // namespace physics_jolt_plugin
