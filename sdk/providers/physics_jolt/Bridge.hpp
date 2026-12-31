#pragma once
// Internal Linux x86_64 Bullet 2.82 bridge implementation. Production code is
// wired to DstSDK anchors in provider.cpp; tests construct Bridge with explicit
// anchors and in-process fake Bullet objects.

#include "PhysicsJoltSdk.hpp"

#include <memory>

namespace physics_jolt {

struct Anchors {
    void* step_simulation = nullptr;
    void* refresh_contact_points = nullptr;
};

class Bridge final : public PhysicsJoltSdk::IPhysicsJolt {
public:
    explicit Bridge(Anchors anchors);
    ~Bridge();

    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;

    bool Install(PhysicsJoltSdk::IPhysicsJoltCallbacks* callbacks) override;
    void Uninstall() override;
    bool Installed() const override;

    bool IsPhysicsWorld(const void* world) const override;
    unsigned int WorldBodyCount(const void* world) const override;
    bool WorldBody(const void* world, unsigned int index,
                   PhysicsJoltSdk::BodyInfo* out) const override;
    bool WorldGravity(const void* world, float gravity[3]) const override;
    unsigned int WorldConstraintCount(const void* world) const override;
    bool WorldConstraint(const void* world, unsigned int index,
                         PhysicsJoltSdk::ConstraintInfo* out) const override;

    bool BodyInfoAt(const void* body, PhysicsJoltSdk::BodyInfo* out) const override;
    unsigned int BodyMeshPartCount(const void* body) const override;
    bool BodyMeshPart(const void* body, unsigned int part,
                      PhysicsJoltSdk::MeshInfo* out) const override;
    void WriteBodyMotion(void* body, const float position[3], const float rotation[4],
                         const float linear_velocity[3], const float angular_velocity[3],
                         unsigned int active) override;
    void SynchronizeMotionStates(void* world) override;
    void ClearBodyForces(void* body) override;
    void DispatchContact(void* world, void* body0, void* body1,
                         const float point[3], const float normal[3],
                         float distance) override;
    bool HasContactCallback() const override;
    bool QueryNeedsCollision(void* query_context, void* body) const override;
    bool QueryDeliverRayHit(void* query_context, void* body,
                            const float point[3], const float normal[3],
                            float fraction, float* io_clip_fraction) override;
    bool QueryBroadphaseCandidate(void* query_context, void* body) override;

    /* Test/introspection diagnostics. */
    unsigned long long contact_dispatch_count() const;
    const void* contact_callback_slot() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace physics_jolt
