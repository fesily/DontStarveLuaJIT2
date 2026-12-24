#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_PHYSICSJOLTSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace PhysicsJoltSdk {
    /* Neutral ray-query option bits, matching Bullet's RayResultCallback flags. */
    enum RayFlags : unsigned int {
        RAY_FILTER_BACKFACES = 1u << 0,
        RAY_KEEP_UNFLIPPED_NORMAL = 1u << 1,
    };

    enum class ShapeKind : unsigned int {
        Unknown = 0,
        Box,
        Sphere,
        Capsule,
        Cylinder,
        Plane,
        Compound,
        ConvexHull,
        TriangleMesh,
        BoatRim,
    };

    struct ShapeInfo {
        ShapeKind kind;
        unsigned int up_axis;
        unsigned int child_count;
        float radius;
        float half_height;
        float half_extent[3];
        float offset[3];
        float plane_normal[3];
        float plane_constant;
    };

    struct BodyInfo {
        void* body;
        unsigned int internal_type;
        unsigned int dynamic;
        unsigned int kinematic;
        unsigned int active;
        unsigned int group;
        unsigned int mask;
        float position[3];
        /* Rotation as x, y, z, w. */
        float rotation[4];
        float linear_velocity[3];
        float angular_velocity[3];
        float inverse_mass;
        float linear_damping;
        float angular_damping;
        float friction;
        float restitution;
        float total_force[3];
        /* Per-body gravity force (m_gravity in Bullet, not acceleration). */
        float gravity[3];
        float angular_factor[3];
        ShapeInfo shape;
        unsigned int collision_flags;
    };

    struct RayHit {
        void* body;
        float point[3];
        float normal[3];
        float fraction;
    };

    /* Provider-owned triangle mesh view for static world collision shapes.
     * vertices/indices point into game memory and stay valid while the body
     * lives; vertex_components is 3 or 4 (float), index_size is 2 or 4 bytes. */
    struct MeshInfo {
        void* vertices;
        void* indices;
        unsigned int vertex_count;
        unsigned int vertex_stride;
        unsigned int vertex_components;
        unsigned int triangle_count;
        unsigned int index_stride;
        unsigned int index_size;
        float scaling[3];
    };

    struct ConstraintInfo {
        void* body_a;
        void* body_b;
        unsigned int type;
        unsigned int enabled;
    };

    struct IPhysicsJoltCallbacks {
        /* Return non-zero when the world was handled by the replacement backend
         * and out_steps is the value the native stepSimulation must return;
         * return 0 to keep the native Bullet step for this call. */
        virtual int StepWorld(void* world, float time_step, int max_substeps,
                              float fixed_time_step, int* out_steps) = 0;
        virtual void DestroyWorld(void* world) = 0;
        /* Streaming queries: the provider's query_context exposes game callback
         * evaluation through IPhysicsJolt::Query* while the plugin traverses the
         * backend. Return >= 0 when handled, or -1 to fall back to native Bullet. */
        virtual int RayQuery(void* world, const float from[3], const float to[3],
                             float max_fraction, unsigned int ray_flags,
                             void* query_context) = 0;
        virtual int AabbQuery(void* world, const float min[3], const float max[3],
                              void* query_context) = 0;
        virtual int BroadphaseRayQuery(void* world, const float from[3], const float to[3],
                                       const float sweep_min[3], const float sweep_max[3],
                                       void* query_context) = 0;
    protected:
        ~IPhysicsJoltCallbacks() = default;
    };

    struct IPhysicsJolt {
        virtual bool Install(IPhysicsJoltCallbacks* callbacks) = 0;
        virtual void Uninstall() = 0;
        virtual bool Installed() const = 0;

        /* World/body inspection. Offsets and vtables stay inside the provider. */
        virtual bool IsPhysicsWorld(const void* world) const = 0;
        virtual unsigned int WorldBodyCount(const void* world) const = 0;
        virtual bool WorldBody(const void* world, unsigned int index, BodyInfo* out) const = 0;
        virtual bool WorldGravity(const void* world, float gravity[3]) const = 0;
        virtual unsigned int WorldConstraintCount(const void* world) const = 0;
        virtual bool WorldConstraint(const void* world, unsigned int index,
                                     ConstraintInfo* out) const = 0;

        virtual bool BodyInfoAt(const void* body, BodyInfo* out) const = 0;
        virtual unsigned int BodyMeshPartCount(const void* body) const = 0;
        virtual bool BodyMeshPart(const void* body, unsigned int part,
                                  MeshInfo* out) const = 0;
        virtual void WriteBodyMotion(void* body, const float position[3], const float rotation[4],
                                     const float linear_velocity[3],
                                     const float angular_velocity[3], unsigned int active) = 0;
        /* Push written body transforms to the engine motion states/graphics side. */
        virtual void SynchronizeMotionStates(void* world) = 0;
        virtual void ClearBodyForces(void* body) = 0;
        virtual void DispatchContact(void* world, void* body0, void* body1,
                                     const float point[3], const float normal[3],
                                     float distance) = 0;
        virtual bool HasContactCallback() const = 0;
        /* Game query callback evaluation used by the streaming queries above. */
        virtual bool QueryNeedsCollision(void* query_context, void* body) const = 0;
        virtual bool QueryDeliverRayHit(void* query_context, void* body,
                                        const float point[3], const float normal[3],
                                        float fraction, float* io_clip_fraction) = 0;
        virtual bool QueryBroadphaseCandidate(void* query_context, void* body) = 0;
    protected:
        ~IPhysicsJolt() = default;
    };

    NATIVE_SDK_FUNC IPhysicsJolt* GetPhysicsJolt();
}
#undef NATIVE_SDK_FUNC
