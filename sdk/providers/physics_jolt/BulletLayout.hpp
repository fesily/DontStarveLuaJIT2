#pragma once
// Bullet 2.82 (float build) x86_64 object layout used by the Linux DST
// dedicated-server binary (version 768999, GCC 9.4.0). These are SDK-layer
// views: the game binary is stripped, so the provider reads raw fields by
// offset after confirming the btDiscreteDynamicsWorld vtable at runtime.
//
// Verified against the 768999 ELF:
//   * btDiscreteDynamicsWorld vtable slots 0/1 dtors, 11, 13, 20, 35-38, 40
//   * m_collisionObjects (0x8, size@+4/data@+0x10), m_nonStaticRigidBodies
//     (0x140, size@+4/data@+0x10), m_gravity (0x160), m_localTime (0x170),
//     m_fixedTimeStep (0x174), m_constraints (0x120)
//   * btCollisionObject::m_worldTransform (0x8), flags (0xe0),
//     activation state (0xec), internal type (0x100), broadphase handle (0xc0),
//     collision shape (0xc8)
//   * btRigidBody linear/angular velocity (0x154/0x164), inverse mass (0x174),
//     total force (0x1b8), damping (0x1d8/0x1dc), optional motion state (0x200),
//     angular factor (0x250)
//   * btPersistentManifold points at 0x8 (0xc0 each), bodies at 0x308/0x310,
//     cached points at 0x318, contact breaking threshold at 0x31c;
//     btManifoldPoint m_lifeTime at 0x98; gContactProcessedCallback global
//     0x6023f8 (located by decoding the RIP-relative load in
//     btPersistentManifold::refreshContactPoints).
//
// Windows (MSVC) handoff is an UNVERIFIED acceptance item: the Linux offsets
// below are not a Windows ABI contract. Windows integration must independently
// verify Bullet field/layout and callback ABIs, calling conventions, MSVC vtable
// slot numbering/address point and RTTI metadata, DLL loading, and lifecycle
// behavior against the real Windows binary.

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace physics_jolt::bullet {

// btBroadphaseProxy / shape types from BulletCollision/BroadphaseCollision/btBroadphaseProxy.h.
enum ShapeType : int {
    SHAPE_BOX = 0,
    SHAPE_SPHERE = 8,
    SHAPE_CAPSULE = 10,
    SHAPE_CYLINDER = 13,
    SHAPE_CONVEX_HULL = 4,
    SHAPE_TRIANGLE_MESH = 21,
    SHAPE_STATIC_PLANE = 28,
    SHAPE_COMPOUND = 31,
};

enum CollisionFlags : int {
    CF_STATIC_OBJECT = 1,
    CF_KINEMATIC_OBJECT = 2,
    CF_NO_CONTACT_RESPONSE = 4,
    CF_CUSTOM_MATERIAL_CALLBACK = 8,
    CF_CHARACTER_OBJECT = 16,
    CF_DISABLE_VISUALIZE_OBJECT = 32,
    CF_DISABLE_SPU_COLLISION_PROCESSING = 64,
};

enum InternalTypes : int {
    CO_COLLISION_OBJECT = 1,
    CO_RIGID_BODY = 2,
    CO_GHOST_OBJECT = 4,
    CO_SOFT_BODY = 8,
};

enum ActivationStates : int {
    ACTIVE_TAG = 1,
    ISLAND_SLEEPING = 2,
    WANTS_DEACTIVATION = 3,
    DISABLE_DEACTIVATION = 4,
    DISABLE_SIMULATION = 5,
};

// ---- btDiscreteDynamicsWorld (and btCollisionWorld / btDynamicsWorld bases) ----
namespace world {
    constexpr std::size_t kVTable = 0x0;
    constexpr std::size_t kCollisionObjects = 0x8;      // btAlignedObjectArray<btCollisionObject*>
    constexpr std::size_t kCollisionObjectsSize = kCollisionObjects + 4;
    constexpr std::size_t kCollisionObjectsData = kCollisionObjects + 0x10;
    constexpr std::size_t kDispatcher = 0x28;
    constexpr std::size_t kDispatchInfo = 0x30;
    constexpr std::size_t kDispatchInfoUseContinuous = 0x30 + 0x10;
    constexpr std::size_t kBroadphase = 0x60;
    constexpr std::size_t kDebugDrawer = 0x68;
    constexpr std::size_t kForceUpdateAllAabbs = 0x70;
    constexpr std::size_t kInternalTick = 0x78;
    constexpr std::size_t kInternalPreTick = 0x80;
    constexpr std::size_t kWorldUserInfo = 0x88;
    constexpr std::size_t kSolverInfo = 0x90;
    constexpr std::size_t kConstraints = 0x120;
    constexpr std::size_t kConstraintsSize = kConstraints + 4;
    constexpr std::size_t kNonStaticRigidBodies = 0x140;
    constexpr std::size_t kNonStaticSize = kNonStaticRigidBodies + 4;
    constexpr std::size_t kNonStaticData = kNonStaticRigidBodies + 0x10;
    constexpr std::size_t kGravity = 0x160;
    constexpr std::size_t kLocalTime = 0x170;
    constexpr std::size_t kFixedTimeStep = 0x174;
    constexpr std::size_t kSynchronizeAllMotionStates = 0x17a;
    constexpr std::size_t kActions = 0x180;
    constexpr std::size_t kActionsSize = kActions + 4;
    constexpr std::size_t kLatencyMotionStateInterpolation = 0x1a4;
}

// Itanium ABI vtable slot indices from the address point (slot 0 = complete dtor).
namespace world_vtable {
    constexpr std::size_t kDtorComplete = 0;
    constexpr std::size_t kDtorDeleting = 1;
    constexpr std::size_t kUpdateAabbs = 2;
    constexpr std::size_t kComputeOverlappingPairs = 3;
    constexpr std::size_t kRayTest = 8;
    constexpr std::size_t kPerformDiscreteCollisionDetection = 11;
    constexpr std::size_t kStepSimulation = 13;
    constexpr std::size_t kSynchronizeMotionStates = 20;
    constexpr std::size_t kPredictUnconstraintMotion = 35;
    constexpr std::size_t kIntegrateTransforms = 36;
    constexpr std::size_t kCalculateSimulationIslands = 37;
    constexpr std::size_t kSolveConstraints = 38;
    constexpr std::size_t kUpdateActivationState = 39;
    constexpr std::size_t kInternalSingleStepSimulation = 40;
    constexpr std::size_t kSaveKinematicState = 41;
}

// Bullet broadphase filter constants (btBroadphaseProxy).
namespace filter {
    constexpr unsigned short kDefault = 1;
    constexpr unsigned short kStatic = 2;
    constexpr unsigned short kKinematic = 4;
    constexpr unsigned short kAll = 0xffff;
}

// ---- btCollisionObject / btRigidBody ----
namespace object {
    constexpr std::size_t kVTable = 0x0;
    constexpr std::size_t kWorldTransform = 0x8;
    constexpr std::size_t kInterpolationWorldTransform = 0x48;
    constexpr std::size_t kInterpolationLinearVelocity = 0x88;
    constexpr std::size_t kInterpolationAngularVelocity = 0x98;
    constexpr std::size_t kContactProcessingThreshold = 0xbc;
    constexpr std::size_t kBroadphaseHandle = 0xc0;
    constexpr std::size_t kCollisionShape = 0xc8;
    constexpr std::size_t kRootCollisionShape = 0xd8;
    constexpr std::size_t kCollisionFlags = 0xe0;
    constexpr std::size_t kActivationState = 0xec;
    constexpr std::size_t kDeactivationTime = 0xf0;
    constexpr std::size_t kFriction = 0xf4;
    constexpr std::size_t kRestitution = 0xf8;
    constexpr std::size_t kRollingFriction = 0xfc;
    constexpr std::size_t kInternalType = 0x100;
    constexpr std::size_t kUserObjectPointer = 0x108;
    constexpr std::size_t kHitFraction = 0x110;
    constexpr std::size_t kCcdMotionThreshold = 0x118;
    constexpr std::size_t kCheckCollideWith = 0x11c;
    constexpr std::size_t kUpdateRevision = 0x120;
    constexpr std::size_t kTransformBasisSize = 0x30; // btMatrix3x3: 3 rows x 16 bytes
    constexpr std::size_t kTransformOriginOffset = 0x30;
}

namespace rigidbody {
    constexpr std::size_t kInvInertiaTensorWorld = 0x124;
    constexpr std::size_t kLinearVelocity = 0x154;
    constexpr std::size_t kAngularVelocity = 0x164;
    constexpr std::size_t kInverseMass = 0x174;
    constexpr std::size_t kLinearFactor = 0x178;
    constexpr std::size_t kGravity = 0x188;
    constexpr std::size_t kGravityAcceleration = 0x198;
    constexpr std::size_t kTotalForce = 0x1b8;
    constexpr std::size_t kTotalTorque = 0x1c8;
    constexpr std::size_t kLinearDamping = 0x1d8;
    constexpr std::size_t kAngularDamping = 0x1dc;
    constexpr std::size_t kOptionalMotionState = 0x200;
    constexpr std::size_t kConstraintRefs = 0x208;
    constexpr std::size_t kRigidBodyFlags = 0x228;
    constexpr std::size_t kAngularFactor = 0x250;
    constexpr std::size_t kSize = 0x298;
    constexpr int kFlagDisableWorldGravity = 1;
}

namespace proxy {
    constexpr std::size_t kClientObject = 0x0;
    constexpr std::size_t kCollisionFilterGroup = 0x8;
    constexpr std::size_t kCollisionFilterMask = 0xa;
    constexpr std::size_t kUniqueId = 0x18;
    constexpr std::size_t kAabbMin = 0x1c;
    constexpr std::size_t kAabbMax = 0x2c;
}

namespace shape {
    constexpr std::size_t kVTable = 0x0;
    constexpr std::size_t kShapeType = 0x8;
    constexpr std::size_t kLocalScaling = 0x18;          // btConvexInternalShape
    constexpr std::size_t kImplicitDimensions = 0x28;    // btConvexInternalShape
    constexpr std::size_t kCollisionMargin = 0x38;       // btConvexInternalShape
    constexpr std::size_t kUpAxis = 0x40;                // btCapsuleShape / btCylinderShape
    constexpr std::size_t kCompoundChildren = 0x18;      // btAlignedObjectArray<btCompoundShapeChild>
    constexpr std::size_t kCompoundChildrenSize = kCompoundChildren + 4;
    constexpr std::size_t kCompoundChildrenData = kCompoundChildren + 0x10;
    constexpr std::size_t kCompoundChildTransform = 0x0; // btCompoundShapeChild::m_transform
    constexpr std::size_t kCompoundChildTransformOrigin = kCompoundChildTransform + 0x30;
    constexpr std::size_t kCompoundChildShape = 0x40;    // btCompoundShapeChild::m_childShape
    constexpr std::size_t kCompoundChildSize = 0x58;
    constexpr std::size_t kPlaneNormal = 0x3c;
    constexpr std::size_t kPlaneConstant = 0x4c;
    constexpr std::size_t kTriangleMeshLocalAabbMin = 0x1c;
    constexpr std::size_t kTriangleMeshLocalAabbMax = 0x2c;
    constexpr std::size_t kTriangleMeshInterface = 0x40;
    constexpr std::size_t kMeshScaling = 0x8;
    constexpr std::size_t kIndexedMeshSize = 0x30;
    constexpr std::size_t kIndexedMeshTriangleCount = 0x0;
    constexpr std::size_t kIndexedMeshIndexBase = 0x8;
    constexpr std::size_t kIndexedMeshIndexStride = 0x10;
    constexpr std::size_t kIndexedMeshVertexCount = 0x14;
    constexpr std::size_t kIndexedMeshVertexBase = 0x18;
    constexpr std::size_t kIndexedMeshVertexStride = 0x20;
    constexpr std::size_t kIndexedMeshIndexType = 0x24;
    constexpr std::size_t kIndexedMeshVertexType = 0x28;
}

namespace constraint {
    constexpr std::size_t kObjectType = 0x8;
    constexpr std::size_t kIsEnabled = 0x1c;
    constexpr std::size_t kBodyA = 0x28;
    constexpr std::size_t kBodyB = 0x30;
    constexpr unsigned int kFixedConstraintType = 11;
}

namespace manifold {
    constexpr std::size_t kPointCache = 0x8;
    constexpr std::size_t kPointStride = 0xc0;
    constexpr std::size_t kBody0 = 0x308;
    constexpr std::size_t kBody1 = 0x310;
    constexpr std::size_t kCachedPoints = 0x318;
    constexpr std::size_t kBreakingThreshold = 0x31c;
}

namespace point {
    constexpr std::size_t kLocalPointA = 0x0;
    constexpr std::size_t kLocalPointB = 0x10;
    constexpr std::size_t kPositionWorldOnB = 0x20;
    constexpr std::size_t kPositionWorldOnA = 0x30;
    constexpr std::size_t kNormalWorldOnB = 0x40;
    constexpr std::size_t kDistance1 = 0x50;
    constexpr std::size_t kCombinedFriction = 0x54;
    constexpr std::size_t kLifeTime = 0x98;
    constexpr std::size_t kCombinedRestitution = 0x5c;
    constexpr std::size_t kPartId0 = 0x60;
    constexpr std::size_t kPartId1 = 0x64;
    constexpr std::size_t kIndex0 = 0x68;
    constexpr std::size_t kIndex1 = 0x6c;
    constexpr std::size_t kUserPersistentData = 0x70;
    constexpr std::size_t kSize = 0xc0;
}

namespace broadphase_vtable {
    // btBroadphaseInterface virtual order (address point slot 0 = dtor).
    constexpr std::size_t kDtorComplete = 0;
    constexpr std::size_t kDtorDeleting = 1;
    constexpr std::size_t kCreateProxy = 2;
    constexpr std::size_t kDestroyProxy = 3;
    constexpr std::size_t kSetAabb = 4;
    constexpr std::size_t kGetAabb = 5;
    constexpr std::size_t kRayTest = 6;
    constexpr std::size_t kAabbTest = 7;
    constexpr std::size_t kCalculateOverlappingPairs = 8;
}

// Bullet's btBroadphaseAabbCallback / RayResultCallback ABI-compatible views.
struct LocalRayResult {
    const void *collisionObject = nullptr;
    void *localShapeInfo = nullptr;
    float hitNormalLocal[4] = {0, 0, 0, 0};
    float hitFraction = 1.0f;
};
static_assert(sizeof(LocalRayResult) == 0x28);

// ---- raw memory access helpers ----
template <class T>
inline T load(const void *base, std::size_t offset) {
    T value{};
    std::memcpy(&value, static_cast<const std::uint8_t *>(base) + offset, sizeof(T));
    return value;
}

template <class T>
inline void store(void *base, std::size_t offset, T value) {
    std::memcpy(static_cast<std::uint8_t *>(base) + offset, &value, sizeof(T));
}

inline float load_f32(const void *base, std::size_t offset) {
    return load<float>(base, offset);
}

inline void store_f32(void *base, std::size_t offset, float value) {
    store<float>(base, offset, value);
}

inline bool read_vec3(const void *base, std::size_t offset, float out[3]) {
    if (!base) return false;
    out[0] = load_f32(base, offset);
    out[1] = load_f32(base, offset + 4);
    out[2] = load_f32(base, offset + 8);
    return std::isfinite(out[0]) && std::isfinite(out[1]) && std::isfinite(out[2]);
}

inline void write_vec3(void *base, std::size_t offset, const float in[3]) {
    if (!base) return;
    store_f32(base, offset, in[0]);
    store_f32(base, offset + 4, in[1]);
    store_f32(base, offset + 8, in[2]);
}

// btMatrix3x3 is three row vectors of four floats (the fourth lane is padding).
inline bool read_basis_identity(const void *base, std::size_t offset) {
    if (!base) return false;
    const float m[3][3] = {
            {load_f32(base, offset + 0), load_f32(base, offset + 4), load_f32(base, offset + 8)},
            {load_f32(base, offset + 16), load_f32(base, offset + 20), load_f32(base, offset + 24)},
            {load_f32(base, offset + 32), load_f32(base, offset + 36), load_f32(base, offset + 40)},
    };
    for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c) {
            const float expected = r == c ? 1.0f : 0.0f;
            if (!std::isfinite(m[r][c]) || std::fabs(m[r][c] - expected) > 1.0e-4f) return false;
        }
    }
    return true;
}

inline void write_identity_transform(void *base, std::size_t offset, const float pos[3]) {
    if (!base) return;
    float rows[3][4] = {{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}};
    for (int r = 0; r < 3; ++r)
        for (int c = 0; c < 4; ++c)
            store_f32(base, offset + static_cast<std::size_t>(r) * 16 + static_cast<std::size_t>(c) * 4,
                      rows[r][c]);
    write_vec3(base, offset + 0x30, pos);
    store_f32(base, offset + 0x3c, 0.0f);
}

inline bool vec3_zero(const float v[3], float eps) {
    return std::fabs(v[0]) <= eps && std::fabs(v[1]) <= eps && std::fabs(v[2]) <= eps;
}

inline bool vec3_equals(const float a[3], const float b[3]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2];
}

} // namespace physics_jolt::bullet
