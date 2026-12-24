// Compile-time guard for the platform-guarded Bullet ABI force switch.
// Built as part of physics_jolt_itanium_abi_compile_check with
// -DDS_PHYSICS_JOLT_FORCE_ITANIUM_ABI=1 on every host, including Windows MSVC.
#include "BulletLayout.hpp"

#if DS_PHYSICS_JOLT_MSVC_GAME_ABI != 0
#error "DS_PHYSICS_JOLT_FORCE_ITANIUM_ABI did not select the Itanium ABI branch"
#endif

namespace bullet = physics_jolt::bullet;
static_assert(bullet::world_vtable::kStepSimulation == 13);
static_assert(bullet::object::kWorldTransform == 0x8);
static_assert(bullet::object::kSize == 0x128);
static_assert(bullet::rigidbody::kLinearVelocity == 0x154);
static_assert(bullet::rigidbody::kSize == 0x298);
static_assert(bullet::shape::kLocalScaling == 0x18);
static_assert(bullet::shape::kPlaneNormal == 0x3c);
static_assert(bullet::shape::kMeshPartCount == 0x1c);
static_assert(bullet::manifold::kPointCache == 8);
static_assert(bullet::manifold::kBody0 == 0x308);
static_assert(bullet::manifold::kCachedPoints == 0x318);
static_assert(sizeof(physics_jolt::bullet::LocalRayResult) == 0x28);
