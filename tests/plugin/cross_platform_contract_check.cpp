// Compile-only consumer for the generated DstSDK contract. Each target gives
// this translation unit a different generated include directory (win/imac),
// proving the platform binding file still produces a complete C++ surface.
#include "DstSdk.hpp"
#include "DstBindings.hpp"
#include "DstImports.hpp"
#include "PhysicsJoltSdk.hpp"

namespace {
using Push = void (*)();
using Pop = void (*)();
constexpr Push push_symbol = &dst::FrameProfiler::Push;
constexpr Pop pop_symbol = &dst::FrameProfiler::Pop;
constexpr auto &layout_probe = native_sdk::generated::imports;
using PhysicsJoltGet = PhysicsJoltSdk::IPhysicsJolt* (*)();
constexpr PhysicsJoltGet physics_jolt_get = &PhysicsJoltSdk::GetPhysicsJolt;
static_assert(offsetof(PhysicsJoltSdk::BodyInfo, body) == 0);
static_assert(offsetof(PhysicsJoltSdk::ShapeInfo, kind) == 0);
static_assert(offsetof(PhysicsJoltSdk::RayHit, body) == 0);
static_assert(sizeof(PhysicsJoltSdk::ShapeInfo) >= 36);
static_assert(static_cast<unsigned int>(PhysicsJoltSdk::ShapeKind::BoatRim) == 9);
static_assert(offsetof(PhysicsJoltSdk::BodyInfo, collision_flags) > 0);
static_assert(sizeof(PhysicsJoltSdk::ConstraintInfo) == 24);
static_assert(offsetof(PhysicsJoltSdk::MeshInfo, scaling) > 0);
static_assert(sizeof(dst::HWBuffer) == 24);
static_assert(offsetof(dst::HWBuffer, usageType) == 20);
static_assert(offsetof(dst::RakNet::Replica3, networkID) == 8);
static_assert(static_cast<unsigned int>(dst::eUsageType::STATIC_DRAW) == 9);
static_assert(static_cast<unsigned int>(dst::eUsageType::STREAM_DRAW) == 10);
static_assert(static_cast<unsigned int>(dst::eUsageType::DYNAMIC_DRAW) == 12);
static_assert(static_cast<unsigned int>(dst::eUsageType::STATIC_READ) == 17);
static_assert(static_cast<unsigned int>(dst::eUsageType::STREAM_READ) == 18);
static_assert(static_cast<unsigned int>(dst::eUsageType::DYNAMIC_READ) == 20);
static_assert(static_cast<unsigned int>(dst::eUsageType::STATIC_COPY) == 33);
static_assert(static_cast<unsigned int>(dst::eUsageType::STREAM_COPY) == 34);
static_assert(static_cast<unsigned int>(dst::eUsageType::DYNAMIC_COPY) == 36);
// Cross-checked generated headers are built on the Linux host, so the
// contract target macro selects the platform binding layout under test.
#if defined(_WIN32) || defined(DS_NATIVE_SDK_CONTRACT_WIN)
static_assert(offsetof(dst::cEntity, worldPosX) == 0x200);
static_assert(offsetof(dst::cEntity, worldPosY) == 0x204);
static_assert(offsetof(dst::cEntity, worldPosZ) == 0x208);
#elif defined(__linux__) && !defined(DS_NATIVE_SDK_CONTRACT_IMAC)
static_assert(offsetof(dst::cEntity, worldPosX) == 0x1e8);
static_assert(offsetof(dst::cEntity, worldPosY) == 0x1ec);
static_assert(offsetof(dst::cEntity, worldPosZ) == 0x1f0);
#endif
} // namespace
