#include "PhysicsJoltSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "PhysicsJoltSdkDigest.hpp"

#include "Bridge.hpp"


DS_PROVIDER_MODULE_2("sdk.physics_jolt", "1.0.0",
                     "PhysicsJoltSdk", DS_PHYSICS_JOLT_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

void* resolve_step_anchor() {
    // Taking the address of the host-bound DstSDK import yields the real game
    // function address after NativeModuleHost links this provider. The binding
    // is a locate-only anchor; the placeholder declaration is never called.
    return reinterpret_cast<void*>(&dst::btDiscreteDynamicsWorld::stepSimulation);
}

void* resolve_refresh_anchor() {
    return reinterpret_cast<void*>(&dst::btPersistentManifold::refreshContactPoints);
}

} // namespace

PhysicsJoltSdk::IPhysicsJolt* PhysicsJoltSdk::GetPhysicsJolt() {
    // Immortal singleton: NativeModuleHost owns shutdown, and a static
    // destructor would run before Injector's ELF fini and invalidate sdk_.
    static physics_jolt::Bridge* bridge = [] {
        physics_jolt::Anchors anchors;
        anchors.step_simulation = resolve_step_anchor();
        anchors.refresh_contact_points = resolve_refresh_anchor();
        return new physics_jolt::Bridge(anchors);
    }();
    return bridge;
}
