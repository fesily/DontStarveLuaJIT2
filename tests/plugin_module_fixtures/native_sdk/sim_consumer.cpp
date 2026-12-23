// Business fixture that includes only the generated SimLagCompSdk provider
// header. The provider .so is discovered by PluginHost/NativeModuleHost from
// the <mod>/sdk directory and linked on demand; this module never dlopens it.
#include "SimLagCompSdk.hpp"
#include "NativeModule.hpp"

NATIVE_SDK_MODULE("sim.consumer", "1.0.0");

extern "C" int sim_consumer_probe() {
    auto *sdk = SimLagCompSdk::GetSimLagComp();
    if (!sdk) return -1;
    alignas(8) unsigned char storage[512] = {};
    sdk->WriteWorldPos(storage, 1.5f, 2.5f, 3.5f);
    float x = 0, y = 0, z = 0;
    sdk->ReadWorldPos(storage, &x, &y, &z);
    if (x != 1.5f || y != 2.5f || z != 3.5f) return -2;
    sdk->WriteWorldPosXZ(storage, 4.0f, 6.0f);
    sdk->ReadWorldPos(storage, &x, &y, &z);
    if (x != 4.0f || y != 2.5f || z != 6.0f) return -3;
    return 0;
}
