#include "SimLagCompSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "SimLagCompSdkDigest.hpp"

DS_PROVIDER_MODULE_2("sdk.sim_lagcomp", "1.0.0",
                     "SimLagCompSdk", DS_SIM_LAG_COMP_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

class SimLagCompImpl final : public SimLagCompSdk::ISimLagComp {
public:
    void *UnwrapEntity(void *userdata) const override {
        if (!userdata) return nullptr;
        auto *proxy = *reinterpret_cast<dst::EntityLuaProxy **>(userdata);
        if (!proxy) return nullptr;
        return proxy->entity;
    }
    void ReadWorldPos(const void *entity, float *x, float *y, float *z) const override {
        const auto *ent = static_cast<const dst::cEntity *>(entity);
        if (!ent) return;
        if (x) *x = ent->worldPosX;
        if (y) *y = ent->worldPosY;
        if (z) *z = ent->worldPosZ;
    }
    void WriteWorldPos(void *entity, float x, float y, float z) const override {
        auto *ent = static_cast<dst::cEntity *>(entity);
        if (!ent) return;
        ent->worldPosX = x;
        ent->worldPosY = y;
        ent->worldPosZ = z;
    }
    void WriteWorldPosXZ(void *entity, float x, float z) const override {
        auto *ent = static_cast<dst::cEntity *>(entity);
        if (!ent) return;
        ent->worldPosX = x;
        ent->worldPosZ = z;
    }
};

} // namespace

SimLagCompSdk::ISimLagComp *SimLagCompSdk::GetSimLagComp() {
    static SimLagCompImpl impl;
    return &impl;
}
