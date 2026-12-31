#include "NetworkSimSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "NetworkSimSdkDigest.hpp"

#include <cstddef>
#include <cstdlib>
#include <cstring>

DS_PROVIDER_MODULE_2("sdk.network_sim", "1.0.0",
                     "NetworkSimSdk", DS_NETWORK_SIM_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

constexpr std::size_t kSystemAddressSize = 0x14;

class NetworkSimImpl final : public NetworkSimSdk::INetworkSim {
public:
    void *CloneSystemAddress(const void *source) const override {
        if (!source) return nullptr;
        void *copy = std::malloc(kSystemAddressSize);
        if (!copy) return nullptr;
        std::memcpy(copy, source, kSystemAddressSize);
        return copy;
    }
    void DestroySystemAddress(void *copy) const override {
        std::free(copy);
    }
    void *ReplaySystemAddress(void *copy) const override {
        return copy;
    }
    unsigned int SystemAddressSize() const override {
        return static_cast<unsigned int>(kSystemAddressSize);
    }
};

} // namespace

NetworkSimSdk::INetworkSim *NetworkSimSdk::GetNetworkSim() {
    static NetworkSimImpl impl;
    return &impl;
}
