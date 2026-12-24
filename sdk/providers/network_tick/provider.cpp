#include "NetworkTickSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "NetworkTickSdkDigest.hpp"

#include <algorithm>
#include <array>
#include <cstdio>

#ifdef _WIN32
#  include <frida-gum.h>
#endif

DS_PROVIDER_MODULE_2("sdk.network_tick", "1.0.0",
                     "NetworkTickSdk", DS_NETWORK_TICK_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {
#ifdef _WIN32
template <typename T>
void protect_memory_writer(T *addr, T val) {
    GumPageProtection prot;
    gum_memory_query_protection(addr, &prot);
    gum_mprotect(addr, sizeof(T), prot | GUM_PAGE_WRITE);
    *addr = val;
    gum_mprotect(addr, sizeof(T), prot);
}
#endif

class NetworkTickImpl final : public NetworkTickSdk::INetworkTick {
public:
    int Replace(char upload_tick, char download_tick, bool host_is_client) override {
#ifdef _WIN32
        if (!upload_tick) upload_tick = 10;
        if (!download_tick && !upload_tick) download_tick = 15;
        static struct Context {
            char *upload = nullptr;
            char *uploadtime = nullptr;
            char *download = nullptr;
        } ctx{};
        static const bool ready = [] {
            const auto reset = reinterpret_cast<char *>(&dst::NetworkTick::reset_value);
            const auto tick = reinterpret_cast<char *>(&dst::NetworkTick::client_tick_time);
            const auto fps = reinterpret_cast<char *>(&dst::NetworkTick::update_fps);
            if (!reset || !tick || !fps) return false;
            auto *window = reinterpret_cast<std::array<char, 3> *>(fps + 6);
            protect_memory_writer(window, std::array<char, 3>{char(0x90), char(0x90), char(0xEB)});
            ctx.download = reset;
            ctx.uploadtime = tick;
            ctx.upload = fps + 2;
            return true;
        }();
        if (!ready) {
            std::fprintf(stderr, "[network.tick] prepare failed: anchors unavailable\n");
            std::fflush(stderr);
            return 0;
        }
        if (!host_is_client) download_tick = upload_tick;
        upload_tick = std::min<char>(120, upload_tick);
        protect_memory_writer(ctx.upload, upload_tick);
        protect_memory_writer(ctx.uploadtime, static_cast<char>(static_cast<int>(1000.0 / upload_tick)));
        download_tick = std::min<char>(120, download_tick);
        protect_memory_writer(ctx.download, download_tick);
        std::fprintf(stderr,
                     "[network.tick] patched host=%s upload=%d uploadtime=%d download=%d upload_addr=%p uploadtime_addr=%p download_addr=%p\n",
                     host_is_client ? "client" : "server",
                     static_cast<int>(*ctx.upload),
                     static_cast<int>(*ctx.uploadtime),
                     static_cast<int>(*ctx.download),
                     static_cast<const void*>(ctx.upload),
                     static_cast<const void*>(ctx.uploadtime),
                     static_cast<const void*>(ctx.download));
        std::fflush(stderr);
        return 0;
#else
        (void)upload_tick;
        (void)download_tick;
        (void)host_is_client;
        return 0;
#endif
    }
};

} // namespace

NetworkTickSdk::INetworkTick *NetworkTickSdk::GetNetworkTick() {
    static NetworkTickImpl impl;
    return &impl;
}
