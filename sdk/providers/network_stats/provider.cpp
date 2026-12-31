#include "NetworkStatsSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "NetworkStatsSdkDigest.hpp"

#include "ClientPingDecode.hpp"
#include "ctx.hpp"
#include <frida-gum.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>

DS_PROVIDER_MODULE_2("sdk.network_stats", "1.0.0",
                     "NetworkStatsSdk", DS_NETWORK_STATS_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

constexpr std::uint32_t kPingClampMax = 99999;

bool validate_userid(const char *data, std::uint64_t len, char *out, unsigned int capacity) {
    if (!data || !out || capacity < 2 || len == 0 || len + 1 > capacity || len > 63) return false;
    if (!gum_memory_is_readable(static_cast<gconstpointer>(data), static_cast<gsize>(len) + 1)) return false;
    for (std::uint64_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c < 0x20 || c > 0x7E) return false;
    }
    if (data[len] != '\0') return false;
    std::memcpy(out, data, static_cast<std::size_t>(len));
    out[len] = '\0';
    return true;
}

bool try_read_msvc_string(const std::uint8_t *s, char *out, unsigned int capacity) {
    std::uint64_t size = 0;
    std::uint64_t cap = 0;
    std::memcpy(&size, s + 0x10, sizeof(size));
    std::memcpy(&cap, s + 0x18, sizeof(cap));
    if (cap >= 16) {
        char *data = nullptr;
        std::memcpy(&data, s, sizeof(data));
        return data && validate_userid(data, size, out, capacity);
    }
    return validate_userid(reinterpret_cast<const char *>(s), size, out, capacity);
}

bool try_read_libcpp_string(const std::uint8_t *s, char *out, unsigned int capacity) {
    if ((s[0] & 1) != 0) {
        char *data = nullptr;
        std::uint64_t size = 0;
        std::memcpy(&data, s, sizeof(data));
        std::memcpy(&size, s + 8, sizeof(size));
        return data && validate_userid(data, size, out, capacity);
    }
    const std::uint64_t size = static_cast<std::uint64_t>(s[0] >> 1);
    return validate_userid(reinterpret_cast<const char *>(s) + 1, size, out, capacity);
}

bool try_read_userid(const std::uint8_t *listing, char *out, unsigned int capacity) {
#if defined(__linux__) && defined(__x86_64__)
    // DST Linux uses the libstdc++ C++11 ABI: data pointer, length, then
    // an inline 16-byte buffer or the heap allocation's capacity.
    for (const auto off : {0, 8}) {
        const auto *s = listing + off;
        const char *data = nullptr;
        std::uint64_t size = 0;
        std::memcpy(&data, s, sizeof(data));
        std::memcpy(&size, s + 8, sizeof(size));
        if (data == reinterpret_cast<const char *>(s + 16)) {
            if (size > 15) continue;
        } else {
            std::uint64_t cap = 0;
            std::memcpy(&cap, s + 16, sizeof(cap));
            if (cap < 16 || cap < size) continue;
        }
        if (validate_userid(data, size, out, capacity)) return true;
    }
    return false;
#else
    struct Candidate { std::uint32_t off; bool msvc; };
    static constexpr Candidate kCandidates[] = {{0, true}, {0, false}, {8, true}, {8, false}};
    for (const auto &cand : kCandidates) {
        const auto *s = listing + cand.off;
        if (cand.msvc ? try_read_msvc_string(s, out, capacity) : try_read_libcpp_string(s, out, capacity))
            return true;
    }
    return false;
#endif
}

class NetworkStatsImpl final : public NetworkStatsSdk::INetworkStats {
public:
    unsigned long long UpdateNetStatsAddress() const override {
        if (!ensure_layout()) return 0;
        return reinterpret_cast<unsigned long long>(&dst::cNetworkClientObject2::UpdateNetStats);
    }

    int ReadUserId(const void *object, char *out, unsigned int capacity) const override {
        if (!object || !out || capacity < 2) return 0;
        if (!ensure_layout()) return 0;
        return try_read_userid(static_cast<const std::uint8_t *>(object) + layout_.listingOff,
                               out, capacity) ? 1 : 0;
    }

    int ReadRttMs(const void *object) const override {
        if (!object || !ensure_layout()) return -1;
        const auto *base = static_cast<const std::uint8_t *>(object);
        void *ring = nullptr;
        std::memcpy(&ring, base + layout_.ringPtrOff, sizeof(ring));
        if (!ring) return -1;
        const std::int8_t idx = *reinterpret_cast<const std::int8_t *>(base + layout_.indexOff);
        const std::uint32_t idx_u =
            (idx >= 0 && static_cast<std::uint32_t>(idx) < layout_.ringWindow)
                ? static_cast<std::uint32_t>(idx) : 0;
        std::uint32_t raw = 0;
        std::memcpy(&raw, static_cast<const std::uint8_t *>(ring) +
                             static_cast<std::size_t>(idx_u) * layout_.ringStride,
                    sizeof(raw));
        return raw >= kPingClampMax ? -1 : static_cast<int>(raw);
    }

private:
    bool ensure_layout() const {
        std::lock_guard lock(mu_);
        if (decoded_) return decode_ok_;
        decoded_ = true;
        if (!function_relocation::init_ctx()) return false;
        const auto anchor = reinterpret_cast<std::uintptr_t>(&dst::cNetworkClientObject2::UpdateNetStats);
        const auto decoded = ds::net_stats::decode_net_stats(anchor);
        if (decoded) {
            layout_ = *decoded;
            decode_ok_ = true;
        }
        return decode_ok_;
    }

    mutable std::mutex mu_;
    mutable bool decoded_ = false;
    mutable bool decode_ok_ = false;
    mutable ds::net_stats::NetStatsLayout layout_{};
};

} // namespace

NetworkStatsSdk::INetworkStats *NetworkStatsSdk::GetNetworkStats() {
    static NetworkStatsImpl impl;
    return &impl;
}
