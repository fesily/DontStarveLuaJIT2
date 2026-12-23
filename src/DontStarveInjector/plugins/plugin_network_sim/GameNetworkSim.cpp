#include "gum_plugin_export.hpp"
// GameNetworkSim.cpp
// Outbound network simulation (delay / jitter / loss) via hooking
// ReliabilityLayer::SendBitStream.
//
// Architecture:
//   - No threads (G1): DS_LUAJIT_net_sim_update() must be called each game tick
//   - Deep-copy BitStream data buffer, not pointer (G2)
//   - Reentrancy guard g_sim.is_releasing (G3)
//   - Queue capped at 2048 entries (G4)
//   - Outbound hook only (G5)
//   - All implementation guarded by #ifdef _WIN32 (G7)
//   - Hook installation is triggered lazily from the Lua-side netsim entry path
//
// Function anchors and call ABI shapes are owned by the generated DstSDK
// contract; this module contains only simulation business logic.

#include "config/InjectorHostConfig.hpp"
#include "DstSdk.hpp"
#include "NetSimStats.hpp"
#include "NetworkSimSdk.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <random>
#include <vector>
#include <deque>
#include <memory>
#include <unordered_set>
#include <algorithm>

#include <frida-gum.h>
#include "util/frida_gum_interceptor.hpp"
#include <spdlog/spdlog.h>

#ifdef _WIN32

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

// BitStream layout is owned by the generated DstSDK contract.
using FakeBitStream = dst::BitStream;

struct SystemAddressDeleter {
    void operator()(void *copy) const {
        if (!copy) return;
        if (auto *sdk = NetworkSimSdk::GetNetworkSim()) sdk->DestroySystemAddress(copy);
    }
};

struct QueuedPacket {
    void*                this_ptr;       // ReliabilityLayer* (connection tracking)
    void*                socket_ptr;     // RakNetSocket2* — kept as opaque pointer
    std::unique_ptr<void, SystemAddressDeleter> sys_addr; // SDK-owned SystemAddress copy
    std::vector<uint8_t> bitstream_data; // deep copy of BitStream data buffer
    int32_t              bits_used;      // numberOfBitsUsed from original BitStream
    void*                rnr;            // RakNetRandom* — opaque
    uint64_t             current_time;   // CCTimeType (uint64_t)
    uint64_t             release_at_ms;  // steady_clock ms when packet should fire
};

// ---------------------------------------------------------------------------
// SendBitStream function pointer type
// Win x64 calling convention:
//   rcx  = ReliabilityLayer* this
//   rdx  = RakNetSocket2*
//   r8   = SystemAddress& (SDK-owned opaque record passed by reference)
//   r9   = BitStream*
//   [rsp+0x28] = RakNetRandom*
//   [rsp+0x30] = CCTimeType (uint64_t)
// ---------------------------------------------------------------------------
using SendBitStream_t = void(__fastcall*)(
    void*     reliabilityLayer,   // rcx
    void*     socket,             // rdx
    void*     sysAddr,            // r8  (SystemAddress&)
    void*     bitStream,          // r9  (BitStream*)
    void*     rnr,                // stack [0x28]
    uint64_t  current_time        // stack [0x30]
);

// ReliabilityLayer destructor type (single-arg, takes this)
using ReliabilityLayerDtor_t = void(__fastcall*)(void* reliabilityLayer);

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------

static struct SimState {
    bool     enabled     = false;
    uint32_t delay_ms    = 0;
    uint32_t jitter_ms   = 0;
    uint32_t loss_pct    = 0;   // 0-100

    // Counters (reset on disable)
    uint64_t packets_total    = 0;
    uint64_t packets_delayed  = 0;
    uint64_t packets_dropped  = 0;
    uint64_t packets_released = 0;

    // Reentrancy guard: set while we are calling original_SendBitStream
    // from the update/flush path, so the hook itself is not re-entered.
    bool is_releasing = false;

    std::mt19937_64 rng{ std::random_device{}() };
} g_sim;

static std::deque<QueuedPacket>          g_queue;
static std::unordered_set<void*>         g_alive_instances;
static bool                              g_hooks_installed = false;
static NetSimStats                       g_stats_cache{};

static SendBitStream_t         original_SendBitStream   = nullptr;
static ReliabilityLayerDtor_t  original_ReliabilityLayerDtor = nullptr;

bool GameNetworkSimInstallHook(GumInterceptor* interceptor);

// ---------------------------------------------------------------------------
// Utility: monotonic millisecond timestamp
// ---------------------------------------------------------------------------
static uint64_t now_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count()
    );
}

// ---------------------------------------------------------------------------
// Flush a single queued packet — reconstructs fake BitStream and calls original.
// Caller must set g_sim.is_releasing = true before calling, and restore after.
// ---------------------------------------------------------------------------
static void flush_packet(const QueuedPacket& pkt) {
    if (g_alive_instances.count(pkt.this_ptr) == 0) {
        // Connection already destroyed — skip to avoid UAF
        return;
    }

    // Reconstruct a minimal fake BitStream on the stack
    FakeBitStream fbs;
    fbs.numberOfBitsUsed     = pkt.bits_used;
    fbs.numberOfBitsAllocated = pkt.bits_used;
    fbs.readOffset = 0;
    fbs.data = const_cast<uint8_t*>(pkt.bitstream_data.data());
    fbs.copyData = 0;

    auto *sdk = NetworkSimSdk::GetNetworkSim();
    if (!sdk) return;
    void *sys_addr_local = sdk->ReplaySystemAddress(pkt.sys_addr.get());

    original_SendBitStream(
        pkt.this_ptr,
        pkt.socket_ptr,
        sys_addr_local,
        static_cast<void*>(&fbs),
        pkt.rnr,
        pkt.current_time
    );

    ++g_sim.packets_released;
}

// ---------------------------------------------------------------------------
// Hook: ReliabilityLayer destructor — lifecycle tracking
// ---------------------------------------------------------------------------
static void __fastcall hooked_ReliabilityLayerDtor(void* self) {
    g_alive_instances.erase(self);
    // Purge queued packets for this instance to avoid stale-ptr access
    g_queue.erase(
        std::remove_if(g_queue.begin(), g_queue.end(),
            [self](const QueuedPacket& p) { return p.this_ptr == self; }),
        g_queue.end());
    if (original_ReliabilityLayerDtor) {
        original_ReliabilityLayerDtor(self);
    }
}

// ---------------------------------------------------------------------------
// Hook: ReliabilityLayer::SendBitStream
// ---------------------------------------------------------------------------
static void __fastcall hooked_SendBitStream(
    void*    self,
    void*    socket,
    void*    sysAddr,
    void*    bitStream,
    void*    rnr,
    uint64_t current_time)
{
    // G3: passthrough immediately if sim disabled or we are already releasing
    if (!g_sim.enabled || g_sim.is_releasing) {
        original_SendBitStream(self, socket, sysAddr, bitStream, rnr, current_time);
        return;
    }
    auto *sdk = NetworkSimSdk::GetNetworkSim();
    if (!sdk) {
        original_SendBitStream(self, socket, sysAddr, bitStream, rnr, current_time);
        return;
    }

    // MH7: track this connection
    g_alive_instances.insert(self);

    // Count total outbound packets
    ++g_sim.packets_total;

    // Loss check
    if (g_sim.loss_pct > 0) {
        std::uniform_int_distribution<int> loss_dist(0, 99);
        if (loss_dist(g_sim.rng) < static_cast<int>(g_sim.loss_pct)) {
            ++g_sim.packets_dropped;
            return; // drop the packet
        }
    }

    // If no delay configured, send immediately (pass-through)
    if (g_sim.delay_ms == 0 && g_sim.jitter_ms == 0) {
        original_SendBitStream(self, socket, sysAddr, bitStream, rnr, current_time);
        return;
    }

    // Deep-copy BitStream data buffer (G2)
    const auto* source_bitstream = reinterpret_cast<const FakeBitStream*>(bitStream);
    const int32_t bits_used = static_cast<int32_t>(source_bitstream->numberOfBitsUsed);
    const uint8_t* src_data = source_bitstream->data;
    const int byte_count    = (bits_used > 0) ? ((bits_used + 7) / 8) : 0;

    std::vector<uint8_t> bs_copy;
    if (byte_count > 0 && src_data != nullptr) {
        bs_copy.resize(static_cast<size_t>(byte_count));
        std::memcpy(bs_copy.data(), src_data, static_cast<size_t>(byte_count));
    }

    // Deep-copy the current send-path SystemAddress record through the SDK.
    void *sa_copy = sdk->CloneSystemAddress(sysAddr);
    if (!sa_copy) {
        original_SendBitStream(self, socket, sysAddr, bitStream, rnr, current_time);
        return;
    }

    // Calculate release time with jitter
    const uint64_t base_delay = static_cast<uint64_t>(g_sim.delay_ms);
    uint64_t total_delay = base_delay;
    if (g_sim.jitter_ms > 0) {
        std::uniform_int_distribution<int64_t> jitter_dist(
            -static_cast<int64_t>(g_sim.jitter_ms),
            static_cast<int64_t>(g_sim.jitter_ms));
        const int64_t j = jitter_dist(g_sim.rng);
        const int64_t result = static_cast<int64_t>(base_delay) + j;
        total_delay = (result > 0) ? static_cast<uint64_t>(result) : 0;
    }
    const uint64_t release_at = now_ms() + total_delay;

    // G4: Queue cap — evict oldest if at limit
    if (g_queue.size() >= 2048) {
        g_queue.pop_front();
        ++g_sim.packets_dropped;
    }

    // Enqueue
    QueuedPacket pkt;
    pkt.this_ptr      = self;
    pkt.socket_ptr    = socket;
    pkt.sys_addr.reset(sa_copy);
    pkt.bitstream_data = std::move(bs_copy);
    pkt.bits_used     = bits_used;
    pkt.rnr           = rnr;
    pkt.current_time  = current_time;
    pkt.release_at_ms = release_at;
    g_queue.push_back(std::move(pkt));

    ++g_sim.packets_delayed;
}

// ---------------------------------------------------------------------------
// Exported API
// ---------------------------------------------------------------------------

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_net_sim_enable(bool enable) {
    if (enable && !g_hooks_installed) {
        auto* ctx = InjectorCtx::instance();
        if (ctx == nullptr) {
            spdlog::warn("[NetSim] InjectorCtx unavailable — enable skipped");
            return;
        }

        auto* interceptor = ctx->GetGumInterceptor();
        if (interceptor == nullptr) {
            spdlog::warn("[NetSim] GumInterceptor unavailable — enable skipped");
            return;
        }

        if (!GameNetworkSimInstallHook(interceptor)) {
            return;
        }
        g_hooks_installed = true;
    }

    if (g_sim.enabled == enable) return;

    if (!enable && !g_queue.empty()) {
        // Flush all queued packets immediately on disable
        g_sim.is_releasing = true;
        for (const auto& pkt : g_queue) {
            flush_packet(pkt);
        }
        g_queue.clear();
        g_sim.is_releasing = false;
    }

    g_sim.enabled = enable;

    // Reset counters when toggling
    g_sim.packets_total    = 0;
    g_sim.packets_delayed  = 0;
    g_sim.packets_dropped  = 0;
    g_sim.packets_released = 0;
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_net_sim_set(
    uint32_t delay_ms,
    uint32_t jitter_ms,
    uint32_t loss_pct)
{
    g_sim.delay_ms  = delay_ms;
    g_sim.jitter_ms = jitter_ms;
    g_sim.loss_pct  = (loss_pct > 100u) ? 100u : loss_pct;
}

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_net_sim_update() {
    if (!g_sim.enabled || g_queue.empty()) return;

    const uint64_t now = now_ms();

    g_sim.is_releasing = true;

    auto it = g_queue.begin();
    while (it != g_queue.end()) {
        if (it->release_at_ms <= now) {
            flush_packet(*it);
            it = g_queue.erase(it);
        } else {
            ++it;
        }
    }

    g_sim.is_releasing = false;
}

DONTSTARVEINJECTOR_GAME_API const NetSimStats* DS_LUAJIT_net_sim_get_stats() {
    g_stats_cache.enabled          = g_sim.enabled;
    g_stats_cache.delay_ms         = g_sim.delay_ms;
    g_stats_cache.jitter_ms        = g_sim.jitter_ms;
    g_stats_cache.loss_pct         = g_sim.loss_pct;
    g_stats_cache.packets_total    = g_sim.packets_total;
    g_stats_cache.packets_delayed  = g_sim.packets_delayed;
    g_stats_cache.packets_dropped  = g_sim.packets_dropped;
    g_stats_cache.packets_released = g_sim.packets_released;
    g_stats_cache.queue_depth      = static_cast<uint32_t>(g_queue.size());
    return &g_stats_cache;
}

// ---------------------------------------------------------------------------
// Hook installation
// ---------------------------------------------------------------------------

bool GameNetworkSimInstallHook(GumInterceptor* interceptor) {
    if (!NetworkSimSdk::GetNetworkSim()) {
        spdlog::error("[NetSim] NetworkSimSdk provider unavailable");
        return false;
    }
    // SendBitStream hook target from the generated DstSDK contract.
    const uintptr_t send_address =
        reinterpret_cast<uintptr_t>(dst::address_of(dst::symbols::ReliabilityLayer_SendBitStream));
    const bool has_send = send_address != 0;

    // ~ReliabilityLayer destructor hook target from the generated DstSDK contract.
    const uintptr_t dtor_address =
        reinterpret_cast<uintptr_t>(dst::address_of(dst::symbols::ReliabilityLayerDtor));
    const bool has_dtor = dtor_address != 0;
    if (!has_send || !has_dtor) {
        spdlog::error("[NetSim] required SDK anchors unavailable: send={}, dtor={}",
                      has_send, has_dtor);
        return false;
    }
    const auto send_result = ds::gum::replace(
        interceptor, reinterpret_cast<void *>(send_address),
        reinterpret_cast<void *>(&hooked_SendBitStream),
        reinterpret_cast<void **>(&original_SendBitStream));
    if (send_result != GUM_REPLACE_OK) {
        spdlog::error("[NetSim] failed to hook SendBitStream: {}", static_cast<int>(send_result));
        return false;
    }
    const auto dtor_result = ds::gum::replace(
        interceptor, reinterpret_cast<void *>(dtor_address),
        reinterpret_cast<void *>(&hooked_ReliabilityLayerDtor),
        reinterpret_cast<void **>(&original_ReliabilityLayerDtor));
    if (dtor_result != GUM_REPLACE_OK) {
        std::fprintf(stderr, "[NetSim] fatal: destructor hook failed after SendBitStream: %d\n",
                     static_cast<int>(dtor_result));
        std::exit(EXIT_FAILURE);
    }
    return true;
}

#endif // _WIN32
