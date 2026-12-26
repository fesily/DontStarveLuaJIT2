// ClientPingHook.cpp — per-client RTT probe for network.stats.
//
// The SDK provider owns the anchor, the update-layout decoder and the userid /
// ring readers. This business plugin owns only the Gum invocation listener,
// the 64-slot client table and the lookup export.
#include "ClientPingHook.hpp"

#include "NetworkStatsSdk.hpp"
#include "config/InjectorHostConfig.hpp"
#include "util/frida_gum_interceptor.hpp"

#include <frida-gum.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace ds::net_stats {

namespace {

struct ClientEntry {
    char userid[64]{};
    int32_t ping_ms = -1;
    bool used = false;
    bool announced = false;
};

struct State {
    bool installed = false;
    std::atomic<bool> disabled{true};
    uintptr_t anchor = 0;
};

State g_state;
std::mutex g_mu;

ClientEntry g_entries[kClientPingMaxClients];
std::string g_reason;
bool g_table_full_reported = false;
bool g_userid_failure_reported = false;

ClientEntry *find_by_userid_locked(const char *userid) {
    for (auto &e : g_entries) {
        if (e.used && std::strcmp(e.userid, userid) == 0) return &e;
    }
    return nullptr;
}

ClientEntry *upsert_locked(const char *userid) {
    if (ClientEntry *e = find_by_userid_locked(userid)) return e;
    for (auto &e : g_entries) {
        if (!e.used) {
            e = ClientEntry{};
            std::memcpy(e.userid, userid, sizeof(e.userid));
            e.used = true;
            return &e;
        }
    }
    if (!g_table_full_reported) {
        g_table_full_reported = true;
        std::fprintf(stderr, "[net.stats] client table full (%zu) — dropping new clients\n",
                     kClientPingMaxClients);
    }
    return nullptr;
}

void announce_locked(ClientEntry &e) {
    if (e.ping_ms < 0 || e.announced) return;
    e.announced = true;
    std::fprintf(stderr, "[net.stats] client=%s ping=%dms\n", e.userid, e.ping_ms);
}

struct InvocationSlot {
    gpointer obj = nullptr;
    ClientEntry *entry = nullptr;
};

void on_enter_cb(GumInvocationContext *ctx, gpointer) {
    auto *slot = static_cast<InvocationSlot *>(
        gum_invocation_context_get_listener_invocation_data(ctx, sizeof(InvocationSlot)));
    gpointer obj = gum_invocation_context_get_nth_argument(ctx, 0);
    if (slot) {
        slot->obj = obj;
        slot->entry = nullptr;
    }
    auto *sdk = NetworkStatsSdk::GetNetworkStats();
    if (!slot || !obj || !sdk || g_state.disabled.load(std::memory_order_relaxed)) return;

    char userid[64] = {};
    if (!sdk->ReadUserId(obj, userid, sizeof(userid))) {
        if (!g_userid_failure_reported) {
            g_userid_failure_reported = true;
            std::fprintf(stderr, "[net.stats] userid read failed — client skipped until readable\n");
        }
        return;
    }
    std::lock_guard lock(g_mu);
    slot->entry = upsert_locked(userid);
}

void on_leave_cb(GumInvocationContext *ctx, gpointer) {
    auto *slot = static_cast<InvocationSlot *>(
        gum_invocation_context_get_listener_invocation_data(ctx, sizeof(InvocationSlot)));
    auto *sdk = NetworkStatsSdk::GetNetworkStats();
    if (!slot || !slot->entry || !slot->obj || !sdk ||
        g_state.disabled.load(std::memory_order_relaxed))
        return;
    const int rtt = sdk->ReadRttMs(slot->obj);
    std::lock_guard lock(g_mu);
    slot->entry->ping_ms = rtt;
    announce_locked(*slot->entry);
}

} // namespace

bool install() {
    if (g_state.installed) return !g_state.disabled.load();
    g_state.installed = true;

    auto set_disabled = [](std::string reason) {
        {
            std::lock_guard lock(g_mu);
            g_reason = std::move(reason);
        }
        g_state.disabled.store(true);
    };

    auto *sdk = NetworkStatsSdk::GetNetworkStats();
    if (!sdk) {
        set_disabled("network stats SDK unavailable");
        return false;
    }
    const uintptr_t anchor = sdk->UpdateNetStatsAddress();
    if (!anchor) {
        std::fprintf(stderr, "[net.stats] anchor/decode unavailable — disabled\n");
        spdlog::error("[net.stats] anchor/decode unavailable — disabled");
        set_disabled("anchor or decode failed");
        return false;
    }
    g_state.anchor = anchor;

    auto *interceptor = InjectorCtx::instance() ? InjectorCtx::instance()->GetGumInterceptor() : nullptr;
    if (!interceptor) {
        set_disabled("gum interceptor unavailable");
        return false;
    }
    GumInvocationListener *listener = gum_make_call_listener(on_enter_cb, on_leave_cb, nullptr, nullptr);
    if (!listener) {
        set_disabled("listener allocation failed");
        return false;
    }
    const auto rc = ds::gum::attach(interceptor, reinterpret_cast<gpointer>(anchor), listener, nullptr);
    if (rc != GUM_ATTACH_OK) {
        std::fprintf(stderr, "[net.stats] attach failed (rc=%d) at 0x%llx — disabled\n",
                     static_cast<int>(rc), static_cast<unsigned long long>(anchor));
        spdlog::error("[net.stats] attach failed (rc={}) at 0x{:x} — disabled", static_cast<int>(rc), anchor);
        set_disabled("attach failed");
        return false;
    }
    g_state.disabled.store(false);
    std::fprintf(stderr, "[net.stats] anchor=0x%llx\n", static_cast<unsigned long long>(anchor));
    return true;
}

int32_t client_ping_lookup(const char *userid) {
    if (!userid || userid[0] == '\0') return -1;
    std::lock_guard lock(g_mu);
    const ClientEntry *e = find_by_userid_locked(userid);
    return e ? e->ping_ms : -1;
}

} // namespace ds::net_stats
