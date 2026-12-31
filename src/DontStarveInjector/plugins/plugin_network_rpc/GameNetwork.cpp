#include "gum_plugin_export.hpp"
#include "GameNetwork.hpp"
#include "frida-gum.h"
#include "util/frida_gum_interceptor.hpp"
#include "config/InjectorHostConfig.hpp"
#include "NetworkRpcSdk.hpp"
#include <spdlog/spdlog.h>
#include <plf_hive.h>
#include <slikenet/RPC4Plugin.h>
#include <optional>
#include <memory_resource>
#include <cstdlib>
#include <atomic>

static NetworkRpcSdk::INetworkRpc *network_rpc_sdk() {
    return NetworkRpcSdk::GetNetworkRpc();
}

struct EntityNetWorkExtension {
    // Generic storage cap; the real vtable length comes from NetworkRpcSdk::VtableLength().
    static constexpr std::size_t kMaxVtableSlots = 64;
    int64_t hooked_vtb[kMaxVtableSlots];
    struct EntityNetWorkExtensionVal {
        char channel;
    } extension_val;
    constexpr static auto LuaUdataTypeName = "Network";
    static constexpr auto RakNetChannelCount = 32 - 1;// 0 is reserved for default channel, so we use 1-32 for channels
    static constexpr unsigned long long kUnassignedNetworkId = ~0ull;
    static void *get_vtb(void *network) {
        auto *sdk = network_rpc_sdk();
        return sdk ? sdk->GetComponentVtable(network) : nullptr;
    }
    static void *get_vtb_replica3(void *replica3) {
        auto *sdk = network_rpc_sdk();
        return sdk ? sdk->GetReplica3Vtable(replica3) : nullptr;
    }
    static void set_vtb(void *network, void *vtb) {
        if (auto *sdk = network_rpc_sdk()) sdk->SetComponentVtable(network, vtb);
    }
    static void set_vtb_replica3(void *replica3, void *vtb) {
        if (auto *sdk = network_rpc_sdk()) sdk->SetReplica3Vtable(replica3, vtb);
    }

    static void *original_network_vtb_ptr;

    static bool initialize_virtual_table() {
        auto *sdk = network_rpc_sdk();
        if (!sdk) return false;
        auto *ptr = sdk->OriginalNetworkVtable();
        if (!ptr) {
            spdlog::error("EntityNetWorkExtension: original vtable unavailable");
            return false;
        }
        const auto length = sdk->VtableLength();
        if (length == 0 || length > kMaxVtableSlots) {
            spdlog::error("EntityNetWorkExtension: invalid vtable length {}", length);
            return false;
        }
        original_network_vtb_ptr = ptr;
        return true;
    }

    static EntityNetWorkExtension *getExtensionFromNetworkComponent(void *network) {
        auto *sdk = network_rpc_sdk();
        if (!sdk || !original_network_vtb_ptr) {
            return nullptr;
        }
        auto *current_vtb = get_vtb(network);
        if (!current_vtb || !sdk->IsHookedVtable(current_vtb)) {
            return nullptr;
        }
        return reinterpret_cast<EntityNetWorkExtension *>(current_vtb);
    }
    static EntityNetWorkExtension *getExtensionFromReplica3(void *replica3) {
        auto *sdk = network_rpc_sdk();
        if (!sdk || !original_network_vtb_ptr) {
            return nullptr;
        }
        auto *current_vtb = get_vtb_replica3(replica3);
        if (!current_vtb || !sdk->IsHookedVtable(current_vtb)) {
            return nullptr;
        }
        return reinterpret_cast<EntityNetWorkExtension *>(current_vtb);
    }
    static EntityNetWorkExtensionVal *registerEntityNetworkComponent(void *networkcomponent,
                                                                     unsigned long long networkid) {
        auto *sdk = network_rpc_sdk();
        if (!sdk) return nullptr;
        auto *replica3 = sdk->Replica3Subobject(networkcomponent);
        return registerReplica3(replica3, networkid);
    }
    static EntityNetWorkExtensionVal *registerReplica3(
        void *replica3, unsigned long long networkid = kUnassignedNetworkId) {
        auto *sdk = network_rpc_sdk();
        auto network_vtb_ptr = (int64_t *) original_network_vtb_ptr;
        if (!sdk || !network_vtb_ptr) {
            spdlog::error("EntityNetWorkExtension: registerEntity failed, vtb failed");
            return 0;
        }
        const auto vtb_length = sdk->VtableLength();
        if (vtb_length == 0 || vtb_length > kMaxVtableSlots) return nullptr;
        auto *current_vtb = get_vtb_replica3(replica3);
        if (!current_vtb || sdk->IsHookedVtable(current_vtb)) {
            return nullptr;
        }
        const unsigned long long actual_network_id = sdk->Replica3NetworkId(replica3);
        if (networkid != kUnassignedNetworkId) {
            assert(actual_network_id == networkid);
        } else {
            networkid = actual_network_id;
        }

        auto userdata = getHive().emplace();

        memset(userdata->hooked_vtb, 0xCC, sizeof(userdata->hooked_vtb));
        memcpy(userdata->hooked_vtb, network_vtb_ptr, vtb_length * sizeof(int64_t));
        auto *original_dtor = sdk->DestructorVtableSlot(network_vtb_ptr);
        if (!original_dtor) return nullptr;
        sdk->SetDestructorVtableSlot(userdata->hooked_vtb, +[](void *replica3, char a2) {
            auto *sdk = network_rpc_sdk();
            auto *vtb_ptr = sdk ? sdk->OriginalNetworkVtable() : nullptr;
            auto *userdata = EntityNetWorkExtension::getExtensionFromReplica3(replica3);
            if (userdata) getHive().erase(getHive().get_iterator(userdata));
            set_vtb_replica3(replica3, vtb_ptr);
            auto *old_destructor = sdk ? sdk->DestructorVtableSlot(vtb_ptr) : nullptr;
            if (old_destructor)
                return reinterpret_cast<void (*)(void *, char)>(old_destructor)(replica3, a2);
        });

        userdata->extension_val.channel = (networkid % RakNetChannelCount) + 1;
        set_vtb_replica3(replica3, userdata->hooked_vtb);
        return &(userdata->extension_val);
    }

    static plf::hive<EntityNetWorkExtension> &getHive() {
        static plf::hive<EntityNetWorkExtension> entity_network_extension_hive;
        return entity_network_extension_hive;
    }
};

void *EntityNetWorkExtension::original_network_vtb_ptr = nullptr;

/*
export lua module EntityNetWorkExtension
*/
DONTSTARVEINJECTOR_GAME_API EntityNetWorkExtension::EntityNetWorkExtensionVal *DS_LUAJIT_EntityNetWorkExtension_Register(void *networkComponentLuaProxyPtr, int64_t networkid) {
    if (!networkComponentLuaProxyPtr) {
        spdlog::error("EntityNetWorkExtension: registerEntity failed, network is null");
        return 0;
    }
    auto *sdk = network_rpc_sdk();
    if (!sdk) return 0;
    auto *component = sdk->UnwrapNetworkComponentFromLuaProxy(networkComponentLuaProxyPtr);
    if (!component) {
        spdlog::error("EntityNetWorkExtension: registerEntity failed, network is null");
        return 0;
    }
    return EntityNetWorkExtension::registerEntityNetworkComponent(
        component, static_cast<unsigned long long>(networkid));
}

static std::optional<PacketPriority> next_packetPriority;
static std::optional<PacketReliability> next_reliability;
static std::optional<char> next_orderingChannel;

DONTSTARVEINJECTOR_GAME_API void DS_LUAJIT_SetNextRpcInfo(std::optional<PacketPriority> packetPriority, std::optional<PacketReliability> reliability, std::optional<char> orderingChannel) {
    next_packetPriority = std::move(packetPriority);
    next_reliability = std::move(reliability);
    next_orderingChannel = std::move(orderingChannel);
}

// C ABI for GiType::OptI32 x3 trampoline (null pointer = absent).
extern "C" void DS_LUAJIT_SetNextRpcInfo_C(const int *prio, const int *rel, const int *ch) {
    std::optional<PacketPriority> p;
    std::optional<PacketReliability> r;
    std::optional<char> c;
    if (prio) p = static_cast<PacketPriority>(*prio);
    if (rel) r = static_cast<PacketReliability>(*rel);
    if (ch) c = static_cast<char>(*ch);
    DS_LUAJIT_SetNextRpcInfo(std::move(p), std::move(r), std::move(c));
}

static void ResetNextRpcInfo(GumInvocationContext *context) {
    auto packetPriority = next_packetPriority;
    auto reliability = next_reliability;
    auto orderingChannel = next_orderingChannel;
    next_packetPriority.reset();
    next_reliability.reset();
    next_orderingChannel.reset();

    const auto old_prio = reinterpret_cast<intptr_t>(gum_invocation_context_get_nth_argument(context, 3));
    const auto old_rel = reinterpret_cast<intptr_t>(gum_invocation_context_get_nth_argument(context, 4));
    const auto old_ch = reinterpret_cast<intptr_t>(gum_invocation_context_get_nth_argument(context, 5));
    if (packetPriority && reliability) {
        static std::atomic<unsigned> s_logged{0};
        if (s_logged.fetch_add(1, std::memory_order_relaxed) < 16) {
            spdlog::info("[network.rpc] override applied priority {}->{} reliability {}->{} channel {}->{}",
                         static_cast<int>(old_prio), static_cast<int>(*packetPriority),
                         static_cast<int>(old_rel), static_cast<int>(*reliability),
                         static_cast<int>(old_ch & 0xff),
                         orderingChannel ? static_cast<int>(*orderingChannel) : -1);
        }
    }
    if (packetPriority) {
        gum_invocation_context_replace_nth_argument(context, 3, (gpointer) (size_t) *packetPriority);
    }
    if (reliability) {
        gum_invocation_context_replace_nth_argument(context, 4, (gpointer) (size_t) *reliability);
    }
    if (orderingChannel) {
        gum_invocation_context_replace_nth_argument(context, 5, (gpointer) (size_t) *orderingChannel);
    }
}


static void GameWatcherEntityNetwork(GumInterceptor *interceptor) {
}

NetworkRpcStart GameNetWorkHookRpc4() {
#ifdef _WIN32
    auto interceptor = InjectorCtx::instance()->GetGumInterceptor();
    auto *sdk = network_rpc_sdk();
    if (!sdk) return NetworkRpcStart::Failed;
    const auto rpc4_signal = sdk->Rpc4SignalAddress();
    const auto component_serialize = sdk->ComponentSerializeAddress();
    const auto ordered_streams = sdk->OrderedStreamsAddress();
    if (!rpc4_signal || !component_serialize || !ordered_streams ||
        !EntityNetWorkExtension::initialize_virtual_table()) {
        spdlog::error("[network.rpc] required SDK anchors unavailable");
        return NetworkRpcStart::Failed;
    }
    spdlog::info("[network.rpc] native hooks attached rpc4_signal=0x{:x} component_serialize=0x{:x} ordered_streams=0x{:x}",
                 static_cast<unsigned long long>(rpc4_signal),
                 static_cast<unsigned long long>(component_serialize),
                 static_cast<unsigned long long>(ordered_streams));

    auto reset_listener = gum_make_probe_listener(
        +[](GumInvocationContext *context, gpointer) { ResetNextRpcInfo(context); }, nullptr, nullptr);
    auto serialize_listener = gum_make_probe_listener(
        +[](GumInvocationContext *context, gpointer) {
            auto *sdk = network_rpc_sdk();
            if (!sdk) return;
            auto *sp = sdk->SerializeParametersFromContext(context->cpu_context);
            auto *replica3 = sdk->Replica3FromSerializeContext(context->cpu_context);
            if (!sp || !replica3) return;
            auto *extension = EntityNetWorkExtension::getExtensionFromReplica3(replica3);
            EntityNetWorkExtension::EntityNetWorkExtensionVal *entityNetworkExtensionVal;
            if (!extension) {
                entityNetworkExtensionVal = EntityNetWorkExtension::registerReplica3(replica3);
            } else {
                entityNetworkExtensionVal = &extension->extension_val;
            }
            if (entityNetworkExtensionVal) {
                assert(sdk->SerializeParametersSendReceipt(sp) == 0);
                sdk->SetSerializeParametersOrderingChannel(sp, entityNetworkExtensionVal->channel);
            }
        }, nullptr, nullptr);
    // gum_interceptor_attach() takes the listener as `transfer none`: the
    // interceptor stores a raw pointer and never refs it. Unref'ing here freed
    // the probe listener before the first invocation, so the first packets after
    // a client joined dispatched through freed memory (0xC0000005 inside gum).
    // Both listeners live for the process; the hooks are never uninstalled.
    const auto reset_result = ds::gum::attach(interceptor, reinterpret_cast<void *>(rpc4_signal), reset_listener);
    if (reset_result != GUM_ATTACH_OK) {
        g_object_unref(reset_listener);
        g_object_unref(serialize_listener);
        spdlog::error("[network.rpc] RPC4::Signal hook attachment failed ({})", int(reset_result));
        return NetworkRpcStart::Failed;
    }
    const auto serialize_result =
        ds::gum::attach(interceptor, reinterpret_cast<void *>(component_serialize), serialize_listener);
    if (serialize_result != GUM_ATTACH_OK) {
        g_object_unref(serialize_listener);
        spdlog::error("[network.rpc] entity serialization hook attachment failed ({}) after RPC4::Signal",
                      int(serialize_result));
        return NetworkRpcStart::FailedPartial;
    }
    return NetworkRpcStart::Started;
#else
    return NetworkRpcStart::Failed;
#endif
}
