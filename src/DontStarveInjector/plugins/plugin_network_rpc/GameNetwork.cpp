#include "core/PluginServices.hpp"
#include "core/PluginSdkInvoke.hpp"
#include "gum_plugin_export.hpp"
#include "GameNetwork.hpp"
#include "frida-gum.h"
#include "util/frida_gum_interceptor.hpp"
#include "config/InjectorHostConfig.hpp"
#include "NetworkRpcSignatures.hpp"
#include "core/SignatureResolveApi.hpp"
#include <disasm.h>
#include <spdlog/spdlog.h>
#include <plf_hive.h>
#include <slikenet/RPC4Plugin.h>
#include <slikenet/ReplicaManager3.h>
#include <optional>
#include <memory_resource>
#include <cstdlib>
struct EntityNetWorkExtension {
    static constexpr auto vtb_length = 41;
    static constexpr auto vtb_guard = 8;
    int64_t hooked_vtb[vtb_length + vtb_guard];
    struct EntityNetWorkExtensionVal {
        char channel;
    } extension_val;
    static constexpr auto vtb_offset = 0x20;// offset of vtb in network object
    constexpr static auto LuaUdataTypeName = "Network";
    constexpr static auto RakNetChannelCount = 32 - 1;// 0 is reserved for default channel, so we use 1-32 for channels
    static void *get_vtb(void *network) {
#ifdef _WIN32
        // get vtb from network obj
        return *(void **) ((uintptr_t) network + vtb_offset);
#elif defined(__linux__)
        return nullptr;
#else
        return nullptr;
#endif
    }
    static void *get_vtb_replica3(void *replica3) {
#ifdef _WIN32
        // get vtb from network obj
        return *(void **) ((uintptr_t) replica3);
#elif defined(__linux__)
        return nullptr;
#else
        return nullptr;
#endif
    }
    static void set_vtb(void *network, void *vtb) {
#ifdef _WIN32
        // set vtb to network obj
        *(void **) ((uintptr_t) network + vtb_offset) = vtb;
#else
#endif
    }
    static void set_vtb_replica3(void *replica3, void *vtb) {
#ifdef _WIN32
        // set vtb to network obj
        *(void **) ((uintptr_t) replica3) = vtb;
#else
#endif
    }

    static void *original_network_vtb_ptr;

    static bool initialize_virtual_table(void *rip_insn_address) {
        auto insn = function_relocation::disasm::get_insn((void *) rip_insn_address, 32);

        auto vtb_ptr = (void *) function_relocation::read_operand_rip_mem(*insn, insn->detail->x86.operands[1]);
        if (!gum_memory_is_readable(vtb_ptr, vtb_length * sizeof(int64_t))) {
            spdlog::error("EntityNetWorkExtension: initialize_virtual_table failed, cNetworkVtb_ptr is not readable");
            return false;
        }

        auto ptr = (int64_t *) vtb_ptr;
        while (*ptr != 0) {
            GumPageProtection prot;
            gum_memory_query_protection((void *) *ptr, &prot);
            if (prot != GUM_PAGE_RX) {
                spdlog::error("EntityNetWorkExtension: initialize_virtual_table failed, function memory is not RX");
                return false;
            }
            ptr++;
        }
        if ((ptr - (int64_t *) vtb_ptr) != vtb_length) {
            spdlog::error("EntityNetWorkExtension: vtb length is not 24, got {}", ptr - (int64_t *) vtb_ptr);
            return false;
        }
        original_network_vtb_ptr = vtb_ptr;
        return true;
    }

    static EntityNetWorkExtension *getExtensionFromNetworkComponent(void *network) {
        auto network_vtb_ptr = (int64_t *) original_network_vtb_ptr;
        if (!network_vtb_ptr) {
            return nullptr;
        }
        auto current_vtb = (int64_t *) get_vtb(network);

        // check deconstructed ptr
        if (*network_vtb_ptr == *current_vtb) {
            return nullptr;
        }
        return reinterpret_cast<EntityNetWorkExtension *>(current_vtb);
    }
    static EntityNetWorkExtension *getExtensionFromReplica3(void *replica3) {
        auto network_vtb_ptr = (int64_t *) original_network_vtb_ptr;
        if (!network_vtb_ptr) {
            return nullptr;
        }
        auto current_vtb = (int64_t *) get_vtb_replica3(replica3);
        // check deconstructed ptr
        if (*network_vtb_ptr == *current_vtb) {
            return nullptr;
        }
        return reinterpret_cast<EntityNetWorkExtension *>(current_vtb);
    }
    //
    /* lua code
    function EntityNetWorkExtension.RegisterEntity(networkid, network)
        entity.networkentityexternsion = EntityNetWorkExtension.registerEntity(network, networkid)
    end
    */
    static EntityNetWorkExtensionVal *registerEntityNetworkComponent(void *networkcomponent, SLNet::NetworkID networkid) {
        auto replica3 = (SLNet::Replica3 *) ((uint64_t) networkcomponent + vtb_offset);
        return registerReplica3(replica3, networkid);
    }
    static EntityNetWorkExtensionVal *registerReplica3(SLNet::Replica3 *replica3, SLNet::NetworkID networkid = SLNet::UNASSIGNED_NETWORK_ID) {
        auto network_vtb_ptr = (int64_t *) original_network_vtb_ptr;
        if (!network_vtb_ptr) {
            spdlog::error("EntityNetWorkExtension: registerEntity failed, vtb failed");
            return 0;
        }
        auto current_vtb = (int64_t *) get_vtb_replica3(replica3);
        if (*network_vtb_ptr != *current_vtb) {
            return nullptr;
        }
        if (networkid != SLNet::UNASSIGNED_NETWORK_ID) {
            assert(replica3->GetNetworkID() == networkid);
        } else {
            networkid = replica3->GetNetworkID();
        }

        // hook network vtb

        auto userdata = getHive().emplace();

        memset(userdata->hooked_vtb, 0xCC, sizeof(userdata->hooked_vtb));
        memcpy(userdata->hooked_vtb, network_vtb_ptr, vtb_length * sizeof(int64_t));
        // replace vtb deconstructed ptr

        userdata->hooked_vtb[0] = (int64_t) +[](void *replica3, char a2) {
            auto vtb_ptr = (void **) original_network_vtb_ptr;
            auto userdata = EntityNetWorkExtension::getExtensionFromReplica3(replica3);
            getHive().erase(getHive().get_iterator(userdata));
            set_vtb_replica3(replica3, vtb_ptr);
            auto old_deconstructed_ptr = (void *(*) (void *, char) ) vtb_ptr[0];
            return old_deconstructed_ptr(replica3, a2);
        };

        // hash networkid to (1, RakNetChannelCount)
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
    auto networkComponentLuaProxy = *(int64_t ***) networkComponentLuaProxyPtr;
    if (!networkComponentLuaProxy) {
        spdlog::error("EntityNetWorkExtension: registerEntity failed, network is null");
        return 0;
    }
    return EntityNetWorkExtension::registerEntityNetworkComponent(*(networkComponentLuaProxy + 1), networkid);
}

// The entity-channel registration is Windows-only (see RegisterNetworkRpcHostServices): the
// cNetwork vtable mirror and every signature it needs exist for the MSVC build alone.
static constexpr bool network_rpc_entity_channel_supported() noexcept {
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

// Non-Windows stand-in for the entity-channel registration. Returning null marshals to Lua `nil`,
// and the Lua face never calls it (it gates on ctx.is_windows), so this only satisfies the
// manifest's provide count.
static EntityNetWorkExtension::EntityNetWorkExtensionVal *EntityChannelUnavailable(void *, int64_t) {
    return nullptr;
}

static_assert(sizeof(SLNet::RPC4) == 392);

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

namespace SLNet {
    struct SerializeParameters1 {
        /// Write your output for serialization here
        /// If nothing is written, the serialization will not occur
        /// Write to any or all of the NUM_OUTPUT_BITSTREAM_CHANNELS channels available. Channels can hold independent data
        SLNet::BitStream outputBitstream[1];

        /// Last bitstream we sent for this replica to this system.
        /// Read, but DO NOT MODIFY
        SLNet::BitStream *lastSentBitstream[1];

        /// Set to non-zero to transmit a timestamp with this message.
        /// Defaults to 0
        /// Use SLNet::GetTime() for this
        SLNet::Time messageTimestamp;

        /// Passed to RakPeerInterface::Send(). Defaults to ReplicaManager3::SetDefaultPacketPriority().
        /// Passed to RakPeerInterface::Send(). Defaults to ReplicaManager3::SetDefaultPacketReliability().
        /// Passed to RakPeerInterface::Send(). Defaults to ReplicaManager3::SetDefaultOrderingChannel().
        PRO pro[1];

        /// Passed to RakPeerInterface::Send().
        SLNet::Connection_RM3 *destinationConnection;

        /// For prior serializations this tick, for the same connection, how many bits have we written so far?
        /// Use this to limit how many objects you send to update per-tick if desired
        BitSize_t bitsWrittenSoFar;

        /// When this object was last serialized to the connection
        /// 0 means never
        SLNet::Time whenLastSerialized;

        /// Current time, in milliseconds.
        /// curTime - whenLastSerialized is how long it has been since this object was last sent
        SLNet::Time curTime;
    };

    /// \ingroup REPLICA_MANAGER_GROUP3
    struct DeserializeParameters1 {
        SLNet::BitStream serializationBitstream[1];
        bool bitstreamWrittenTo[1];
        SLNet::Time timeStamp;
        SLNet::Connection_RM3 *sourceConnection;
    };
}// namespace SLNet

NetworkRpcStart GameNetWorkHookRpc4() {
#ifdef _WIN32
    auto interceptor = InjectorCtx::instance()->GetGumInterceptor();
    // Definitions live in NetworkRpcSignatures.cpp; this function only installs
    // the probes. Each entry is resolved independently so one stale literal names
    // itself instead of short-circuiting the rest of the gates.
    ds::sig::ResolveReport rpc4_signal{};
    ds::sig::ResolveReport component_serialize{};
    ds::sig::ResolveReport ordered_streams{};
    ds::sig::ResolveReport component_ctor{};
    const auto resolve_unique = [](const char *name, ds::sig::ResolveReport &result) {
        if (ds::sig::host_resolve_hook(name, &result)) {
            return true;
        }
        spdlog::error("[network.rpc] required signature {} has {} matches: {}",
                      name, result.raw_hit_count, result.detail);
        return false;
    };
    const bool has_rpc4 = resolve_unique("network.rpc.rpc4_signal", rpc4_signal);
    const bool has_serialize = resolve_unique("network.rpc.component_serialize", component_serialize);
    const bool has_ordered_streams = resolve_unique("network.rpc.ordered_streams", ordered_streams);
    const bool has_component_ctor = resolve_unique("network.rpc.component_ctor", component_ctor);
    if (!(has_rpc4 && has_serialize && has_ordered_streams && has_component_ctor) ||
        !EntityNetWorkExtension::initialize_virtual_table((void *) component_ctor.target_va)) {
        return NetworkRpcStart::Failed;
    }

    auto reset_listener = gum_make_probe_listener(
        +[](GumInvocationContext *context, gpointer) { ResetNextRpcInfo(context); }, nullptr, nullptr);
    auto serialize_listener = gum_make_probe_listener(
        +[](GumInvocationContext *context, gpointer) {
            // TODO: check this entity is player entity 
            // rdi + 134 reliability
            // rdi + 135 channel
            auto sp = (SLNet::SerializeParameters1 *) context->cpu_context->rdi;

            // rsi -> cNetWorkComponent
            auto replica3 = (SLNet::Replica3 *) context->cpu_context->rsi;
            auto extension = EntityNetWorkExtension::getExtensionFromReplica3((void*)replica3);
            EntityNetWorkExtension::EntityNetWorkExtensionVal *entityNetworkExtensionVal;
            if (!extension) {
                entityNetworkExtensionVal = EntityNetWorkExtension::registerReplica3(replica3);
            } else {
                entityNetworkExtensionVal = &extension->extension_val;
            }
            if (entityNetworkExtensionVal) {
                assert(sp->pro->sendReceipt == 0);
                sp->pro->orderingChannel = entityNetworkExtensionVal->channel;
            }
        }, nullptr, nullptr);
    // gum_interceptor_attach() takes the listener as `transfer none`: the
    // interceptor stores a raw pointer and never refs it. Unref'ing here freed
    // the probe listener before the first invocation, so the first packets after
    // a client joined dispatched through freed memory (0xC0000005 inside gum).
    // Both listeners live for the process; the hooks are never uninstalled.
    const auto reset_result = ds::gum::attach(interceptor, (void *) rpc4_signal.target_va, reset_listener);
    if (reset_result != GUM_ATTACH_OK) {
        g_object_unref(reset_listener);
        g_object_unref(serialize_listener);
        spdlog::error("[network.rpc] RPC4::Signal hook attachment failed ({})", int(reset_result));
        return NetworkRpcStart::Failed;
    }
    const auto serialize_result =
        ds::gum::attach(interceptor, (void *) component_serialize.target_va, serialize_listener);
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

bool RegisterNetworkRpcHostServices(const ds_plugin_registration_v1 &registration) {
    // The signature and invoke trampoline both come from the C++ pointers, so the
    // exposed services match their real ABI (USERDATA/I64, VOID + OptI32 x3). A
    // non-lua_CFunction service cannot be exposed to Lua without that trampoline.
    //
    // `network.rpc.register_entity` needs the cNetwork vtable: its installer
    // (GameNetWorkHookRpc4) and all four signatures it resolves (rpc4_signal /
    // component_serialize / ordered_streams / component_ctor) are Windows-only, so
    // elsewhere it can never produce an extension. The service is still *provided* on every
    // platform -- the manifest declares it and the host requires an exact provide count -- but
    // it hands back null, and the Lua face gates its SpawnPrefab wrap on `ctx.is_windows`.
    auto register_entity = &DS_LUAJIT_EntityNetWorkExtension_Register;
    if (!network_rpc_entity_channel_supported()) {
        register_entity = &EntityChannelUnavailable;
    }
    return ds::plugin::sdk::provide(registration, "network.rpc.register_entity", register_entity) &&
           ds::plugin::sdk::provide(registration, "network.rpc.set_next_info",
                                    &DS_LUAJIT_SetNextRpcInfo_C);
}
}
