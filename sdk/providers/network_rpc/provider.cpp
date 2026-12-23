#include "NetworkRpcSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "NetworkRpcSdkDigest.hpp"

#include <cstdint>
#include <cstddef>
#include <cstring>

#ifdef _WIN32
#  include "disasm.h"
#  include "ctx.hpp"
#  include <frida-gum.h>
#endif

DS_PROVIDER_MODULE_2("sdk.network_rpc", "1.0.0",
                     "NetworkRpcSdk", DS_NETWORK_RPC_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

class NetworkRpcImpl final : public NetworkRpcSdk::INetworkRpc {
public:
    unsigned long long Rpc4SignalAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::RPC4_Signal));
#else
        return 0;
#endif
    }
    unsigned long long ComponentSerializeAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(
            dst::address_of(dst::symbols::NetworkComponent_Serialize));
#else
        return 0;
#endif
    }
    unsigned long long OrderedStreamsAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(
            dst::address_of(dst::symbols::ReliabilityLayer_InitializeVariables));
#else
        return 0;
#endif
    }
    unsigned long long ComponentCtorAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(
            dst::address_of(dst::symbols::NetworkComponentReplica3Ctor));
#else
        return 0;
#endif
    }
    void *OriginalNetworkVtable() const override {
#ifdef _WIN32
        return vtable();
#else
        return nullptr;
#endif
    }
    bool IsHookedVtable(const void *currentVtable) const override {
        const auto *original = OriginalNetworkVtable();
        return original && currentVtable && currentVtable != original;
    }
    void *Replica3Subobject(void *component) const override {
#ifdef _WIN32
        if (!component) return nullptr;
        return reinterpret_cast<void *>(&static_cast<dst::NetworkComponent *>(component)->vtablePtr);
#else
        (void)component;
        return nullptr;
#endif
    }
    unsigned int VtableLength() const override { return 41; }
    void *GetComponentVtable(const void *component) const override {
#ifdef _WIN32
        if (!component) return nullptr;
        return reinterpret_cast<void *>(static_cast<const dst::NetworkComponent *>(component)->vtablePtr);
#else
        (void)component;
        return nullptr;
#endif
    }
    void SetComponentVtable(void *component, void *vtable_ptr) const override {
#ifdef _WIN32
        if (!component) return;
        static_cast<dst::NetworkComponent *>(component)->vtablePtr =
            reinterpret_cast<unsigned long long>(vtable_ptr);
#else
        (void)component;
        (void)vtable_ptr;
#endif
    }
    void *GetReplica3Vtable(const void *replica3) const override {
#ifdef _WIN32
        if (!replica3) return nullptr;
        return reinterpret_cast<void *>(static_cast<const dst::Replica3 *>(replica3)->vtablePtr);
#else
        (void)replica3;
        return nullptr;
#endif
    }
    void SetReplica3Vtable(void *replica3, void *vtable_ptr) const override {
#ifdef _WIN32
        if (!replica3) return;
        static_cast<dst::Replica3 *>(replica3)->vtablePtr =
            reinterpret_cast<unsigned long long>(vtable_ptr);
#else
        (void)replica3;
        (void)vtable_ptr;
#endif
    }
    void *UnwrapNetworkComponentFromLuaProxy(void *lua_proxy_ptr) const override {
        if (!lua_proxy_ptr) return nullptr;
        auto *proxy = *reinterpret_cast<void ***>(lua_proxy_ptr);
        if (!proxy) return nullptr;
        return *(proxy + 1);
    }
    void *SerializeParametersFromContext(const void *cpu_context) const override {
#ifdef _WIN32
        if (!cpu_context) return nullptr;
        const auto *context = static_cast<const GumCpuContext *>(cpu_context);
        // The configured anchor C7 87 34 01 00 00 03 00 00 00 is an in-function
        // probe writing SerializeParameters + 0x134 through RDI. At this probe
        // RDI holds SerializeParameters* and RSI holds Replica3*; the Windows
        // entry-argument helpers would read unrelated RCX/RDX values.
        return reinterpret_cast<void *>(context->rdi);
#else
        (void)cpu_context;
        return nullptr;
#endif
    }
    void *Replica3FromSerializeContext(const void *cpu_context) const override {
#ifdef _WIN32
        if (!cpu_context) return nullptr;
        const auto *context = static_cast<const GumCpuContext *>(cpu_context);
        return reinterpret_cast<void *>(context->rsi);
#else
        (void)cpu_context;
        return nullptr;
#endif
    }
    unsigned int SerializeParametersSendReceipt(const void *params) const override {
        if (!params) return 0;
        return static_cast<const SerializeParametersView *>(params)->pro[0].sendReceipt;
    }
    void SetSerializeParametersOrderingChannel(void *params, int channel) const override {
        if (!params) return;
        static_cast<SerializeParametersView *>(params)->pro[0].orderingChannel =
            static_cast<char>(channel);
    }
    unsigned long long Replica3NetworkId(const void *replica3) const override {
        if (!replica3) return 0;
        return static_cast<const dst::Replica3 *>(replica3)->networkID;
    }
    void *DestructorVtableSlot(const void *vtable) const override {
        if (!vtable) return nullptr;
        return reinterpret_cast<void *const *>(vtable)[0];
    }
    void SetDestructorVtableSlot(void *vtable,
                                 NetworkRpcSdk::Replica3Destructor function) const override {
        if (!vtable) return;
        reinterpret_cast<void **>(vtable)[0] = reinterpret_cast<void *>(function);
    }

private:
    struct SerializeProView {
        std::int32_t priority;
        std::int32_t reliability;
        char orderingChannel;
        std::uint8_t pad[3];
        std::uint32_t sendReceipt;
    };
    struct SerializeParametersView {
        dst::BitStream outputBitstream[1];
        void *lastSentBitstream[1];
        std::uint64_t messageTimestamp;
        SerializeProView pro[1];
        void *destinationConnection;
        std::uint64_t bitsWrittenSoFar;
        std::uint64_t whenLastSerialized;
        std::uint64_t curTime;
    };
    static_assert(sizeof(SerializeProView) == 16);
    static_assert(offsetof(SerializeParametersView, pro) == 304);
    static_assert(offsetof(SerializeParametersView, bitsWrittenSoFar) == 328);
#ifdef _WIN32
    static void *vtable() {
        static void *cached = nullptr;
        static bool tried = false;
        if (tried) return cached;
        tried = true;
        const auto address = const_cast<void *>(
            dst::address_of(dst::symbols::NetworkComponentReplica3Ctor));
        if (!address || !function_relocation::init_ctx()) return nullptr;
        auto insn = function_relocation::disasm::get_insn(address, 32);
        if (!insn || insn->detail->x86.op_count < 2) return nullptr;
        auto *ptr = reinterpret_cast<void *>(
            function_relocation::read_operand_rip_mem(*insn, insn->detail->x86.operands[1]));
        if (!ptr || !gum_memory_is_readable(ptr, 41 * sizeof(std::uintptr_t))) return nullptr;
        const auto *entries = reinterpret_cast<const std::uintptr_t *>(ptr);
        std::size_t count = 0;
        while (count < 128 && entries[count] != 0) ++count;
        if (count != 41) return nullptr;
        cached = ptr;
        return cached;
    }
#endif
};

} // namespace

NetworkRpcSdk::INetworkRpc *NetworkRpcSdk::GetNetworkRpc() {
    static NetworkRpcImpl impl;
    return &impl;
}
