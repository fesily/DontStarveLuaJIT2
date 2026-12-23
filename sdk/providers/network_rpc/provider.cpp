#include "NetworkRpcSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "NetworkRpcSdkDigest.hpp"

#include <cstdint>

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
        return reinterpret_cast<unsigned long long>(&dst::RPC4::Signal);
#else
        return 0;
#endif
    }
    unsigned long long ComponentSerializeAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(&dst::NetworkComponent::Serialize);
#else
        return 0;
#endif
    }
    unsigned long long OrderedStreamsAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(&dst::ReliabilityLayer::InitializeVariables);
#else
        return 0;
#endif
    }
    unsigned long long ComponentCtorAddress() const override {
#ifdef _WIN32
        return reinterpret_cast<unsigned long long>(&dst::address_of(dst::symbols::NetworkComponentReplica3Ctor));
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

private:
#ifdef _WIN32
    static void *vtable() {
        static void *cached = nullptr;
        static bool tried = false;
        if (tried) return cached;
        tried = true;
        const auto address = reinterpret_cast<void *>(ComponentCtorAddress());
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
