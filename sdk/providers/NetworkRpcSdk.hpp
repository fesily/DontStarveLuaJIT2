#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_NETWORKRPCSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace NetworkRpcSdk {
    using Replica3Destructor = void (*)(void* replica3, char);
    struct INetworkRpc {
        virtual unsigned long long Rpc4SignalAddress() const = 0;
        virtual unsigned long long ComponentSerializeAddress() const = 0;
        virtual unsigned long long OrderedStreamsAddress() const = 0;
        virtual unsigned long long ComponentCtorAddress() const = 0;
        virtual void* OriginalNetworkVtable() const = 0;
        virtual bool IsHookedVtable(const void* currentVtable) const = 0;
        virtual void* Replica3Subobject(void* component) const = 0;
        virtual unsigned int VtableLength() const = 0;
        virtual void* GetComponentVtable(const void* component) const = 0;
        virtual void SetComponentVtable(void* component, void* vtable) const = 0;
        virtual void* GetReplica3Vtable(const void* replica3) const = 0;
        virtual void SetReplica3Vtable(void* replica3, void* vtable) const = 0;
        virtual void* UnwrapNetworkComponentFromLuaProxy(void* luaProxyPtr) const = 0;

        // Hook-context adapters: the provider owns the ABI register mapping and
        // the engine's SerializeParameters/Replica3 field layout.
        virtual void* SerializeParametersFromContext(const void* cpuContext) const = 0;
        virtual void* Replica3FromSerializeContext(const void* cpuContext) const = 0;
        virtual unsigned int SerializeParametersSendReceipt(const void* params) const = 0;
        virtual void SetSerializeParametersOrderingChannel(void* params, int channel) const = 0;
        virtual unsigned long long Replica3NetworkId(const void* replica3) const = 0;
        virtual void* DestructorVtableSlot(const void* vtable) const = 0;
        virtual void SetDestructorVtableSlot(void* vtable, Replica3Destructor function) const = 0;
    protected:
        ~INetworkRpc() = default;
    };
    NATIVE_SDK_FUNC INetworkRpc* GetNetworkRpc();
}
#undef NATIVE_SDK_FUNC
