namespace NetworkRpcSdk {
    struct INetworkRpc {
        virtual unsigned long long Rpc4SignalAddress() const = 0;
        virtual unsigned long long ComponentSerializeAddress() const = 0;
        virtual unsigned long long OrderedStreamsAddress() const = 0;
        virtual unsigned long long ComponentCtorAddress() const = 0;
        virtual void* OriginalNetworkVtable() const = 0;
        virtual void* Replica3Subobject(void* component) const = 0;
        virtual unsigned int VtableLength() const = 0;
        virtual void* GetComponentVtable(const void* component) const = 0;
        virtual void SetComponentVtable(void* component, void* vtable) const = 0;
        virtual void* GetReplica3Vtable(const void* replica3) const = 0;
        virtual void SetReplica3Vtable(void* replica3, void* vtable) const = 0;
        virtual void* UnwrapNetworkComponentFromLuaProxy(void* luaProxyPtr) const = 0;
    protected:
        ~INetworkRpc() = default;
    };
    INetworkRpc* GetNetworkRpc();
}
