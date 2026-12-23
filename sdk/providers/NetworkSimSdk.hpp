namespace NetworkSimSdk {
    struct INetworkSim {
        // Deep-copy and replay an engine SystemAddress record. The record's
        // size and copy layout are private to the SDK provider.
        virtual void* CloneSystemAddress(const void* source) const = 0;
        virtual void DestroySystemAddress(void* copy) const = 0;
        virtual void* ReplaySystemAddress(void* copy) const = 0;
        virtual unsigned int SystemAddressSize() const = 0;
    protected:
        ~INetworkSim() = default;
    };
    INetworkSim* GetNetworkSim();
}
