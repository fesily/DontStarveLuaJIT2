#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_NETWORKSIMSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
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
    NATIVE_SDK_FUNC INetworkSim* GetNetworkSim();
}
#undef NATIVE_SDK_FUNC
