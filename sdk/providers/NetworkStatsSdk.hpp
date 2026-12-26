#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_NETWORKSTATSSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace NetworkStatsSdk {
    struct INetworkStats {
        virtual unsigned long long UpdateNetStatsAddress() const = 0;
        virtual int ReadUserId(const void* object, char* out, unsigned int capacity) const = 0;
        virtual int ReadRttMs(const void* object) const = 0;
    protected:
        ~INetworkStats() = default;
    };
    NATIVE_SDK_FUNC INetworkStats* GetNetworkStats();
}
#undef NATIVE_SDK_FUNC
