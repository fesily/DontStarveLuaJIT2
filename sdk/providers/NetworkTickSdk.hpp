#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_NETWORKTICKSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace NetworkTickSdk {
    struct INetworkTick {
        virtual int Replace(char uploadTick, char downloadTick, bool hostIsClient) = 0;
    protected:
        ~INetworkTick() = default;
    };
    NATIVE_SDK_FUNC INetworkTick* GetNetworkTick();
}
#undef NATIVE_SDK_FUNC
