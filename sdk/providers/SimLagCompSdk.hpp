#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_SIMLAGCOMPSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace SimLagCompSdk {
    struct ISimLagComp {
        virtual void* UnwrapEntity(void* userdata) const = 0;
        virtual void ReadWorldPos(const void* entity, float* x, float* y, float* z) const = 0;
        virtual void WriteWorldPos(void* entity, float x, float y, float z) const = 0;
        virtual void WriteWorldPosXZ(void* entity, float x, float z) const = 0;
    protected:
        ~ISimLagComp() = default;
    };
    NATIVE_SDK_FUNC ISimLagComp* GetSimLagComp();
}
#undef NATIVE_SDK_FUNC
