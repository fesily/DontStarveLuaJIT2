#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_FPSRENDERSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace FpsRenderSdk {
    struct IFpsRender {
        virtual int SetTargetFps(int fps, int flags, bool isClient) = 0;
        virtual float GetFrameTimeSeconds() const = 0;
    protected:
        ~IFpsRender() = default;
    };
    NATIVE_SDK_FUNC IFpsRender* GetFpsRender();
}
#undef NATIVE_SDK_FUNC
