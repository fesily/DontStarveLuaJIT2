namespace FpsRenderSdk {
    struct IFpsRender {
        virtual int SetTargetFps(int fps, int flags, bool isClient) = 0;
        virtual float GetFrameTimeSeconds() const = 0;
    protected:
        ~IFpsRender() = default;
    };
    IFpsRender* GetFpsRender();
}
