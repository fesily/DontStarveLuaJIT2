#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_COREVMSDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)
#define NATIVE_SDK_FUNC __declspec(dllimport)
#else
#define NATIVE_SDK_FUNC
#endif
namespace CoreVmSdk {
    using ClosureReadback = int (*)(void* context, const void* value);
    struct ICoreVm {
        virtual unsigned long long LuaModuleAddress() const = 0;
        virtual unsigned long long RegisterDebugGetsizeAddress() const = 0;
        virtual unsigned long long BuildTypeAddress() const = 0;
        virtual unsigned long long ExecutionErrorAddress() const = 0;
        virtual unsigned long long MacosVersionAddress() const = 0;
        virtual int DecodeExecutionErrorStorage(unsigned long long helper,
                                                unsigned long long* flag,
                                                unsigned long long* buffer) const = 0;
        virtual long long ReadGameVersionFromMemory() const = 0;
        // C-closure implementation-word probing/writing. Scanning the closure
        // header and raw field access stay in the SDK provider.
        virtual unsigned long long ProbeClosureImplementationField(
            const void* object, const void* expected, const void* alternate,
            ClosureReadback verify, void* context) const = 0;
        virtual void WriteClosureImplementationField(
            void* object, unsigned long long offset, const void* function) const = 0;
        virtual unsigned long long ReadClosureImplementationField(
            const void* object, unsigned long long offset) const = 0;
    };
    NATIVE_SDK_FUNC ICoreVm* GetCoreVm();
}
#undef NATIVE_SDK_FUNC
