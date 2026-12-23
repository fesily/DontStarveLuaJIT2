namespace CoreVmSdk {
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
    protected:
        ~ICoreVm() = default;
    };
    ICoreVm* GetCoreVm();
}
