namespace InjectorHost {
    struct IInjectorHost {
        virtual bool IsClient() const = 0;
        virtual bool GetBool(const char* key, bool* out) const = 0;
        virtual bool GetNumber(const char* key, double* out) const = 0;
        virtual const char* GetString(const char* key) const = 0;
        virtual void* GetService(const char* name, const void* types, unsigned int count) = 0;
        virtual bool PublishService(const char* name, const void* types, unsigned int count,
                                    void* fn, void* invoke) = 0;
        virtual void SetError(const char* detail) = 0;
        virtual void FailPartial(const char* detail) = 0;
        virtual void Log(int level, const char* message) = 0;
    protected:
        ~IInjectorHost() = default;
    };
    IInjectorHost* GetInjectorHost();
}
