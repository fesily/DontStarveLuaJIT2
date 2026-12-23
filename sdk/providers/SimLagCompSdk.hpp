namespace SimLagCompSdk {
    struct ISimLagComp {
        virtual void* UnwrapEntity(void* userdata) const = 0;
        virtual void ReadWorldPos(const void* entity, float* x, float* y, float* z) const = 0;
        virtual void WriteWorldPos(void* entity, float x, float y, float z) const = 0;
        virtual void WriteWorldPosXZ(void* entity, float x, float z) const = 0;
    protected:
        ~ISimLagComp() = default;
    };
    ISimLagComp* GetSimLagComp();
}
