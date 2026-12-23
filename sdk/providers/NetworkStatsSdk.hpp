namespace NetworkStatsSdk {
    struct INetworkStats {
        virtual unsigned long long UpdateNetStatsAddress() const = 0;
        virtual int ReadUserId(const void* object, char* out, unsigned int capacity) const = 0;
        virtual int ReadRttMs(const void* object) const = 0;
    protected:
        ~INetworkStats() = default;
    };
    INetworkStats* GetNetworkStats();
}
