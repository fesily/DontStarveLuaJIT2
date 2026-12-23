namespace NetworkTickSdk {
    struct INetworkTick {
        virtual int Replace(char uploadTick, char downloadTick, bool hostIsClient) = 0;
    protected:
        ~INetworkTick() = default;
    };
    INetworkTick* GetNetworkTick();
}
