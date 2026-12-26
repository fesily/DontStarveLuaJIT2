namespace TestExt {
    int Multiply(int a, int b);
    struct IAdder {
        virtual int Add(int a, int b) = 0;
    protected:
        ~IAdder() = default;
    };
    IAdder* GetAdder();
}
