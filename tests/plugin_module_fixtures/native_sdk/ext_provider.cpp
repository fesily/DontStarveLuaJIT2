// Independent SDK provider binary implementing two extension contracts.
#include "TestExt.hpp"
#include "TestAux.hpp"
#include "NativeModule.hpp"

#include "TestExtDigest.hpp"
#include "TestAuxDigest.hpp"

extern "C" NATIVE_SDK_SECTION constinit const struct {
    native_sdk::module::Bytes<112> header;
    native_sdk::module::Bytes<128> records[2];
} native_sdk_descriptor_v6 = {
    native_sdk::module::describe("ext.provider", "1.0.0", native_sdk::module::Startup::ON_DEMAND),
    {native_sdk::module::contract("TestExt", DS_TEST_EXT_DIGEST),
     native_sdk::module::contract("TestAux", DS_TEST_AUX_DIGEST)}};

namespace TestExt {
    struct Adder final : IAdder {
        int Add(int a, int b) override { return a + b; }
    };
    static Adder adder;
    int Multiply(int a, int b) { return a * b; }
    IAdder *GetAdder() { return &adder; }
} // namespace TestExt

namespace TestAux {
    int AuxValue() { return 7; }
} // namespace TestAux
