// Consumer only includes the TestExt SDK header; the provider is discovered
// and linked by the host runtime on demand.
#include "TestExt.hpp"
#include "NativeModule.hpp"

NATIVE_SDK_MODULE("ext.consumer", "1.0.0");

extern "C" int ext_consumer_run() {
    auto *adder = TestExt::GetAdder();
    return TestExt::Multiply(6, 7) + (adder ? adder->Add(20, 22) : -1000);
}
