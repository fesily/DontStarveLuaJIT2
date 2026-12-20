#include "NativeModule.hpp"
#include "DstSdk.hpp"

NATIVE_SDK_DESCRIBE("example.android.data", "1.0.0", AUTOMATIC);

extern "C" fixture::Simulation **storage() {
#ifdef FIXTURE_mixed
    fixture::Tick();
#endif
    return &fixture::current;
}

extern "C" const void *table() {
    return &fixture::Simulation::vtable;
}
