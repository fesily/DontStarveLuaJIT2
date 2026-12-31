#include "DstSdk.hpp"
#include "NativeModule.hpp"

// Observe this consumer's relocation, not the search scope of its dlopen handle.
#if defined(TEST_PLUGIN)
extern "C" int plugin_tick();
extern "C" void *fixture_import() { return reinterpret_cast<void *>(&dst::LocalOnly); }
#endif

static int state;
extern "C" int fixture_state() { return state; }

NATIVE_MODULE_INITIALIZE {
    if (state != 0) return false;
#if defined(TEST_PLUGIN)
    if (plugin_tick() != 42) return false;
#endif
    state = 1;
    return true;
}

NATIVE_MODULE_SHUTDOWN {
    state = state == 1 ? 2 : -1;
}
