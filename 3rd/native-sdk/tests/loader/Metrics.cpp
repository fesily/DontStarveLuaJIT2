#include "NativeModule.hpp"

NATIVE_SDK_DESCRIBE("metrics", "1", ON_DEMAND);
static bool running;
NATIVE_MODULE_INITIALIZE {
    if (running) return false;
    running = true;
    return true;
}
NATIVE_MODULE_SHUTDOWN { running = false; }
NATIVE_SDK_ENTRY bool fixture_running() { return running; }
