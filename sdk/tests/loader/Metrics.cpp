#include "DstModule.hpp"

DST_SDK_DESCRIBE("metrics", "1", ON_DEMAND);
static bool running;
DST_MODULE_INITIALIZE {
    if (running) return false;
    running = true;
    return true;
}
DST_MODULE_SHUTDOWN { running = false; }
DST_SDK_ENTRY bool fixture_running() { return running; }
