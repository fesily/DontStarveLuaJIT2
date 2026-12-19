#include "DstSdk.hpp"

extern "C" int plugin_tick(const dst::Controller *controller) {
    if (controller && !controller->HasSimulation()) return -1;
    dst::Simulation::Inspect(nullptr);
    return dst::Add(10, 31);
}
