#include "DstSdk.hpp"

#ifdef _MSC_VER
// The freestanding PE test has no CRT to supply the floating-point marker.
extern "C" int _fltused = 0;
#endif

extern "C" void probe(dst::Controller &controller, dst::Simulation &sim) {
    controller.GetSimulation();
    controller.HasSimulation();
    sim.Update(1.0);
    sim.Update(1.0f);
    sim.IsPaused();
    dst::Simulation::Inspect(nullptr);
    dst::LogEvent("probe");
    dst::Add(1, 2);
    dst::LocalOnly();
    native_sdk::LookupService("probe", "", "", 0, nullptr);
}
