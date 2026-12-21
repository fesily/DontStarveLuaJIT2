#include "DstSdk.hpp"

#ifdef _MSC_VER
// The freestanding PE test has no CRT to supply the floating-point marker.
extern "C" int _fltused = 0;
#endif

extern "C" void probe(dst::Controller &controller, dst::Simulation &sim) {
#ifdef TEST_DATA_IMPORTS
    dst::Tick();
    dst::current = &sim;
    dst::Simulation::vtable.Update(&sim, dst::scales[1]);
#endif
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

#ifdef TEST_DATA_IMPORTS
#ifdef _MSC_VER
inline constexpr int destructor_width = 1;
#else
inline constexpr int destructor_width = 2;
#endif
static_assert(__builtin_offsetof(dst::BaseViewVTable, Before) == 0);
static_assert(__builtin_offsetof(dst::BaseViewVTable, sdk_destructor) == sizeof(void *));
static_assert(__builtin_offsetof(dst::DerivedViewVTable, After) == (1 + destructor_width) * sizeof(void *));
static_assert(__builtin_offsetof(dst::DerivedViewVTable, Last) == (3 + destructor_width) * sizeof(void *));
static_assert(sizeof(dst::DerivedViewVTable_as_Side) == (2 + destructor_width) * sizeof(void *));
extern "C" void *opaque_table() { return &dst::Opaque::vtable; }
extern "C" dst::Simulation *owner(dst::FieldView *view) { return view->owner(); }
#endif
