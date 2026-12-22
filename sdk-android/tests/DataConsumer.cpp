#include "NativeModule.hpp"
#include "DstSdk.hpp"

NATIVE_SDK_DESCRIBE("example.android.data", "1.0.0", AUTOMATIC);
static_assert(__builtin_offsetof(fixture::SimulationVTable, Update) == 2 * sizeof(void *));

#ifdef FIXTURE_mixed
extern "C" void tint(fixture::Simulation *sim, fixture::Colour *out) {
    *out = sim->Tint({1.f, 0.f, 0.f, 1.f}, fixture::Mode::Highlight);
}

// Separate references keep Clang from folding a switch into an ABS64 address table.
extern "C" const void *create_entry() { return fixture::address_of(fixture::symbols::CreateSimulation); }
extern "C" const void *delete_entry() { return fixture::address_of(fixture::symbols::Simulation_D0); }
extern "C" const void *destroy_entry() { return fixture::address_of(fixture::symbols::Simulation_D1); }
extern "C" const void *base_entry() { return fixture::address_of(fixture::symbols::Simulation_D2); }

extern "C" const void *address(bool code) {
    return code ? fixture::address_of(fixture::symbols::thunk) : fixture::address_of(fixture::symbols::className);
}
#endif

extern "C" fixture::Simulation **storage() {
#ifdef FIXTURE_mixed
    fixture::Tick();
#endif
    return &fixture::current;
}

extern "C" const void *table() {
    return &fixture::Simulation::vtable;
}

extern "C" int count(const fixture::Simulation *sim) {
    return sim->count();
}
